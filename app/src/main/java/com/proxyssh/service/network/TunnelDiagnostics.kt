package com.proxyssh.service.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.proxyssh.service.dns.Socks5ClientProtocol
import com.proxyssh.util.AppLogger
import com.proxyssh.util.NetworkEventKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * Результат двухэтапной диагностики связи (Task 18.2).
 *
 * @property tunnelReachable удалось ли выполнить HTTPS-запрос через локальный SOCKS5.
 * @property latencyMs задержка запроса через туннель в миллисекундах (null при ошибке).
 * @property dnsResolved успешно ли резолвится тестовый домен через системный стек.
 * @property networkAvailable есть ли у устройства активная сеть с доступом в интернет.
 */
data class TunnelDiagnosticsResult(
    val tunnelReachable: Boolean,
    val latencyMs: Long?,
    val dnsResolved: Boolean,
    val networkAvailable: Boolean
) {
    /** Итоговая оценка: работают и туннель, и системная сеть/DNS. */
    val internetWorking: Boolean
        get() = tunnelReachable && dnsResolved && networkAvailable

    /**
     * Короткая строка для экрана и лога.
     * Пример успешного результата: «Задержка: 135 мс • Интернет работает».
     */
    val summary: String
        get() = buildList {
            if (tunnelReachable && latencyMs != null) {
                add("Задержка: $latencyMs мс")
            } else {
                add("Туннель недоступен")
            }
            if (!networkAvailable) add("Сеть недоступна")
            if (!dnsResolved) add("DNS недоступен")
            if (internetWorking) {
                add("Интернет работает")
            } else if (networkAvailable && dnsResolved) {
                add("Интернет не работает")
            }
        }.joinToString(separator = " • ")
}

/**
 * Абстракция HTTPS-проверки через туннель.
 * Вынесена в интерфейс, чтобы unit-тесты не требовали реального TLS-сервера.
 */
fun interface TunnelHttpProbe {
    /**
     * Выполняет HTTP-запрос к [host]:[port] по пути [path] через локальный SOCKS5.
     * Возвращает HTTP-статус ответа либо бросает исключение при сетевой ошибке.
     */
    fun probe(host: String, port: Int, path: String): Int
}

/**
 * HTTPS-проверка через локальный SOCKS5 (127.0.0.1:10808) по протоколу SOCKS5 CONNECT.
 *
 * Почему вручную, а не через HttpURLConnection:
 * - переиспользуем уже проверенный [Socks5ClientProtocol];
 * - домен назначения передаётся в SOCKS5 как ATYP_DOMAIN, поэтому DNS для проверки
 *   выполняется на стороне прокси/SSH-сервера, а не локальной сетью устройства;
 * - TLS-соединение оборачивается поверх уже установленного TCP-сокета и проверяет
 *   сертификат целевого домена штатным SSLContext.
 */
class Socks5HttpsProbe(
    private val socksHost: String = DEFAULT_SOCKS_HOST,
    private val socksPort: Int = DEFAULT_SOCKS_PORT,
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS
) : TunnelHttpProbe {
    init {
        // Прокси диагностики должен быть только локальным (loopback), иначе запрос уйдёт наружу.
        require(socksHost == "127.0.0.1" || socksHost == "::1") {
            "SOCKS5-прокси для диагностики должен быть только на loopback-адресе"
        }
        require(socksPort in 1..65535) { "Некорректный порт SOCKS5 для диагностики" }
        require(connectTimeoutMs > 0) { "Таймаут подключения должен быть положительным" }
        require(readTimeoutMs > 0) { "Таймаут чтения ответа должен быть положительным" }
    }

    override fun probe(host: String, port: Int, path: String): Int {
        require(host.isNotBlank()) { "Не задан хост для диагностики" }
        require(port in 1..65535) { "Некорректный порт для диагностики" }
        val normalizedPath = if (path.startsWith("/")) path else "/$path"

        val rawSocket = Socket()
        var tlsSocket: SSLSocket? = null
        try {
            rawSocket.tcpNoDelay = true
            rawSocket.connect(InetSocketAddress(socksHost, socksPort), connectTimeoutMs)
            rawSocket.soTimeout = readTimeoutMs

            val output = rawSocket.getOutputStream()
            val input = DataInputStream(rawSocket.getInputStream())

            // 1. SOCKS5 handshake: NO AUTH.
            Socks5ClientProtocol.writeGreeting(output)
            Socks5ClientProtocol.readMethodSelection(input)
            // 2. CONNECT к целевому HTTPS-хосту (домен не резолвим локально).
            Socks5ClientProtocol.writeConnectRequest(
                output,
                Socks5ClientProtocol.buildConnectRequest(host, port)
            )
            Socks5ClientProtocol.readConnectReply(input)

            // 3. TLS поверх установленного TCP-туннеля.
            val sslSocket = SSLContext.getDefault().socketFactory
                .createSocket(rawSocket, host, port, true) as SSLSocket
            tlsSocket = sslSocket
            sslSocket.soTimeout = readTimeoutMs
            sslSocket.startHandshake()

            // 4. Минимальный HTTP/1.1-запрос: нам достаточно получить строку статуса.
            val request = buildString {
                append("GET ").append(normalizedPath).append(" HTTP/1.1\r\n")
                append("Host: ").append(host).append("\r\n")
                append("User-Agent: ProxySSH-Diagnostics\r\n")
                append("Accept: */*\r\n")
                append("Connection: close\r\n\r\n")
            }
            sslSocket.outputStream.write(request.toByteArray(Charsets.US_ASCII))
            sslSocket.outputStream.flush()

            val reader = BufferedReader(InputStreamReader(sslSocket.inputStream, Charsets.US_ASCII))
            val statusLine = reader.readLine() ?: throw IOException("Пустой HTTP-ответ")
            val statusCode = parseHttpStatusCode(statusLine)
            // 2xx/3xx подтверждают, что HTTPS-канал и интернет работают (google.com отвечает редиректом).
            if (statusCode !in 200..399) {
                throw IOException("Неожиданный HTTP-статус: $statusCode")
            }
            return statusCode
        } finally {
            runCatching { tlsSocket?.close() }
            runCatching { rawSocket.close() }
        }
    }

    companion object {
        const val DEFAULT_SOCKS_HOST = "127.0.0.1"
        const val DEFAULT_SOCKS_PORT = 10808
        const val DEFAULT_CONNECT_TIMEOUT_MS = 5_000
        const val DEFAULT_READ_TIMEOUT_MS = 5_000

        // Поддерживаем HTTP/1.1 и HTTP/2 (без минорной версии).
        private val HTTP_STATUS_LINE_REGEX = Regex("^HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})(?:\\s.*)?$")

        /** Разбирает строку вида «HTTP/1.1 301 Moved Permanently» и возвращает код статуса. */
        internal fun parseHttpStatusCode(statusLine: String): Int {
            val match = HTTP_STATUS_LINE_REGEX.find(statusLine.trim())
                ?: throw IOException("Некорректная строка HTTP-статуса")
            return match.groupValues[1].toIntOrNull()
                ?: throw IOException("Не удалось разобрать HTTP-статус")
        }
    }
}

/**
 * Встроенная диагностика связи через VPN-туннель (Task 18.2).
 *
 * Этап 1: HTTPS-запрос к https://google.com через локальный SOCKS5 127.0.0.1:10808
 *          с замером задержки в миллисекундах.
 * Этап 2: проверка DNS-резолвинга и доступности активной сети через системный стек.
 *
 * Все блокирующие сетевые операции выполняются на [ioDispatcher] (строго Dispatchers.IO).
 */
class TunnelDiagnostics(
    private val socksHost: String = DEFAULT_SOCKS_HOST,
    private val socksPort: Int = DEFAULT_SOCKS_PORT,
    private val probeHost: String = DEFAULT_PROBE_HOST,
    private val probePort: Int = DEFAULT_PROBE_PORT,
    private val probePath: String = DEFAULT_PROBE_PATH,
    private val dnsProbeHost: String = DEFAULT_DNS_PROBE_HOST,
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    // Подменяемые зависимости для unit-тестов; в проде forAndroid() даёт реальные проверки.
    private val isNetworkAvailable: () -> Boolean = { true },
    private val dnsResolver: (String) -> Boolean = { host ->
        runCatching { InetAddress.getAllByName(host).isNotEmpty() }.getOrDefault(false)
    },
    private val httpProbe: TunnelHttpProbe = Socks5HttpsProbe(
        socksHost = socksHost,
        socksPort = socksPort,
        connectTimeoutMs = connectTimeoutMs,
        readTimeoutMs = readTimeoutMs
    )
) {
    init {
        require(socksHost == "127.0.0.1" || socksHost == "::1") {
            "SOCKS5-прокси для диагностики должен быть только на loopback-адресе"
        }
        require(socksPort in 1..65535) { "Некорректный порт SOCKS5 для диагностики" }
        require(probeHost.isNotBlank()) { "Не задан хост HTTPS-проверки" }
        require(probePort in 1..65535) { "Некорректный порт HTTPS-проверки" }
        require(probePath.startsWith("/")) { "Путь HTTPS-проверки должен начинаться с '/'" }
        require(dnsProbeHost.isNotBlank()) { "Не задан домен для DNS-проверки" }
        require(connectTimeoutMs > 0) { "Таймаут подключения должен быть положительным" }
        require(readTimeoutMs > 0) { "Таймаут чтения ответа должен быть положительным" }
    }

    /**
     * Выполняет двухэтапную проверку связи и возвращает агрегированный результат.
     * Исключения отдельных этапов не пробрасываются наружу (кроме отмены корутины),
     * а отражаются в полях результата и пишутся в AppLogger.
     */
    suspend fun checkConnectivity(): TunnelDiagnosticsResult = withContext(ioDispatcher) {
        AppLogger.i(
            TAG,
            "Диагностика 1/2: HTTPS-запрос через локальный SOCKS5 $socksHost:$socksPort " +
                "к https://$probeHost$probePath"
        )
        // Task 22.1: фиксируем ожидаемые сетевые события диагностики.
        AppLogger.recordNetworkEvent(
            kind = NetworkEventKind.SOCKS5_LOOPBACK,
            destinationHost = socksHost,
            destinationPort = socksPort,
            protocol = "TCP",
            via = "LOOPBACK",
            note = "Diagnostics connects to local SOCKS5"
        )
        AppLogger.recordNetworkEvent(
            kind = NetworkEventKind.HTTPS_PROBE,
            destinationHost = probeHost,
            destinationPort = probePort,
            protocol = "TLS/HTTPS",
            via = "SSH_SOCKS5_TCP",
            note = "Connectivity probe through SSH tunnel only"
        )
        var tunnelReachable = false
        var latencyMs: Long? = null
        val probeStartNs = System.nanoTime()
        try {
            val statusCode = httpProbe.probe(probeHost, probePort, probePath)
            latencyMs = (System.nanoTime() - probeStartNs) / 1_000_000L
            tunnelReachable = true
            AppLogger.i(
                TAG,
                "Диагностика 1/2: туннель доступен, HTTP-статус=$statusCode, задержка=$latencyMs мс"
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // Стектрейс проходит через санитайзер AppLogger (реальные IP маскируются).
            AppLogger.e(TAG, "Диагностика 1/2: запрос через туннель не удался (${e.javaClass.simpleName})", e)
        }

        AppLogger.i(TAG, "Диагностика 2/2: проверка DNS-резолвинга и доступности сети через системный стек")
        // Task 22.1: системная проверка DNS (резолвер ОС), без прямого внешнего сокета приложения.
        AppLogger.recordNetworkEvent(
            kind = NetworkEventKind.SYSTEM_DNS_CHECK,
            destinationHost = dnsProbeHost,
            destinationPort = 0,
            protocol = "DNS",
            via = "SYSTEM_RESOLVER",
            note = "System resolver availability check (no direct app socket)"
        )
        val networkAvailable = runCatching { isNetworkAvailable() }.getOrDefault(false)
        val dnsResolved = runCatching { dnsResolver(dnsProbeHost) }.getOrDefault(false)
        AppLogger.i(
            TAG,
            "Диагностика 2/2: сеть доступна=$networkAvailable, DNS ($dnsProbeHost) резолвится=$dnsResolved"
        )

        val result = TunnelDiagnosticsResult(
            tunnelReachable = tunnelReachable,
            latencyMs = latencyMs,
            dnsResolved = dnsResolved,
            networkAvailable = networkAvailable
        )
        AppLogger.i(TAG, "Результат диагностики связи: ${result.summary}")
        // Task 22.1: сводка монитора исходящих соединений — подтверждение отсутствия левых хостов.
        AppLogger.i(TAG, AppLogger.networkEventsSummaryText())
        result
    }

    companion object {
        const val DEFAULT_SOCKS_HOST = Socks5HttpsProbe.DEFAULT_SOCKS_HOST
        const val DEFAULT_SOCKS_PORT = Socks5HttpsProbe.DEFAULT_SOCKS_PORT
        const val DEFAULT_PROBE_HOST = "google.com"
        const val DEFAULT_PROBE_PORT = 443
        const val DEFAULT_PROBE_PATH = "/"
        const val DEFAULT_DNS_PROBE_HOST = "google.com"
        const val DEFAULT_CONNECT_TIMEOUT_MS = Socks5HttpsProbe.DEFAULT_CONNECT_TIMEOUT_MS
        const val DEFAULT_READ_TIMEOUT_MS = Socks5HttpsProbe.DEFAULT_READ_TIMEOUT_MS

        private const val TAG = "TunnelDiagnostics"

        /** Создаёт диагностику с реальными системными проверками сети и DNS (Android). */
        fun forAndroid(
            context: Context,
            socksHost: String = DEFAULT_SOCKS_HOST,
            socksPort: Int = DEFAULT_SOCKS_PORT
        ): TunnelDiagnostics {
            val appContext = context.applicationContext
            val connectivityManager = appContext.getSystemService(ConnectivityManager::class.java)
            return TunnelDiagnostics(
                socksHost = socksHost,
                socksPort = socksPort,
                isNetworkAvailable = {
                    // Активная сеть должна иметь возможность выхода в интернет (NET_CAPABILITY_INTERNET).
                    val network = connectivityManager?.activeNetwork
                    val capabilities = if (network != null) {
                        connectivityManager.getNetworkCapabilities(network)
                    } else {
                        null
                    }
                    capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
                },
                dnsResolver = { host ->
                    // Системный резолвер Android (netd); пустой список означает ошибку резолвинга.
                    runCatching { InetAddress.getAllByName(host).isNotEmpty() }.getOrDefault(false)
                }
            )
        }
    }
}

/**
 * Общее наблюдаемое состояние диагностики для сервиса и UI.
 * Сериализует одновременные запуски (автозапуск после VPN + кнопка пользователя),
 * чтобы результаты не перезаписывали друг друга хаотично.
 */
object TunnelDiagnosticsState {
    private val runMutex = Mutex()
    private val _result = MutableStateFlow<TunnelDiagnosticsResult?>(null)
    val result: StateFlow<TunnelDiagnosticsResult?> = _result.asStateFlow()
    private val _isRunning = MutableStateFlow(false)
    val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

    /** Запускает проверку под мьютексом и публикует результат для UI. */
    suspend fun run(diagnostics: TunnelDiagnostics): TunnelDiagnosticsResult {
        runMutex.lock()
        try {
            _isRunning.value = true
            val newResult = diagnostics.checkConnectivity()
            _result.value = newResult
            return newResult
        } finally {
            _isRunning.value = false
            runMutex.unlock()
        }
    }

    /** Сбрасывает прошлый результат (например, при отключении VPN). */
    fun reset() {
        _result.value = null
    }
}
