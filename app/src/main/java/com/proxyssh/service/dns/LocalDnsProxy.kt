package com.proxyssh.service.dns

import com.proxyssh.util.AppLogger
import com.proxyssh.util.NetworkEventKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.DataInputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/** Ошибка запуска локального DNS-прокси. */
class LocalDnsProxyException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Локальный DNS-прокси с защитой от утечки DNS (Task 5.1):
 * - слушает UDP только на loopback (по умолчанию 127.0.0.1:1053);
 * - каждый DNS-запрос отправляет через локальный SOCKS5-прокси (127.0.0.1:10808)
 *   к публичному DNS (1.1.1.1:53) по TCP с 2-байтовым префиксом длины;
 * - возвращает ответ клиенту по UDP с того же локального адреса/порта.
 *
 * SOCKS5-прокси поверх SSH туннелирует только TCP, поэтому DNS-over-TCP внутрь
 * SSH-канала исключает утечку UDP-запросов к провайдеру.
 *
 * @param bindHost loopback-адрес прослушивания UDP DNS-запросов.
 * @param bindPort UDP-порт локального DNS-прокси (1053 по умолчанию).
 * @param socksHost loopback-адрес локального SOCKS5-прокси.
 * @param socksPort TCP-порт локального SOCKS5-прокси (10808 по умолчанию).
 * @param upstreamDnsHost IP/домен публичного DNS-сервера (1.1.1.1 по умолчанию).
 * @param upstreamDnsPort порт DNS-over-TCP (53).
 * @param ioDispatcher диспетчер всех блокирующих сетевых операций (строго IO).
 * @param connectTimeoutMs таймаут TCP-подключения к loopback SOCKS5.
 * @param queryTimeoutMs таймаут чтения DNS-ответа после установки соединения.
 */
class LocalDnsProxy(
    private val bindHost: String = DEFAULT_BIND_HOST,
    private val bindPort: Int = DEFAULT_BIND_PORT,
    private val socksHost: String = DEFAULT_SOCKS_HOST,
    private val socksPort: Int = DEFAULT_SOCKS_PORT,
    private val upstreamDnsHost: String = DEFAULT_UPSTREAM_DNS_HOST,
    private val upstreamDnsPort: Int = DEFAULT_UPSTREAM_DNS_PORT,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val queryTimeoutMs: Int = DEFAULT_QUERY_TIMEOUT_MS
) {
    init {
        // Слушаем только loopback, чтобы DNS-прокси не был доступен из локальной сети.
        require(isLoopbackHost(bindHost)) {
            "Локальный DNS-прокси должен слушать только loopback-адрес"
        }
        require(bindPort in 1..65535) { "Некорректный порт локального DNS-прокси" }
        require(isLoopbackHost(socksHost)) {
            "SOCKS5-прокси для DNS должен быть только на loopback-адресе"
        }
        require(socksPort in 1..65535) { "Некорректный порт локального SOCKS5-прокси" }
        require(upstreamDnsHost.isNotBlank()) { "Не задан upstream DNS-сервер" }
        require(upstreamDnsPort in 1..65535) { "Некорректный порт upstream DNS-сервера" }
        require(connectTimeoutMs > 0) { "Таймаут подключения должен быть положительным" }
        require(queryTimeoutMs > 0) { "Таймаут DNS-запроса должен быть положительным" }
    }

    @Volatile
    private var datagramSocket: DatagramSocket? = null

    @Volatile
    private var proxyScope: CoroutineScope? = null

    // Активные TCP-сокеты до SOCKS5 нужны для немедленного закрытия при stop().
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()

    // Ограничивает число параллельных DNS-запросов, чтобы не исчерпать потоки/сокеты.
    private val concurrencyLimiter = Semaphore(MAX_CONCURRENT_QUERIES)

    // DatagramSocket.send не гарантирует потокобезопасность при вызовах из корутин.
    private val sendLock = Any()

    // Loopback-литерал резолвится без DNS-запроса.
    private val socksAddress: InetAddress = InetAddress.getByName(socksHost)

    /** Прокси запущен и его UDP accept-loop активен. */
    val isRunning: Boolean
        get() {
            val socket = datagramSocket ?: return false
            return !socket.isClosed && proxyScope?.isActive == true
        }

    /** Привязывает UDP-сокет и запускает обработку DNS-запросов. */
    fun start() {
        check(datagramSocket == null) { "Локальный DNS-прокси уже запущен" }
        AppLogger.i(TAG, "Запуск локального DNS-прокси на $bindHost:$bindPort (upstream через SOCKS5 $socksHost:$socksPort, DNS $upstreamDnsHost:$upstreamDnsPort)")
        val socket = try {
            DatagramSocket(null).apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName(bindHost), bindPort))
            }
        } catch (e: Exception) {
            AppLogger.e(TAG, "Не удалось запустить DNS-прокси: ${e.javaClass.simpleName}", e)
            throw LocalDnsProxyException("Не удалось запустить локальный DNS-прокси", e)
        }
        datagramSocket = socket

        val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
        proxyScope = scope
        AppLogger.i(TAG, "Локальный DNS-прокси запущен (UDP -> DNS-over-TCP через SSH)")
        // Task 22.1: фиксируем ожидаемые сетевые назначения DNS-контура.
        // Реальное TCP-соединение делается только к loopback SOCKS5; сам DNS-запрос
        // уходит через SSH-туннель (DNS-over-TCP) к публичному upstream.
        AppLogger.recordNetworkEvent(
            kind = NetworkEventKind.SOCKS5_LOOPBACK,
            destinationHost = socksHost,
            destinationPort = socksPort,
            protocol = "TCP",
            via = "LOOPBACK",
            note = "Local DNS proxy connects to local SOCKS5"
        )
        AppLogger.recordNetworkEvent(
            kind = NetworkEventKind.DNS_OVER_SSH,
            destinationHost = upstreamDnsHost,
            destinationPort = upstreamDnsPort,
            protocol = "TCP",
            via = "SSH_SOCKS5_TCP",
            note = "DNS-over-TCP via SOCKS5 inside SSH tunnel (no direct UDP to provider)"
        )
        scope.launch {
            val buffer = ByteArray(UDP_RECEIVE_BUFFER_SIZE)
            while (isActive) {
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(packet)
                } catch (_: Exception) {
                    // Закрытие сокета в stop() или отмена scope завершают цикл.
                    if (!isActive || socket.isClosed) break
                    continue
                }
                // Копируем payload: буфер будет перезаписан следующим receive().
                val query = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                val clientAddress = packet.address
                val clientPort = packet.port
                // Отбрасываем пакеты короче DNS-заголовка.
                if (query.size < DnsTcpFraming.MIN_DNS_MESSAGE_SIZE) continue

                launch {
                    concurrencyLimiter.withPermit {
                        val response = try {
                            forwardDnsQuery(query)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Exception) {
                            // Сбой одного запроса не должен ронять прокси.
                            null
                        }
                        if (response != null) {
                            sendResponse(socket, response, clientAddress, clientPort)
                        }
                    }
                }
            }
        }
    }

    /** Останавливает приём UDP-пакетов и закрывает активные TCP-соединения. */
    fun stop() {
        AppLogger.i(TAG, "Остановка локального DNS-прокси")
        val socket = datagramSocket
        datagramSocket = null
        val scope = proxyScope
        proxyScope = null
        scope?.cancel()
        runCatching { socket?.close() }
        activeSockets.forEach { runCatching { it.close() } }
        activeSockets.clear()
    }

    /**
     * Устанавливает TCP-соединение с upstream DNS через локальный SOCKS5,
     * отправляет DNS-over-TCP фрейм и возвращает ответ в виде DNS-пакета.
     */
    private fun forwardDnsQuery(query: ByteArray): ByteArray {
        val socket = Socket()
        if (!isRunning) {
            runCatching { socket.close() }
            throw IOException("Локальный DNS-прокси остановлен")
        }
        activeSockets.add(socket)
        try {
            socket.tcpNoDelay = true
            socket.soTimeout = queryTimeoutMs
            socket.connect(InetSocketAddress(socksAddress, socksPort), connectTimeoutMs)

            val output = socket.getOutputStream()
            val input = DataInputStream(socket.getInputStream())

            // 1. SOCKS5 handshake: выбор NO AUTH.
            Socks5ClientProtocol.writeGreeting(output)
            Socks5ClientProtocol.readMethodSelection(input)

            // 2. Запрос CONNECT к upstream DNS (IP кодируется без резолва).
            val connectRequest = Socks5ClientProtocol.buildConnectRequest(
                upstreamDnsHost,
                upstreamDnsPort
            )
            Socks5ClientProtocol.writeConnectRequest(output, connectRequest)
            Socks5ClientProtocol.readConnectReply(input)

            // 3. DNS-over-TCP: 2-байтовая длина + DNS-пакет, затем чтение ответа.
            DnsTcpFraming.writeFrame(output, query)
            return DnsTcpFraming.readFrame(input)
        } finally {
            activeSockets.remove(socket)
            runCatching { socket.close() }
        }
    }

    /** Отправляет DNS-ответ обратно клиенту по UDP, не выходя из прокси-потока при ошибке. */
    private fun sendResponse(
        socket: DatagramSocket,
        response: ByteArray,
        clientAddress: InetAddress,
        clientPort: Int
    ) {
        if (response.size > MAX_UDP_DNS_PAYLOAD_SIZE) return
        val packet = DatagramPacket(response, response.size, clientAddress, clientPort)
        runCatching {
            synchronized(sendLock) {
                if (!socket.isClosed) socket.send(packet)
            }
        }
    }

    companion object {
        const val DEFAULT_BIND_HOST = "127.0.0.1"
        const val DEFAULT_BIND_PORT = 1053
        const val DEFAULT_SOCKS_HOST = "127.0.0.1"
        const val DEFAULT_SOCKS_PORT = 10808
        const val DEFAULT_UPSTREAM_DNS_HOST = "1.1.1.1"
        const val DEFAULT_UPSTREAM_DNS_PORT = 53
        const val DEFAULT_CONNECT_TIMEOUT_MS = 5_000
        const val DEFAULT_QUERY_TIMEOUT_MS = 5_000

        private const val MAX_CONCURRENT_QUERIES = 64
        // Максимальный полезный размер UDP-датаграммы (IPv4).
        private const val MAX_UDP_DNS_PAYLOAD_SIZE = 65_507
        // Типичный максимум UDP DNS-ответа с EDNS0; буфер переиспользуется.
        private const val UDP_RECEIVE_BUFFER_SIZE = 4_096

        private fun isLoopbackHost(host: String): Boolean =
            host == "127.0.0.1" || host == "::1"

        private const val TAG = "DnsProxy"
    }
}
