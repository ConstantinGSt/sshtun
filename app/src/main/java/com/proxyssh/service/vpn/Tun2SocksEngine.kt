package com.proxyssh.service.vpn

import android.content.Context
import engine.Engine
import engine.Key
import go.Seq
import com.proxyssh.util.AppLogger

/**
 * Тонкая обёртка над Go/JNI-движком tun2socks (xjasonlyu/tun2socks v2 в gomobile-обёртке).
 *
 * Принимает файловый дескриптор TUN-интерфейса (из VpnService.establish()) и перенаправляет
 * TCP/UDP-пакеты из TUN в локальный SOCKS5-прокси (127.0.0.1:10808), поднятый поверх SSH.
 *
 * ВАЖНО: движок глобальный (один экземпляр на процесс), поэтому запуск/остановка
 * синхронизированы, а остановка всегда выполняется до повторного запуска.
 */
internal class Tun2SocksEngine(
    context: Context,
    private val mtu: Int = DEFAULT_MTU,
    private val socksHost: String = DEFAULT_SOCKS_HOST,
    private val socksPort: Int = DEFAULT_SOCKS_PORT,
    private val logLevel: String = DEFAULT_LOG_LEVEL
) {
    init {
        require(mtu > 0) { "MTU должен быть положительным" }
        require(socksHost == "127.0.0.1" || socksHost == "::1") {
            "SOCKS5-прокси для tun2socks должен быть только loopback"
        }
        require(socksPort in 1..65535) { "Некорректный порт SOCKS5 для tun2socks" }
    }

    // Храним applicationContext: Go-рантайм не должен удерживать Activity.
    private val appContext = context.applicationContext
    private val lock = Any()

    @Volatile
    private var started: Boolean = false

    /** true после успешного start() и до stop(); означает, что движок владеет TUN fd. */
    val isStarted: Boolean
        get() = started

    /**
     * Запускает движок на указанном fd TUN.
     * Владение fd после успешного запуска переходит к движку (он закроет его при stop()).
     *
     * @throws IllegalStateException если движок уже запущен.
     */
    fun start(tunFd: Int) {
        // fd=0 теоретически валиден, но в нашем случае это почти наверняка ошибка захвата TUN.
        require(tunFd > 0) { "Некорректный файловый дескриптор TUN: $tunFd" }
        synchronized(lock) {
            check(!started) { "tun2socks уже запущен" }
            // Android-контекст нужен gomobile-рантайму (инициализация логирования/сетевых хуков).
            Seq.setContext(appContext)

            val proxyUrl = "socks5://$socksHost:$socksPort"
            val device = "fd://$tunFd"
            // Task 16.1: gomobile-мост падает с SIGSEGV/SIGABRT, если в Go-структуру Key
            // передать null вместо строки. Поэтому ЯВНО инициализируем ВСЕ строковые поля класса
            // engine.Key (подтверждено javap -p): proxy, restAPI, device, logLevel, interface,
            // tcpSendBufferSize, tcpReceiveBufferSize. Неиспользуемые получают пустую строку "".
            // Альтернатива — генерация Key через конструктор с параметрами, но в AAR его нет.
            val key = Key().apply {
                // MTU должен совпадать с MTU, заданным в VpnService.Builder.
                setMTU(mtu.toLong())
                // Единственный поддерживаемый локальный прокси — SOCKS5 поверх SSH-туннеля.
                setProxy(proxyUrl)
                // Формат fd://<num> разбирает parseDevice() из xjasonlyu/tun2socks (gomobile binding).
                setDevice(device)
                // Task 16.1: уровень "warning" снижает объём нативного лога и риск лишнего шума.
                setLogLevel(logLevel)
                // Неиспользуемые строковые поля: строго "" вместо null (иначе SIGSEGV в JNI).
                setInterface("")
                setRestAPI("")
                setTCPSendBufferSize("")
                setTCPReceiveBufferSize("")
                // tcpModerateReceiveBuffer в Key — boolean, снижает переполнения буфера на мобильных сетях.
                setTCPModerateReceiveBuffer(true)
            }

            // Task 16.1: построчное логирование перед JNI-вызовом с принудительным flush в файл,
            // чтобы при нативном краше в Downloads/ProxySSH_log.txt осталась последняя строка.
            AppLogger.i(
                TAG,
                "tun2socks: [1/3] перед Engine.insert(key): device=$device, proxy=$proxyUrl, mtu=$mtu, " +
                    "logLevel=$logLevel, interface=\"\", restAPI=\"\", tcpSendBufferSize=\"\", " +
                    "tcpReceiveBufferSize=\"\", tcpModerateReceiveBuffer=true"
            )
            AppLogger.flushFileLog()
            try {
                // Сначала регистрируем конфигурацию, затем стартуем глобальный движок.
                Engine.insert(key)
                // Task 16.1: отметка между insert и start — видно, если краш произошёл в start().
                AppLogger.i(TAG, "tun2socks: [2/3] Engine.insert(key) выполнен, перед вызовом Engine.start()")
                AppLogger.flushFileLog()
                Engine.start()
                started = true
                // Лог сразу после Engine.start: подтверждает успешный запуск нативного движка.
                AppLogger.i(
                    TAG,
                    "tun2socks: [3/3] Engine.start() успешно -> device=$device, proxy=$proxyUrl, mtu=$mtu"
                )
                AppLogger.flushFileLog()
            } catch (t: Throwable) {
                // Не помечаем как started: владелец fd (SshVpnService) решит, как его закрыть.
                // Ошибка пробрасывается наверх, чтобы сервис залогировал причину и сделал cleanup.
                AppLogger.e(
                    TAG,
                    "tun2socks: ошибка Engine.insert/Engine.start (device=$device, proxy=$proxyUrl, mtu=$mtu): " +
                        "${t.javaClass.simpleName}: ${t.message ?: "без сообщения"}",
                    t
                )
                throw IllegalStateException(
                    "Не удалось запустить tun2socks (device=$device, proxy=$proxyUrl, mtu=$mtu)",
                    t
                )
            }
        }
    }

    /** Останавливает движок; безопасно вызывать повторно и при ошибках JNI. */
    fun stop() {
        synchronized(lock) {
            if (!started) return
            started = false
            AppLogger.i(TAG, "tun2socks: остановка движка, вызов Engine.stop()")
            // Stop может бросить, если Go-рантайм уже остановлен — не роняем сервис.
            runCatching { Engine.stop() }
                .onFailure { t ->
                    AppLogger.w(
                        TAG,
                        "tun2socks: Engine.stop() завершился ошибкой: ${t.javaClass.simpleName}: ${t.message ?: "без сообщения"}",
                        t
                    )
                }
        }
    }

    companion object {
        private const val TAG = "Tun2SocksEngine"
        const val DEFAULT_MTU = 1500
        const val DEFAULT_SOCKS_HOST = "127.0.0.1"
        const val DEFAULT_SOCKS_PORT = 10808
        // Task 16.1: "warning" вместо "info" — меньше нативного шума при диагностике Шага 6/6.
        const val DEFAULT_LOG_LEVEL = "warning"
    }
}
