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
            val key = Key().apply {
                // MTU должен совпадать с MTU, заданным в VpnService.Builder.
                setMTU(mtu.toLong())
                // Единственный поддерживаемый локальный прокси — SOCKS5 поверх SSH-туннеля.
                setProxy(proxyUrl)
                // Формат fd://<num> разбирает parseDevice() из xjasonlyu/tun2socks (gomobile binding).
                setDevice(device)
                // Уровень info нужен для диагностики Шага 6/6 (Task 14.1); трафик/секреты не логируются.
                setLogLevel(logLevel)
                // Снижает число переполнений буфера приема на мобильных сетях.
                setTCPModerateReceiveBuffer(true)
            }

            // Детальный лог перед Engine.insert: проверяем, что в нативный движок уходят
            // именно fd://..., socks5://127.0.0.1:10808 и MTU 1500 (Task 14.1).
            AppLogger.i(
                TAG,
                "tun2socks: Engine.insert(key) -> device=$device, proxy=$proxyUrl, mtu=$mtu, logLevel=$logLevel"
            )
            try {
                // Сначала регистрируем конфигурацию, затем стартуем глобальный движок.
                Engine.insert(key)
                Engine.start()
                started = true
                // Лог сразу после Engine.start: подтверждает успешный запуск нативного движка.
                AppLogger.i(
                    TAG,
                    "tun2socks: Engine.start() успешно -> device=$device, proxy=$proxyUrl, mtu=$mtu"
                )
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
        const val DEFAULT_LOG_LEVEL = "info"
    }
}
