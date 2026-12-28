package com.proxyssh.service.vpn

import android.content.Context
import engine.Engine
import engine.Key
import go.Seq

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
                // Уровень warning не логирует адреса/трафик пользователя (security).
                setLogLevel(logLevel)
                // Снижает число переполнений буфера приема на мобильных сетях.
                setTCPModerateReceiveBuffer(true)
            }

            try {
                // Сначала регистрируем конфигурацию, затем стартуем глобальный движок.
                Engine.insert(key)
                Engine.start()
                started = true
            } catch (t: Throwable) {
                // Не помечаем как started: владелец fd (SshVpnService) решит, как его закрыть.
                // Ошибка пробрасывается наверх, чтобы сервис залогировал причину и сделал cleanup.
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
            // Stop может бросить, если Go-рантайм уже остановлен — не роняем сервис.
            runCatching { Engine.stop() }
        }
    }

    companion object {
        const val DEFAULT_MTU = 1500
        const val DEFAULT_SOCKS_HOST = "127.0.0.1"
        const val DEFAULT_SOCKS_PORT = 10808
        const val DEFAULT_LOG_LEVEL = "warning"
    }
}
