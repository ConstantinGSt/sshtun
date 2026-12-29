package com.proxyssh.service.vpn

import android.content.Context
import android.os.ParcelFileDescriptor
import com.proxyssh.util.AppLogger
import hev.htproxy.TProxyService
import java.io.File

/**
 * Обёртка над нативным C-движком hev-socks5-tunnel (JNI-класс hev.htproxy.TProxyService).
 *
 * Принимает файловый дескриптор TUN-интерфейса (из VpnService.establish()) и перенаправляет
 * TCP/UDP-пакеты из TUN в локальный SOCKS5-прокси (127.0.0.1:10808), поднятый поверх SSH.
 *
 * ВАЖНО (Task 17.2): движок глобальный (один экземпляр на процесс), а per-вызов владение
 * fd остаётся за нами: hev-socks5-tunnel при внешнем fd НЕ закрывает его при остановке.
 * Поэтому закрытие fd выполняет эта обёртка в stop() через ParcelFileDescriptor.adoptFd().
 */
internal class HevSocks5TunnelEngine(
    context: Context,
    private val mtu: Int = DEFAULT_MTU,
    private val socksHost: String = DEFAULT_SOCKS_HOST,
    private val socksPort: Int = DEFAULT_SOCKS_PORT,
    private val logLevel: String = DEFAULT_LOG_LEVEL
) {
    init {
        require(mtu > 0) { "MTU должен быть положительным" }
        // SOCKS5-апстрим только локальный: не даём случайно отправить трафик наружу в обход SSH.
        require(socksHost == "127.0.0.1" || socksHost == "::1") {
            "SOCKS5-прокси для hev-socks5-tunnel должен быть только loopback"
        }
        require(socksPort in 1..65535) { "Некорректный порт SOCKS5 для hev-socks5-tunnel" }
        require(logLevel in ALLOWED_LOG_LEVELS) {
            "Недопустимый log-level для hev-socks5-tunnel: $logLevel"
        }
    }

    // applicationContext не должен удерживать Activity дольше нужного.
    private val appContext = context.applicationContext
    // YAML-конфиг создаём во внутреннем cacheDir приложения: он не содержит секретов,
    // но недоступен другим приложениям без root.
    private val configFile = File(appContext.cacheDir, CONFIG_FILE_NAME)
    private val lock = Any()

    @Volatile
    private var started: Boolean = false

    // fd, который принадлежит движку после успешного старта (для закрытия в stop()).
    @Volatile
    private var ownedTunFd: Int = -1

    /** true после успешного start() и до stop(); означает, что движок владеет TUN fd. */
    val isStarted: Boolean
        get() = started

    /**
     * Запускает hev-socks5-tunnel на указанном fd TUN.
     * После успешного запуска владение fd переходит к этой обёртке (закроет в stop()).
     * При ошибке fd НЕ закрывается здесь — это делает вызывающий сервис через pendingTunFd.
     *
     * Вызывать строго с Dispatchers.IO (запись конфига + JNI).
     *
     * @throws IllegalStateException если движок уже запущен или TProxyStartService вернул false.
     */
    fun start(tunFd: Int) {
        // fd=0 теоретически валиден, но для TUN это почти наверняка ошибка захвата.
        require(tunFd > 0) { "Некорректный файловый дескриптор TUN: $tunFd" }
        synchronized(lock) {
            check(!started) { "hev-socks5-tunnel уже запущен" }

            // Пишем YAML-конфиг во внутренний cacheDir перед передачей пути в JNI.
            writeConfigFile()
            val configPath = configFile.absolutePath

            // Подробный лог параметров помогает диагностировать запуск без утечки секретов:
            // здесь только loopback-адрес, порт, MTU и уровень логирования.
            AppLogger.i(
                TAG,
                "hev-socks5-tunnel: перед TProxyStartService: device=fd://$tunFd, " +
                    "socks5=$socksHost:$socksPort, mtu=$mtu, logLevel=$logLevel, " +
                    "config=$configPath (udp='tcp')"
            )
            AppLogger.flushFileLog()
            try {
                val ok = TProxyService.TProxyStartService(configPath, tunFd)
                if (!ok) {
                    throw IllegalStateException("TProxyStartService вернул false")
                }
                started = true
                ownedTunFd = tunFd
                AppLogger.i(
                    TAG,
                    "hev-socks5-tunnel: TProxyStartService успешно запущен " +
                        "(running=${TProxyService.TProxyIsRunning()}), fd=$tunFd"
                )
                AppLogger.flushFileLog()
            } catch (t: Throwable) {
                // Страховка от частично запущенного нативного потока: пытаемся корректно остановить.
                runCatching { TProxyService.TProxyStopService() }
                    .onFailure { stopError ->
                        AppLogger.w(
                            TAG,
                            "hev-socks5-tunnel: TProxyStopService при ошибке старта: " +
                                "${stopError.javaClass.simpleName}: ${stopError.message ?: "без сообщения"}",
                            stopError
                        )
                    }
                AppLogger.e(
                    TAG,
                    "hev-socks5-tunnel: ошибка запуска (fd=$tunFd, socks5=$socksHost:$socksPort, mtu=$mtu): " +
                        "${t.javaClass.simpleName}: ${t.message ?: "без сообщения"}",
                    t
                )
                AppLogger.flushFileLog()
                throw IllegalStateException(
                    "Не удалось запустить hev-socks5-tunnel (fd=$tunFd, socks5=$socksHost:$socksPort, mtu=$mtu)",
                    t
                )
            }
        }
    }

    /** Останавливает движок и закрывает принадлежавший ему TUN fd; безопасно повторно. */
    fun stop() {
        stopInternal(closeTunFd = true)
    }

    /**
     * Останавливает только нативный движок hev-socks5-tunnel, НЕ закрывая TUN fd.
     * Используется в SshVpnService, чтобы закрыть TUN последним шагом (после DNS-прокси).
     */
    fun stopTunnelOnly() {
        stopInternal(closeTunFd = false)
    }

    /**
     * Передаёт вызывающему код владение TUN fd, ранее принадлежавшим движку.
     * После вызова эта обёртка больше не закроет fd сама (возвращает -1, если fd нет).
     */
    fun takeOwnedTunFd(): Int = synchronized(lock) {
        val fd = ownedTunFd
        ownedTunFd = -1
        fd
    }

    private fun stopInternal(closeTunFd: Boolean) {
        synchronized(lock) {
            if (started) {
                started = false
                AppLogger.i(TAG, "hev-socks5-tunnel: остановка движка, вызов TProxyStopService()")
                // TProxyStopService синхронно джойнит нативный поток; ошибки не должны ронять сервис.
                runCatching { TProxyService.TProxyStopService() }
                    .onFailure { t ->
                        AppLogger.w(
                            TAG,
                            "hev-socks5-tunnel: TProxyStopService завершился ошибкой: " +
                                "${t.javaClass.simpleName}: ${t.message ?: "без сообщения"}",
                            t
                        )
                    }
            }
            // Закрываем TUN fd только по явному запросу: библиотека при внешнем fd его не закрывает.
            if (closeTunFd) closeOwnedTunFdLocked()
            // Удаляем временный конфиг из cacheDir, чтобы не оставлять лишних файлов.
            runCatching { configFile.delete() }
            AppLogger.flushFileLog()
        }
    }

    private fun closeOwnedTunFdLocked() {
        val fd = ownedTunFd
        ownedTunFd = -1
        if (fd >= 0) {
            runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
                .onFailure { t ->
                    AppLogger.w(
                        TAG,
                        "hev-socks5-tunnel: не удалось закрыть TUN fd=$fd: " +
                            "${t.javaClass.simpleName}: ${t.message ?: "без сообщения"}",
                        t
                    )
                }
        }
    }

    /** Генерирует валидный YAML-конфиг hev-socks5-tunnel и сохраняет его в cacheDir. */
    private fun writeConfigFile() {
        // Родительский каталог (cacheDir) обычно уже существует, но подстрахуемся.
        configFile.parentFile?.mkdirs()
        configFile.writeText(buildConfigYaml(mtu, socksHost, socksPort, logLevel))
    }

    companion object {
        private const val TAG = "HevSocks5TunnelEngine"
        const val DEFAULT_MTU = 1500
        const val DEFAULT_SOCKS_HOST = "127.0.0.1"
        const val DEFAULT_SOCKS_PORT = 10808
        // Допустимые уровни из hev-socks5-tunnel: debug, info, warn, error.
        const val DEFAULT_LOG_LEVEL = "warn"
        const val CONFIG_FILE_NAME = "hev-socks5-tunnel.yaml"
        private val ALLOWED_LOG_LEVELS = setOf("debug", "info", "warn", "error")

        /**
         * Формирует YAML-конфиг hev-socks5-tunnel.
         *
         * Task 18.1: SSH SOCKS5 (JSch) поддерживает только TCP, поэтому режим 'udp'
         * (UDP ASSOCIATE) приводил к потере DNS. Режим 'tcp' включает UDP-in-TCP:
         * hev-socks5-tunnel сам оборачивает UDP/DNS-датаграммы в TCP-кадры к локальному
         * SOCKS5-прокси, а тот отправляет DNS через SSH как DNS-over-TCP.
         */
        fun buildConfigYaml(
            mtu: Int,
            socksHost: String,
            socksPort: Int,
            logLevel: String
        ): String = buildString {
            appendLine("socks5:")
            appendLine("  address: $socksHost")
            appendLine("  port: $socksPort")
            appendLine("  udp: 'tcp'")
            appendLine("tunnel:")
            appendLine("  mtu: $mtu")
            appendLine("misc:")
            appendLine("  log-level: $logLevel")
        }
    }
}
