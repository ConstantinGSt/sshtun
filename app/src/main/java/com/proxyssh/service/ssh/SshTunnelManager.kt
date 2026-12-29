package com.proxyssh.service.ssh

import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import com.jcraft.jsch.UserInfo
import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.domain.repository.ServerRepository
import com.proxyssh.domain.validation.HostValidator
import com.proxyssh.util.AppLogger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.Security

/** Ошибка установки SSH-соединения или запуска локального SOCKS5-прокси. */
class SshTunnelException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Управляет SSH-сессией JSch и локальным SOCKS5-прокси на 127.0.0.1:10808.
 *
 * - Поддерживает подключение по IPv4, IPv6 и доменному имени на любой порт 1..65535.
 * - Пароль и приватный ключ передаются в JSch только из памяти; ключ никогда не пишется на диск.
 * - Секреты и адреса серверов не логируются и не попадают в тексты исключений.
 * - Все блокирующие сетевые операции выполняются строго на [Dispatchers.IO].
 *
 * @param localSocksHost адрес прослушивания локального SOCKS5 (только loopback).
 * @param localSocksPort порт локального SOCKS5 для tun2socks (по умолчанию 10808).
 * @param connectTimeoutMs таймаут TCP-подключения SSH и открытия direct-tcpip-каналов.
 * @param serverRepository репозиторий профилей; используется для блокировки секрета
 *   (`markServerAsVerified`) после первой успешной авторизации.
 */
class SshTunnelManager(
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    val localSocksHost: String = DEFAULT_SOCKS_HOST,
    val localSocksPort: Int = DEFAULT_SOCKS_PORT,
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val serverRepository: ServerRepository? = null
) : SshTunnel {
    init {
        // Прокси должен быть доступен только с loopback, иначе туннель откроется наружу.
        require(localSocksHost == "127.0.0.1" || localSocksHost == "::1") {
            "Локальный SOCKS5-прокси должен слушать только loopback-адрес"
        }
        require(localSocksPort in 1..65535) { "Некорректный порт локального SOCKS5-прокси" }
        require(connectTimeoutMs > 0) { "Таймаут подключения должен быть положительным" }
        // Task 13.1: на Android < 13 нет реализации EdDSA в java.security,
        // поэтому JSch пропускает ED25519-ключи без явного провайдера BouncyCastle.
        ensureBouncyCastleProviderRegistered()
    }

    private val mutex = Mutex()
    private val _connectionStatus = MutableStateFlow(ConnectionStatus.DISCONNECTED)

    /** Наблюдаемое состояние SSH-туннеля. */
    override val connectionStatus: StateFlow<ConnectionStatus> = _connectionStatus.asStateFlow()

    @Volatile
    private var session: Session? = null

    @Volatile
    private var socksProxy: LocalSocks5Proxy? = null

    /** true, когда SSH-сессия активна и локальный SOCKS5-прокси принимает подключения. */
    override val isConnected: Boolean
        get() = session?.isConnected == true && socksProxy?.isRunning == true

    /**
     * Устанавливает SSH-сессию и поднимает локальный SOCKS5-прокси.
     * Предыдущее активное соединение при этом корректно закрывается.
     *
     * @throws IllegalArgumentException при некорректном профиле или несовпадении типа секрета.
     * @throws SshTunnelException при сетевой ошибке, ошибке авторизации или занятом порту.
     */
    override suspend fun connect(profile: ServerProfile, secret: ServerSecret): Unit =
        withContext(ioDispatcher) {
            // Логируем только этапы, без адресов/логинов/секретов (защита от утечки).
            AppLogger.i(TAG, "Инициализация SSH-подключения (тип авторизации: ${profile.authType})")
            validateCredentials(profile, secret)
            AppLogger.i(TAG, "Параметры профиля и секрет прошли проверку")
            mutex.withLock {
                disconnectInternal()
                _connectionStatus.value = ConnectionStatus.CONNECTING

                var newSession: Session? = null
                var newProxy: LocalSocks5Proxy? = null
                try {
                    AppLogger.i(TAG, "TCP-подключение к SSH-серверу...")
                    newSession = createAndConnectSession(profile, secret)
                    AppLogger.i(TAG, "SSH-сессия установлена, аутентификация выполнена")
                    AppLogger.i(TAG, "Запуск локального SOCKS5-прокси на $localSocksHost:$localSocksPort ...")
                    newProxy = LocalSocks5Proxy(
                        session = newSession,
                        bindHost = localSocksHost,
                        bindPort = localSocksPort,
                        ioDispatcher = ioDispatcher,
                        connectTimeoutMs = connectTimeoutMs
                    )
                    newProxy.start()
                    AppLogger.i(TAG, "Локальный SOCKS5-прокси запущен")

                    // Авторизация и прокси подняты: фиксируем успех в репозитории,
                    // чтобы залочить пароль/ключ (после ошибки записи соединение откатится).
                    lockSecretAfterFirstConnect(profile)

                    session = newSession
                    socksProxy = newProxy
                    _connectionStatus.value = ConnectionStatus.CONNECTED
                    AppLogger.i(TAG, "SSH-туннель успешно подключён")
                } catch (e: CancellationException) {
                    // При отмене корутины не оставляем полуоткрытую сессию/сокет.
                    AppLogger.w(TAG, "Подключение SSH отменено")
                    cleanupQuietly(newProxy, newSession)
                    _connectionStatus.value = ConnectionStatus.DISCONNECTED
                    throw e
                } catch (e: Exception) {
                    cleanupQuietly(newProxy, newSession)
                    _connectionStatus.value = ConnectionStatus.DISCONNECTED
                    // Не логируем исходное исключение напрямую в message (может содержать секреты),
                    // но передаём throwable в AppLogger, где оно будет санитизировано.
                    AppLogger.e(TAG, "Ошибка подключения SSH: ${e.javaClass.simpleName}", e)
                    if (e is SshTunnelException) throw e
                    throw SshTunnelException("Не удалось подключиться к SSH-серверу", e)
                }
            }
        }

    /** Закрывает локальный SOCKS5-прокси и SSH-сессию. Безопасно вызывать повторно. */
    override suspend fun disconnect() {
        withContext(ioDispatcher) {
            mutex.withLock {
                AppLogger.i(TAG, "Отключение SSH-туннеля и локального SOCKS5-прокси")
                disconnectInternal()
                _connectionStatus.value = ConnectionStatus.DISCONNECTED
                AppLogger.i(TAG, "SSH-туннель отключён")
            }
        }
    }

    /**
     * Помечает профиль как проверенный после первой успешной авторизации.
     * Вынесено в отдельный метод, чтобы логику можно было покрыть unit-тестом
     * без реального SSH-сервера.
     */
    internal suspend fun lockSecretAfterFirstConnect(profile: ServerProfile) {
        // Несохранённый профиль (id = 0) залочить в БД невозможно и не нужно.
        if (profile.id <= 0L) return
        // Повторные реконнекты уже залоченного профиля не требуют лишней записи в БД.
        if (profile.isLocked) return
        // Репозиторий может отсутствовать только в изолированных тестах/сценариях без БД.
        serverRepository?.markServerAsVerified(profile.id)
        AppLogger.i(TAG, "Профиль подтверждён первой успешной авторизацией: секрет помечен как залоченный")
    }

    private fun disconnectInternal() {
        runCatching { socksProxy?.stop() }
        socksProxy = null
        runCatching { session?.disconnect() }
        session = null
    }

    private fun cleanupQuietly(proxy: LocalSocks5Proxy?, sshSession: Session?) {
        runCatching { proxy?.stop() }
        runCatching { sshSession?.disconnect() }
    }

    private fun validateCredentials(profile: ServerProfile, secret: ServerSecret) {
        require(HostValidator.isValidHost(profile.host)) {
            "Некорректный адрес SSH-сервера"
        }
        require(profile.port in 1..65535) { "Некорректный порт SSH-сервера" }
        require(profile.username.isNotBlank()) { "Имя пользователя SSH не должно быть пустым" }
        when (profile.authType) {
            AuthType.PASSWORD -> {
                require(secret is ServerSecret.Password) {
                    "Для парольной авторизации требуется пароль"
                }
                require(secret.password.isNotEmpty()) { "Пароль не должен быть пустым" }
            }
            AuthType.KEY -> {
                require(secret is ServerSecret.PrivateKey) {
                    "Для авторизации по ключу требуется приватный ключ"
                }
                require(secret.privateKey.isNotBlank()) {
                    "Приватный ключ не должен быть пустым"
                }
            }
        }
    }

    private fun createAndConnectSession(profile: ServerProfile, secret: ServerSecret): Session {
        val jsch = JSch()
        val host = profile.host.trim()
        var createdSession: Session? = null
        try {
            if (secret is ServerSecret.PrivateKey) {
                val keyBytes = secret.privateKey.toByteArray(Charsets.UTF_8)
                val passphraseBytes = secret.passphrase?.toByteArray(Charsets.UTF_8)
                try {
                    // JSch принимает ключ и passphrase как ByteArray из памяти, без временных файлов.
                    jsch.addIdentity(IDENTITY_NAME, keyBytes, null, passphraseBytes)
                } finally {
                    // Стираем промежуточные копии секрета после передачи в JSch.
                    keyBytes.fill(0)
                    passphraseBytes?.fill(0)
                }
            }

            val newSession = jsch.getSession(profile.username, host, profile.port)
            createdSession = newSession

            // ВАЖНО (security): полноценной проверки host key пока нет, поэтому StrictHostKeyChecking
            // отключён ради работоспособности на Android. Это оставляет риск MITM; позже нужен
            // собственный HostKeyRepository с pinning ключа сервера.
            newSession.setConfig("StrictHostKeyChecking", "no")
            newSession.setTimeout(connectTimeoutMs)
            // Агрессивный keep-alive: при «тишине» 2 интервала (10 сек) JSch разорвёт мёртвую сессию,
            // после чего SshConnectionSupervisor инициирует переподключение.
            applyKeepAliveSettings(newSession)

            when (secret) {
                is ServerSecret.Password -> {
                    newSession.setPassword(secret.password)
                    newSession.setConfig("PreferredAuthentications", "password,keyboard-interactive")
                    // Некоторые серверы используют keyboard-interactive вместо password.
                    newSession.setUserInfo(PasswordUserInfo(secret.password))
                }
                is ServerSecret.PrivateKey -> {
                    newSession.setConfig("PreferredAuthentications", "publickey")
                }
            }

            newSession.connect(connectTimeoutMs)
            if (!newSession.isConnected) {
                throw SshTunnelException("SSH-сессия не перешла в состояние connected")
            }

            // После успешной авторизации убираем приватный ключ из identity-репозитория JSch.
            if (secret is ServerSecret.PrivateKey) {
                runCatching { jsch.removeIdentity(IDENTITY_NAME) }
            }
            return newSession
        } catch (e: Exception) {
            runCatching { createdSession?.disconnect() }
            if (secret is ServerSecret.PrivateKey) {
                runCatching { jsch.removeIdentity(IDENTITY_NAME) }
            }
            throw e
        }
    }

    /**
     * Применяет keep-alive настройки JSch.
     * Вынесено в отдельный метод, чтобы проверить значения в unit-тесте без реального подключения.
     */
    internal fun applyKeepAliveSettings(jschSession: Session) {
        // Интервал отправки keep-alive пакетов — 5 секунд.
        jschSession.setServerAliveInterval(SERVER_ALIVE_INTERVAL_MS)
        // Разрыв сессии после 2 неотвеченных интервалов (10 секунд тишины).
        jschSession.setServerAliveCountMax(SERVER_ALIVE_COUNT_MAX)
    }

    /** Поставщик пароля для keyboard-interactive; значения не логируются. */
    private class PasswordUserInfo(private val password: String) : UserInfo {
        override fun getPassphrase(): String? = null
        override fun getPassword(): String = password
        override fun promptPassword(message: String?): Boolean = true
        override fun promptPassphrase(message: String?): Boolean = false
        override fun promptYesNo(message: String?): Boolean = false
        override fun showMessage(message: String?) = Unit
    }

    companion object {
        /**
         * Идемпотентно регистрирует BouncyCastleProvider в глобальном списке JCA-провайдеров.
         * Синхронизация защищает от гонки при одновременном создании нескольких менеджеров.
         */
        internal fun ensureBouncyCastleProviderRegistered() {
            synchronized(SshTunnelManager::class.java) {
                // Повторная регистрация не нужна и может создать дубликат/ошибку.
                if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                    Security.addProvider(BouncyCastleProvider())
                }
            }
        }

        const val DEFAULT_SOCKS_HOST = "127.0.0.1"
        const val DEFAULT_SOCKS_PORT = 10808
        const val DEFAULT_CONNECT_TIMEOUT_MS = 15_000
        const val SERVER_ALIVE_INTERVAL_MS = 5_000
        const val SERVER_ALIVE_COUNT_MAX = 2
        private const val IDENTITY_NAME = "proxyssh-key"
        private const val TAG = "SshTunnel"
    }
}
