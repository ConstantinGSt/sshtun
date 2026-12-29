package com.proxyssh.service.ssh

import com.jcraft.jsch.Identity
import com.jcraft.jsch.JSch
import com.jcraft.jsch.JSchException
import com.jcraft.jsch.KeyPair
import com.jcraft.jsch.Session
import com.jcraft.jsch.UserInfo
import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.domain.repository.ServerRepository
import com.proxyssh.domain.validation.HostValidator
import com.proxyssh.util.AppLogger
import com.proxyssh.util.NetworkEventKind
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
            // Task 22.1: фиксируем ожидаемое прямое исходящее соединение процесса (SSH к профилю).
            // Реальный host/port пользователя маскируется внутри AppLogger.
            AppLogger.recordNetworkEvent(
                kind = NetworkEventKind.SSH_DIRECT,
                destinationHost = profile.host,
                destinationPort = profile.port,
                protocol = "TCP",
                via = "DIRECT_TCP",
                note = "SSH session to user-selected server"
            )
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
        // Task 13.2: обрезаем случайные пробелы/переносы строк из полей ввода,
        // иначе JSch получит невалидный хост/логин и сервер отклонит подключение.
        require(HostValidator.isValidHost(profile.host.trim())) {
            "Некорректный адрес SSH-сервера"
        }
        require(profile.port in 1..65535) { "Некорректный порт SSH-сервера" }
        require(profile.username.trim().isNotEmpty()) { "Имя пользователя SSH не должно быть пустым" }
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
        // Task 13.2: нормализуем хост и логин, чтобы пробелы из формы не ломали подключение.
        val host = profile.host.trim()
        val username = profile.username.trim()
        var createdSession: Session? = null
        var addedIdentity: Identity? = null
        try {
            if (secret is ServerSecret.PrivateKey) {
                val keyBytes = secret.privateKey.toByteArray(Charsets.UTF_8)
                // Пустую passphrase считаем отсутствующей (как и делает UI для незашифрованных ключей).
                val passphraseBytes = secret.passphrase
                    ?.takeIf { it.isNotEmpty() }
                    ?.toByteArray(Charsets.UTF_8)
                try {
                    // Task 13.2: сначала загружаем ключ через KeyPair.load в память,
                    // проверяем тип/отпечаток и расшифровываем его при необходимости.
                    val keyPair = loadPrivateKey(jsch, keyBytes, passphraseBytes)
                    // В jsch 0.2.21 KeyPair не реализует Identity напрямую, поэтому оборачиваем
                    // его тонким адаптером и передаём в JSch вместе с passphrase (всё в памяти).
                    val identity = KeyPairIdentity(keyPair, IDENTITY_NAME)
                    addedIdentity = identity
                    jsch.addIdentity(identity, passphraseBytes)
                } finally {
                    // Стираем промежуточные копии секрета после передачи в JSch.
                    keyBytes.fill(0)
                    passphraseBytes?.fill(0)
                }
            }

            val newSession = jsch.getSession(username, host, profile.port)
            createdSession = newSession

            // Task 20.1: кастомную SocketFactory с VpnService.protect() убрали:
            // на момент подключения SSH TUN ещё не создан через Builder.establish(),
            // поэтому protect() возвращал false. Защита от петли обеспечивается
            // VpnService.Builder.addDisallowedApplication(packageName) в SshVpnService.

            // ВАЖНО (security): полноценной проверки host key пока нет, поэтому StrictHostKeyChecking
            // отключён ради работоспособности на Android. Это оставляет риск MITM; позже нужен
            // собственный HostKeyRepository с pinning ключа сервера.
            newSession.setConfig("StrictHostKeyChecking", "no")
            newSession.setTimeout(connectTimeoutMs)
            // Task 13.2: явный приоритет алгоритмов ключей (ED25519 первым) для клиента и сервера.
            applyPreferredKeyAlgorithms(newSession)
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

            return newSession
        } catch (e: Exception) {
            runCatching { createdSession?.disconnect() }
            throw e
        } finally {
            // После успешной авторизации (или ошибки) убираем приватный ключ из JSch
            // и освобождаем его память, чтобы секрет не оставался в репозитории identity.
            removeIdentityQuietly(jsch, addedIdentity)
        }
    }

    /**
     * Загружает приватный ключ в память через [KeyPair.load], логирует безопасные
     * метаданные (тип и SHA256-отпечаток публичной части) и расшифровывает passphrase.
     */
    // Task 13.3: internal вместо private, чтобы unit-тест проверял реальный путь
    // загрузки OpenSSH ED25519-ключа через KeyPair.load (без дублирования логики).
    internal fun loadPrivateKey(
        jsch: JSch,
        keyBytes: ByteArray,
        passphraseBytes: ByteArray?
    ): KeyPair {
        val keyPair = try {
            // Task 13.2: второй аргумент null — публичный ключ извлекается из приватного.
            KeyPair.load(jsch, keyBytes, null)
        } catch (e: JSchException) {
            // Исходное сообщение JSch может содержать детали ключа — не пробрасываем его в текст.
            throw SshTunnelException("Не удалось разобрать приватный SSH-ключ", e)
        }
        try {
            // Тип и отпечаток публичной части безопасны для лога (приватные байты не выводятся).
            AppLogger.i(
                TAG,
                "Приватный ключ загружен: тип=${keyPair.keyTypeString}, SHA256=${keyPair.fingerPrint}"
            )
            if (keyPair.isEncrypted) {
                if (passphraseBytes == null) {
                    throw SshTunnelException("Приватный ключ зашифрован, но passphrase не указана")
                }
                if (!keyPair.decrypt(passphraseBytes)) {
                    throw SshTunnelException("Не удалось расшифровать приватный ключ: неверная passphrase")
                }
                AppLogger.i(TAG, "Приватный SSH-ключ расшифрован")
            }
            return keyPair
        } catch (e: Exception) {
            // При ошибке сразу освобождаем частично загруженный ключ.
            runCatching { keyPair.dispose() }
            throw e
        }
    }

    /** Удаляет ключ из identity-репозитория JSch и очищает его память. */
    private fun removeIdentityQuietly(jsch: JSch, identity: Identity?) {
        if (identity == null) return
        // removeIdentity использует публичный blob, поэтому вызывается до clear().
        runCatching { jsch.removeIdentity(identity) }
        runCatching { identity.clear() }
    }

    /**
     * Применяет приоритетный список алгоритмов ключей для клиентской аутентификации
     * и проверки host key. Вынесено отдельно для проверки в unit-тестах.
     */
    internal fun applyPreferredKeyAlgorithms(jschSession: Session) {
        // Клиентские ключи: ED25519, затем ECDSA и RSA (SHA-2 в приоритете).
        jschSession.setConfig("PubkeyAcceptedAlgorithms", PREFERRED_KEY_ALGORITHMS)
        // Ключи сервера: тот же приоритет, чтобы ED25519-host-key не игнорировался.
        jschSession.setConfig("server_host_key", PREFERRED_KEY_ALGORITHMS)
    }

    /**
     * Адаптер [KeyPair] -> [Identity]: в JSch 0.2.21 [KeyPair] не реализует [Identity],
     * а `addIdentity(KeyPair, ...)` отсутствует. Адаптер позволяет передать уже
     * загруженный и расшифрованный ключ в JSch без повторного парсинга.
     */
    private class KeyPairIdentity(
        private val keyPair: KeyPair,
        private val identityName: String
    ) : Identity {
        override fun setPassphrase(passphrase: ByteArray?): Boolean = keyPair.decrypt(passphrase)
        override fun getPublicKeyBlob(): ByteArray = keyPair.publicKeyBlob
        override fun getSignature(data: ByteArray): ByteArray = keyPair.getSignature(data)
        override fun getSignature(data: ByteArray, algorithm: String?): ByteArray =
            keyPair.getSignature(data, algorithm)
        // Алгоритм ключа (например, ssh-ed25519) берётся из загруженного KeyPair.
        override fun getAlgName(): String = keyPair.keyTypeString
        override fun getName(): String = identityName
        override fun isEncrypted(): Boolean = keyPair.isEncrypted
        override fun clear() = keyPair.dispose()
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

        /** Task 13.2: приоритетный список алгоритмов ключей (ED25519 -> ECDSA -> RSA). */
        internal const val PREFERRED_KEY_ALGORITHMS =
            "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521," +
                "rsa-sha2-512,rsa-sha2-256,ssh-rsa"

        private const val IDENTITY_NAME = "proxyssh-key"
        private const val TAG = "SshTunnel"
    }
}
