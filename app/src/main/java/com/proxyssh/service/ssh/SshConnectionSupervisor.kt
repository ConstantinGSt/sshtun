package com.proxyssh.service.ssh

import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.service.network.NetworkEvent
import com.proxyssh.service.network.NetworkMonitor
import com.proxyssh.util.AppLogger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Супервизор устойчивости SSH-туннеля (Task 4.3):
 * - слушает [NetworkMonitor] и при потере/смене сети (Wi-Fi <-> LTE/5G) перезапускает SSH-сессию;
 * - при мёртвой сессии (не прошёл keep-alive) переподключается;
 * - использует экспоненциальный backoff [ReconnectBackoff] (1с, 2с, 4с...);
 * - НЕ переводит статус в DISCONNECTED при реконнекте: остаётся RECONNECTING.
 *
 * Kill-Switch контракт для будущего SshVpnService: пока статус RECONNECTING, сервис обязан
 * держать VpnService/TUN поднятым, а закрытый локальный SOCKS5-прокси гарантирует, что трафик
 * отбрасывается (fail-closed), а не утекает в физический интерфейс. Полный останов выполняет
 * только явный вызов [disconnect].
 *
 * Секреты хранятся в памяти только на время активной сессии и очищаются при [disconnect].
 *
 * @param tunnel низкоуровневый SSH-туннель (в проде [SshTunnelManager]).
 * @param networkMonitor мониторинг активной сети устройства.
 * @param backoff стратегия экспоненциальной задержки.
 * @param ioDispatcher диспетчер для всех сетевых операций (строго IO).
 * @param healthCheckIntervalMs период проверки живости SSH-сессии.
 */
class SshConnectionSupervisor(
    private val tunnel: SshTunnel,
    private val networkMonitor: NetworkMonitor,
    private val backoff: ReconnectBackoff = ReconnectBackoff(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val healthCheckIntervalMs: Long = DEFAULT_HEALTH_CHECK_INTERVAL_MS
) {
    init {
        require(healthCheckIntervalMs > 0L) { "Интервал health-check должен быть положительным" }
    }

    // Собственный scope супервизора: переживает отдельные попытки реконнекта,
    // но отменяется в shutdown().
    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)

    // Сериализует connect/disconnect, чтобы не допустить одновременного поднятия двух сессий.
    private val lifecycleMutex = Mutex()

    private val _connectionStatus = MutableStateFlow(ConnectionStatus.DISCONNECTED)

    /** Наблюдаемое состояние туннеля с учётом реконнекта (включая RECONNECTING). */
    val connectionStatus: StateFlow<ConnectionStatus> = _connectionStatus.asStateFlow()

    // Креды активной сессии в памяти; null — сессия не активна (VPN можно останавливать).
    @Volatile
    private var activeCredentials: Pair<ServerProfile, ServerSecret>? = null

    // Последняя известная активная сеть: по смене networkId определяем Wi-Fi <-> Mobile.
    @Volatile
    private var lastNetworkId: Int? = null

    private var networkEventsJob: Job? = null
    private var healthCheckJob: Job? = null
    private var reconnectJob: Job? = null

    /**
     * Устанавливает SSH-сессию и запускает мониторинг сети/health-check.
     * Ошибка первичного подключения пробрасывается вызывающему (как в [SshTunnelManager]).
     */
    suspend fun connect(profile: ServerProfile, secret: ServerSecret): Unit =
        withContext(ioDispatcher) {
            lifecycleMutex.withLock {
                // Закрываем предыдущую сессию и фоновые задачи перед новым подключением.
                cancelInternalJobs()
                withContext(NonCancellable) { runCatching { tunnel.disconnect() } }
                networkMonitor.stop()
                lastNetworkId = null

                activeCredentials = profile to secret
                _connectionStatus.value = ConnectionStatus.CONNECTING
                AppLogger.i(TAG, "Супервизор: запуск подключения SSH и мониторинга сети")

                try {
                    networkMonitor.start()
                    networkEventsJob = scope.launch {
                        networkMonitor.events.collect { event -> handleNetworkEvent(event) }
                    }
                    healthCheckJob = scope.launch { runHealthChecks() }

                    tunnel.connect(profile, secret)
                    backoff.reset()
                    // Если за время connect пользователь успел вызвать disconnect, не выставляем CONNECTED.
                    if (activeCredentials != null) {
                        _connectionStatus.value = ConnectionStatus.CONNECTED
                        AppLogger.i(TAG, "Супервизор: соединение установлено, health-check активен")
                    } else {
                        withContext(NonCancellable) { runCatching { tunnel.disconnect() } }
                    }
                } catch (e: CancellationException) {
                    AppLogger.w(TAG, "Супервизор: подключение отменено")
                    resetLocked()
                    throw e
                } catch (e: Exception) {
                    AppLogger.e(TAG, "Супервизор: ошибка первичного подключения: ${e.javaClass.simpleName}", e)
                    resetLocked()
                    throw e
                }
            }
        }

    /** Явное отключение: останавливает реконнект, мониторинг и закрывает SSH-сессию. */
    suspend fun disconnect() {
        withContext(ioDispatcher) {
            lifecycleMutex.withLock {
                resetLocked()
            }
        }
    }

    /** Полный останов супервизора: отключает сессию (если активна) и отменяет scope. */
    suspend fun shutdown() {
        disconnect()
        scope.cancel()
    }

    /** Отменяет фоновые задачи без suspend-операций (используется в тестах/финализации). */
    fun close() {
        activeCredentials = null
        cancelInternalJobs()
        networkMonitor.stop()
        scope.cancel()
    }

    private suspend fun resetLocked() {
        activeCredentials = null
        lastNetworkId = null
        cancelInternalJobs()
        networkMonitor.stop()
        withContext(NonCancellable) {
            runCatching { tunnel.disconnect() }
        }
        _connectionStatus.value = ConnectionStatus.DISCONNECTED
    }

    private fun cancelInternalJobs() {
        reconnectJob?.cancel()
        reconnectJob = null
        healthCheckJob?.cancel()
        healthCheckJob = null
        networkEventsJob?.cancel()
        networkEventsJob = null
    }

    /**
     * Обрабатывает события сети. Доступность сети всегда фиксируется, а реконнект
     * запускается только для активной сессии (CONNECTED/RECONNECTING).
     */
    private fun handleNetworkEvent(event: NetworkEvent) {
        if (activeCredentials == null) return
        when (event) {
            is NetworkEvent.Available -> {
                val previousNetworkId = lastNetworkId
                lastNetworkId = event.networkId
                // Смена идентификатора сети = переключение Wi-Fi <-> Mobile Data.
                if (previousNetworkId != null && previousNetworkId != event.networkId) {
                    AppLogger.w(TAG, "Супервизор: смена сети (Wi-Fi <-> Mobile), требуется реконнект")
                    requestReconnectIfActive(resetBackoff = true)
                } else {
                    AppLogger.i(TAG, "Супервизор: сеть доступна")
                }
            }
            NetworkEvent.Unavailable -> {
                lastNetworkId = null
                AppLogger.w(TAG, "Супервизор: сеть потеряна, ожидаем восстановления")
                requestReconnectIfActive(resetBackoff = true)
            }
        }
    }

    private fun requestReconnectIfActive(resetBackoff: Boolean) {
        val status = _connectionStatus.value
        if (status != ConnectionStatus.CONNECTED && status != ConnectionStatus.RECONNECTING) return
        triggerReconnect(resetBackoff)
    }

    /**
     * Запускает (или перезапускает) цикл реконнекта. Старая SSH-сессия немедленно закрывается,
     * но статус остаётся RECONNECTING — VpnService не должен останавливаться (Kill-Switch).
     */
    @Synchronized
    private fun triggerReconnect(resetBackoff: Boolean) {
        if (activeCredentials == null) return
        _connectionStatus.value = ConnectionStatus.RECONNECTING
        if (resetBackoff) backoff.reset()
        AppLogger.w(TAG, "Супервизор: реконнект SSH (resetBackoff=$resetBackoff)")

        // Предыдущий цикл мог висеть в задержке/подключении — отменяем и стартуем заново.
        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            withContext(NonCancellable) {
                runCatching { tunnel.disconnect() }
            }
            reconnectLoop()
        }
    }

    private suspend fun reconnectLoop() {
        while (currentCoroutineContext().isActive) {
            val credentials = activeCredentials ?: return

            // Ждём восстановления сети без busy-loop и без лишних попыток подключения.
            if (!networkMonitor.isNetworkAvailable.value) {
                _connectionStatus.value = ConnectionStatus.RECONNECTING
                networkMonitor.isNetworkAvailable.first { it }
            }
            // Пользователь мог отключиться, пока мы ждали сеть.
            if (activeCredentials == null) return

            try {
                // ВАЖНО: SshTunnelManager.connect сам закрывает старую сессию/прокси,
                // поэтому все сетевые операции проходят строго на ioDispatcher.
                AppLogger.i(TAG, "Супервизор: попытка реконнекта SSH...")
                tunnel.connect(credentials.first, credentials.second)
                if (activeCredentials == null) {
                    withContext(NonCancellable) { runCatching { tunnel.disconnect() } }
                    return
                }
                backoff.reset()
                _connectionStatus.value = ConnectionStatus.CONNECTED
                AppLogger.i(TAG, "Супервизор: реконнект успешен")
                return
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // Ошибка сети/авторизации/занятого порта: держим RECONNECTING и ждём backoff.
                val delayMs = backoff.nextDelayMillis()
                AppLogger.w(TAG, "Супервизор: реконнект не удался (${e.javaClass.simpleName}), повтор через ${delayMs}мс")
                _connectionStatus.value = ConnectionStatus.RECONNECTING
                delay(delayMs)
            }
        }
    }

    private suspend fun runHealthChecks() {
        while (currentCoroutineContext().isActive) {
            delay(healthCheckIntervalMs)
            // JSch при неотвеченном keep-alive помечает сессию отключённой; ловим это здесь.
            if (_connectionStatus.value == ConnectionStatus.CONNECTED && !tunnel.isConnected) {
                triggerReconnect(resetBackoff = false)
            }
        }
    }

    companion object {
        /** Период проверки живости SSH-сессии (меньше 10-секундного keep-alive таймаута). */
        const val DEFAULT_HEALTH_CHECK_INTERVAL_MS = 1_000L
        private const val TAG = "SshSupervisor"
    }
}
