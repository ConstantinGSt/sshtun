package com.proxyssh.service.ssh

import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.service.network.NetworkEvent
import com.proxyssh.service.network.NetworkMonitor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger

class SshConnectionSupervisorTest {

    @Test
    fun reconnectsWithExponentialBackoffAfterNetworkLossKeepingReconnectingStatus() = runBlocking {
        val tunnel = FakeSshTunnel()
        val monitor = FakeNetworkMonitor(initialAvailable = true)
        val supervisor = SshConnectionSupervisor(
            tunnel = tunnel,
            networkMonitor = monitor,
            backoff = ReconnectBackoff(initialDelayMs = 60L, maxDelayMs = 240L),
            ioDispatcher = Dispatchers.Default,
            healthCheckIntervalMs = 60_000L
        )
        // Наблюдаем все переходы статуса, чтобы убедиться в отсутствии DISCONNECTED при реконнекте.
        val seenStatuses = Collections.synchronizedList(mutableListOf<ConnectionStatus>())
        val observer = launch(Dispatchers.Default) {
            supervisor.connectionStatus.collect { seenStatuses.add(it) }
        }
        try {
            supervisor.connect(profile(), ServerSecret.Password("test-pass"))
            assertEquals(ConnectionStatus.CONNECTED, supervisor.connectionStatus.value)
            monitor.awaitCollector()
            awaitUntil { seenStatuses.isNotEmpty() }
            val statusesBeforeLoss = seenStatuses.size

            // Сеть пропала: статус должен стать RECONNECTING, SSH-сессия закрывается.
            monitor.setAvailable(false)
            monitor.emit(NetworkEvent.Unavailable)
            awaitUntil { supervisor.connectionStatus.value == ConnectionStatus.RECONNECTING }
            awaitUntil { tunnel.disconnectCount.get() >= 1 }
            assertFalse(tunnel.isConnected)

            // Две неудачные попытки, затем успех: задержки 60мс + 120мс.
            tunnel.failuresRemaining = 2
            val startMs = System.currentTimeMillis()
            monitor.setAvailable(true)

            // Пока идёт backoff-ожидание после первой ошибки, статус остаётся RECONNECTING.
            awaitUntil { tunnel.connectCount.get() >= 2 }
            assertEquals(ConnectionStatus.RECONNECTING, supervisor.connectionStatus.value)

            awaitUntil { supervisor.connectionStatus.value == ConnectionStatus.CONNECTED }
            val elapsedMs = System.currentTimeMillis() - startMs

            // 1 первичный + 2 неудачных + 1 успешный.
            assertEquals(4, tunnel.connectCount.get())
            assertTrue("Ожидалась экспоненциальная задержка, прошло $elapsedMs мс", elapsedMs >= 150L)
            assertTrue(tunnel.isConnected)

            val statusesDuringReconnect = synchronized(seenStatuses) {
                seenStatuses.subList(statusesBeforeLoss, seenStatuses.size).toList()
            }
            assertFalse(
                "Во время реконнекта статус не должен сбрасываться в DISCONNECTED (Kill-Switch)",
                statusesDuringReconnect.contains(ConnectionStatus.DISCONNECTED)
            )
            assertTrue(statusesDuringReconnect.contains(ConnectionStatus.RECONNECTING))
        } finally {
            observer.cancel()
            supervisor.close()
        }
    }

    @Test
    fun reconnectsWhenNetworkSwitchesBetweenWifiAndMobile() = runBlocking {
        val tunnel = FakeSshTunnel()
        val monitor = FakeNetworkMonitor(initialAvailable = true)
        val supervisor = SshConnectionSupervisor(
            tunnel = tunnel,
            networkMonitor = monitor,
            backoff = ReconnectBackoff(initialDelayMs = 20L, maxDelayMs = 100L),
            ioDispatcher = Dispatchers.Default,
            healthCheckIntervalMs = 60_000L
        )
        try {
            supervisor.connect(profile(), ServerSecret.Password("test-pass"))
            monitor.awaitCollector()

            // Фиксируем текущую сеть (Wi-Fi).
            monitor.emit(NetworkEvent.Available(1))
            delay(100L)
            assertEquals(1, tunnel.connectCount.get())
            assertEquals(ConnectionStatus.CONNECTED, supervisor.connectionStatus.value)

            // Сеть сменилась (LTE): супервизор должен перезапустить SSH-сессию.
            monitor.emit(NetworkEvent.Available(2))
            awaitUntil { tunnel.connectCount.get() >= 2 }
            awaitUntil {
                supervisor.connectionStatus.value == ConnectionStatus.CONNECTED && tunnel.isConnected
            }

            assertEquals(2, tunnel.connectCount.get())
            assertTrue(tunnel.disconnectCount.get() >= 1)
        } finally {
            supervisor.close()
        }
    }

    @Test
    fun reconnectsWhenActiveSshSessionSilentlyDrops() = runBlocking {
        val tunnel = FakeSshTunnel()
        val monitor = FakeNetworkMonitor(initialAvailable = true)
        val supervisor = SshConnectionSupervisor(
            tunnel = tunnel,
            networkMonitor = monitor,
            backoff = ReconnectBackoff(initialDelayMs = 20L, maxDelayMs = 80L),
            ioDispatcher = Dispatchers.Default,
            healthCheckIntervalMs = 25L
        )
        try {
            supervisor.connect(profile(), ServerSecret.Password("test-pass"))
            assertEquals(ConnectionStatus.CONNECTED, supervisor.connectionStatus.value)

            // Имитируем обрыв, который JSch заметил по keep-alive (isConnected = false).
            tunnel.simulateDrop()
            awaitUntil { tunnel.connectCount.get() >= 2 }
            awaitUntil {
                supervisor.connectionStatus.value == ConnectionStatus.CONNECTED && tunnel.isConnected
            }
        } finally {
            supervisor.close()
        }
    }

    @Test
    fun explicitDisconnectStopsAutomaticReconnect() = runBlocking {
        val tunnel = FakeSshTunnel()
        val monitor = FakeNetworkMonitor(initialAvailable = true)
        val supervisor = SshConnectionSupervisor(
            tunnel = tunnel,
            networkMonitor = monitor,
            backoff = ReconnectBackoff(initialDelayMs = 20L, maxDelayMs = 80L),
            ioDispatcher = Dispatchers.Default,
            healthCheckIntervalMs = 25L
        )
        try {
            supervisor.connect(profile(), ServerSecret.Password("test-pass"))
            monitor.awaitCollector()

            monitor.setAvailable(false)
            monitor.emit(NetworkEvent.Unavailable)
            awaitUntil { supervisor.connectionStatus.value == ConnectionStatus.RECONNECTING }
            val connectsBeforeDisconnect = tunnel.connectCount.get()

            supervisor.disconnect()
            assertEquals(ConnectionStatus.DISCONNECTED, supervisor.connectionStatus.value)
            assertFalse(tunnel.isConnected)
            assertTrue(monitor.stopped)

            // Возвращение сети не должно запускать новую попытку после явного отключения.
            monitor.setAvailable(true)
            monitor.emit(NetworkEvent.Available(3))
            delay(250L)
            assertEquals(connectsBeforeDisconnect, tunnel.connectCount.get())
            assertEquals(ConnectionStatus.DISCONNECTED, supervisor.connectionStatus.value)
        } finally {
            supervisor.close()
        }
    }

    @Test
    fun initialConnectFailurePropagatesAndCleansUp() = runBlocking {
        val tunnel = FakeSshTunnel().apply { alwaysFail = true }
        val monitor = FakeNetworkMonitor(initialAvailable = true)
        val supervisor = SshConnectionSupervisor(
            tunnel = tunnel,
            networkMonitor = monitor,
            ioDispatcher = Dispatchers.Default,
            healthCheckIntervalMs = 60_000L
        )
        try {
            var thrown: Throwable? = null
            try {
                supervisor.connect(profile(), ServerSecret.Password("test-pass"))
            } catch (e: SshTunnelException) {
                thrown = e
            }
            assertTrue(thrown is SshTunnelException)
            assertEquals(ConnectionStatus.DISCONNECTED, supervisor.connectionStatus.value)
            assertTrue(monitor.stopped)
        } finally {
            supervisor.close()
        }
    }

    private suspend fun awaitUntil(
        timeoutMs: Long = 5_000L,
        condition: () -> Boolean
    ) {
        withTimeout(timeoutMs) {
            while (!condition()) {
                delay(10L)
            }
        }
    }

    private fun profile() = ServerProfile(
        id = 1L,
        host = "127.0.0.1",
        port = 2222,
        username = "tester",
        authType = AuthType.PASSWORD
    )

    /** Фейковый SSH-туннель без сети: позволяет управлять успехом/ошибками и считать вызовы. */
    private class FakeSshTunnel : SshTunnel {
        private val _status = MutableStateFlow(ConnectionStatus.DISCONNECTED)
        override val connectionStatus: StateFlow<ConnectionStatus> = _status

        @Volatile
        private var connected = false
        override val isConnected: Boolean
            get() = connected

        @Volatile
        var failuresRemaining: Int = 0

        @Volatile
        var alwaysFail: Boolean = false

        val connectCount = AtomicInteger(0)
        val disconnectCount = AtomicInteger(0)

        override suspend fun connect(profile: ServerProfile, secret: ServerSecret) {
            connectCount.incrementAndGet()
            val shouldFail = alwaysFail || failuresRemaining > 0
            if (shouldFail) {
                if (failuresRemaining > 0) failuresRemaining -= 1
                connected = false
                _status.value = ConnectionStatus.DISCONNECTED
                throw SshTunnelException("Тестовый сбой подключения")
            }
            connected = true
            _status.value = ConnectionStatus.CONNECTED
        }

        override suspend fun disconnect() {
            disconnectCount.incrementAndGet()
            connected = false
            _status.value = ConnectionStatus.DISCONNECTED
        }

        /** Имитация «тихой» смерти сессии, обнаруженной health-check. */
        fun simulateDrop() {
            connected = false
            _status.value = ConnectionStatus.DISCONNECTED
        }
    }

    /** Фейковый монитор сети для JVM-тестов. */
    private class FakeNetworkMonitor(initialAvailable: Boolean) : NetworkMonitor {
        private val _isNetworkAvailable = MutableStateFlow(initialAvailable)
        override val isNetworkAvailable: StateFlow<Boolean> = _isNetworkAvailable

        private val _events = MutableSharedFlow<NetworkEvent>(extraBufferCapacity = 32)
        override val events: Flow<NetworkEvent> = _events

        @Volatile
        var started: Boolean = false

        @Volatile
        var stopped: Boolean = false

        override fun start() {
            started = true
        }

        override fun stop() {
            stopped = true
        }

        fun setAvailable(value: Boolean) {
            _isNetworkAvailable.value = value
        }

        /** Ждёт, пока супервизор подпишется на события, чтобы emit не потерялся. */
        suspend fun awaitCollector() {
            _events.subscriptionCount.first { it > 0 }
        }

        suspend fun emit(event: NetworkEvent) {
            _events.emit(event)
        }
    }
}
