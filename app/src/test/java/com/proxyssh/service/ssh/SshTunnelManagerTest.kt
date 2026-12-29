package com.proxyssh.service.ssh

import com.jcraft.jsch.JSch
import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.domain.repository.ServerRepository
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SshTunnelManagerTest {

    @Test
    fun rejectsInvalidHostBeforeNetworkAccess() = runBlocking {
        val manager = SshTunnelManager()
        val profile = profile(host = "bad_host")
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { manager.connect(profile, ServerSecret.Password("test-pass")) }
        }
        assertFalse(manager.isConnected)
        assertEquals(ConnectionStatus.DISCONNECTED, manager.connectionStatus.value)
        manager.disconnect()
    }

    @Test
    fun rejectsSecretTypeMismatch() = runBlocking {
        val manager = SshTunnelManager()
        val passwordProfile = profile(authType = AuthType.PASSWORD)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking {
                manager.connect(passwordProfile, ServerSecret.PrivateKey("dummy-key"))
            }
        }

        val keyProfile = profile(authType = AuthType.KEY)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking {
                manager.connect(keyProfile, ServerSecret.Password("dummy-pass"))
            }
        }
        assertEquals(ConnectionStatus.DISCONNECTED, manager.connectionStatus.value)
        manager.disconnect()
    }

    @Test
    fun rejectsNonLoopbackSocksHost() {
        assertThrows(IllegalArgumentException::class.java) {
            SshTunnelManager(localSocksHost = "0.0.0.0")
        }
    }

    @Test
    fun configuresAggressiveServerAliveKeepAlive() {
        val manager = SshTunnelManager()
        // Сессия JSch без connect(): проверяем только применение keep-alive настроек.
        val session = JSch().getSession("tester", "127.0.0.1", 2222)

        manager.applyKeepAliveSettings(session)

        assertEquals(5_000, session.serverAliveInterval)
        assertEquals(2, session.serverAliveCountMax)
        assertEquals(5_000, SshTunnelManager.SERVER_ALIVE_INTERVAL_MS)
        assertEquals(2, SshTunnelManager.SERVER_ALIVE_COUNT_MAX)
    }

    @Test
    fun configuresPreferredKeyAlgorithmsWithEd25519First() {
        val manager = SshTunnelManager()
        // Сессия без connect(): проверяем только применение конфигурации алгоритмов ключей.
        val session = JSch().getSession("tester", "127.0.0.1", 2222)

        manager.applyPreferredKeyAlgorithms(session)

        // ED25519 должен идти первым в обоих списках — и для клиентского ключа, и для host key.
        assertEquals(
            SshTunnelManager.PREFERRED_KEY_ALGORITHMS,
            session.getConfig("PubkeyAcceptedAlgorithms")
        )
        assertEquals(
            SshTunnelManager.PREFERRED_KEY_ALGORITHMS,
            session.getConfig("server_host_key")
        )
        assertTrue(SshTunnelManager.PREFERRED_KEY_ALGORITHMS.startsWith("ssh-ed25519"))
    }

    @Test
    fun locksSecretAfterSuccessfulConnect() = runBlocking {
        val repository = FakeServerRepository()
        val manager = SshTunnelManager(serverRepository = repository)
        val profile = profile(id = 7L, isLocked = false)

        // Имитируем ветку успешного подключения: профиль должен быть помечен как verified.
        manager.lockSecretAfterFirstConnect(profile)

        assertEquals(listOf(7L), repository.verifiedIds)
    }

    @Test
    fun doesNotLockUnsavedOrAlreadyLockedProfile() = runBlocking {
        val repository = FakeServerRepository()
        val manager = SshTunnelManager(serverRepository = repository)

        manager.lockSecretAfterFirstConnect(profile(id = 0L, isLocked = false))
        manager.lockSecretAfterFirstConnect(profile(id = 8L, isLocked = true))

        assertEquals(emptyList<Long>(), repository.verifiedIds)
    }

    @Test
    fun validationFailureDoesNotLockSecret() = runBlocking {
        val repository = FakeServerRepository()
        val manager = SshTunnelManager(serverRepository = repository)
        val invalidProfile = profile(id = 9L, host = "bad_host")

        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { manager.connect(invalidProfile, ServerSecret.Password("test-pass")) }
        }
        assertEquals(emptyList<Long>(), repository.verifiedIds)
    }

    private fun profile(
        id: Long = 0L,
        host: String = "127.0.0.1",
        authType: AuthType = AuthType.PASSWORD,
        isLocked: Boolean = false
    ) = ServerProfile(
        id = id,
        host = host,
        port = 2222,
        username = "tester",
        authType = authType,
        isLocked = isLocked
    )

    /** Фейковый репозиторий: фиксирует вызовы markServerAsVerified без Room и Android. */
    private class FakeServerRepository : ServerRepository {
        val verifiedIds = mutableListOf<Long>()
        private val profiles = MutableStateFlow<List<ServerProfile>>(emptyList())

        override fun observeProfiles(): Flow<List<ServerProfile>> = profiles.map { it }

        override suspend fun getProfile(id: Long): ServerProfile? = null

        override suspend fun saveProfile(profile: ServerProfile, secret: String?): Long = profile.id

        override suspend fun deleteProfile(id: Long) = Unit

        override suspend fun getSecret(id: Long): String? = null

        override suspend fun replaceSecret(id: Long, secret: String) = Unit

        override suspend fun markServerAsVerified(id: Long) {
            verifiedIds += id
        }
    }
}
