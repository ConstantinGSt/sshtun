package com.proxyssh.service.ssh

import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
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

    private fun profile(
        host: String = "127.0.0.1",
        authType: AuthType = AuthType.PASSWORD
    ) = ServerProfile(
        host = host,
        port = 2222,
        username = "tester",
        authType = authType
    )
}
