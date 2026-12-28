package com.proxyssh.domain.models

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerSecretTest {

    @Test
    fun passwordRoundTrips() {
        val secret = ServerSecret.Password("p@ss word:with.special")
        assertEquals(secret, ServerSecret.decode(secret.encode()))
    }

    @Test
    fun privateKeyWithPassphraseRoundTrips() {
        val key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
        val secret = ServerSecret.PrivateKey(key, "phrase.with.dots")
        assertEquals(secret, ServerSecret.decode(secret.encode()))
    }

    @Test
    fun privateKeyWithoutPassphraseRoundTrips() {
        val secret = ServerSecret.PrivateKey("key-data", null)
        val decoded = ServerSecret.decode(secret.encode())
        assertTrue(decoded is ServerSecret.PrivateKey)
        val key = decoded as ServerSecret.PrivateKey
        assertEquals("key-data", key.privateKey)
        assertNull(key.passphrase)
    }

    @Test
    fun legacyRawStringDecodesAsPassword() {
        assertEquals(ServerSecret.Password("raw"), ServerSecret.decode("raw"))
    }
}
