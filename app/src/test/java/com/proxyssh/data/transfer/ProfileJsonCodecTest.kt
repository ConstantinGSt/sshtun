package com.proxyssh.data.transfer

import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class ProfileJsonCodecTest {

    @Test
    fun `roundtrips private key with newlines quotes and passphrase`() {
        val profile = ServerProfile(
            id = 0L,
            name = "Тестовый профиль",
            host = "example.com",
            port = 2222,
            username = "tester",
            authType = AuthType.KEY
        )
        // Фиктивный ключ с экранируемыми символами; это не реальный секрет.
        val secret = ServerSecret.PrivateKey(
            privateKey = "line1\nline2 \"quoted\" \\ slash\ttab",
            passphrase = "pass \"with\" quotes"
        )

        val decoded = ProfileJsonCodec.decode(ProfileJsonCodec.encode(profile, secret))

        assertEquals(profile.name, decoded.name)
        assertEquals(profile.host, decoded.host)
        assertEquals(profile.port, decoded.port)
        assertEquals(profile.username, decoded.username)
        assertEquals(AuthType.KEY, decoded.authType)
        assertEquals(secret.privateKey, decoded.secret)
        assertEquals(secret.passphrase, decoded.passphrase)
    }

    @Test
    fun `roundtrips password profile and accepts extra fields and BOM`() {
        val profile = ServerProfile(
            host = "example.org",
            port = 2200,
            username = "user1",
            authType = AuthType.PASSWORD
        )
        val secret = ServerSecret.Password("dummy-password")

        val encoded = ProfileJsonCodec.encode(profile, secret)
        val withBomAndExtra = "\uFEFF" + encoded.replaceFirst("{\n", "{\n  \"extra\": true,\n")

        val decoded = ProfileJsonCodec.decode(withBomAndExtra)

        assertEquals("", decoded.name)
        assertEquals(AuthType.PASSWORD, decoded.authType)
        assertEquals("dummy-password", decoded.secret)
        assertNull(decoded.passphrase)
    }

    @Test
    fun `rejects invalid host port authType and empty secret`() {
        fun json(host: String = "example.com", port: String = "22", auth: String = "PASSWORD", secret: String = "pw") =
            """{"name":"n","host":"$host","port":$port,"username":"u","authType":"$auth","secret":"$secret"}"""

        assertThrows(IllegalArgumentException::class.java) {
            ProfileJsonCodec.decode(json(host = "bad_host"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ProfileJsonCodec.decode(json(port = "70000"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ProfileJsonCodec.decode(json(auth = "UNKNOWN"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ProfileJsonCodec.decode(json(secret = ""))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ProfileJsonCodec.decode("not a json")
        }
    }
}
