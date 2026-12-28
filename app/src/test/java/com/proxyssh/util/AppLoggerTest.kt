package com.proxyssh.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class AppLoggerTest {

    @Before
    fun setUp() {
        // Очищаем глобальный singleton, чтобы тесты не влияли друг на друга.
        AppLogger.clear()
    }

    @Test
    fun `sanitize redacts password assignment`() {
        val raw = "Connect failed: password=SuperSecret123 host=example"

        val sanitized = AppLogger.sanitize(raw)

        assertFalse("Пароль не должен попадать в лог", sanitized.contains("SuperSecret123"))
        assertTrue(sanitized.contains("[REDACTED]"))
    }

    @Test
    fun `sanitize redacts passphrase and token`() {
        val raw = "auth passphrase=my-pass token:abc123"

        val sanitized = AppLogger.sanitize(raw)

        assertFalse(sanitized.contains("my-pass"))
        assertFalse(sanitized.contains("abc123"))
    }

    @Test
    fun `sanitize redacts private key block`() {
        val raw = """
            error:
            -----BEGIN OPENSSH PRIVATE KEY-----
            b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ==
            -----END OPENSSH PRIVATE KEY-----
            done
        """.trimIndent()

        val sanitized = AppLogger.sanitize(raw)

        assertFalse(sanitized.contains("b3BlbnNzaC1rZXktdjE"))
        assertTrue(sanitized.contains("[REDACTED_PRIVATE_KEY]"))
    }

    @Test
    fun `sanitize keeps loopback and public dns but redacts real ip`() {
        val raw = "bind 127.0.0.1:10808 dns 1.1.1.1 server 203.0.113.10"

        val sanitized = AppLogger.sanitize(raw)

        assertTrue("Loopback должен оставаться для диагностики", sanitized.contains("127.0.0.1"))
        assertTrue("Публичный DNS можно оставлять", sanitized.contains("1.1.1.1"))
        assertFalse("Реальный IP сервера должен маскироваться", sanitized.contains("203.0.113.10"))
        assertTrue(sanitized.contains("[REDACTED_IP]"))
    }

    @Test
    fun `sanitize does not break normal timestamp`() {
        val raw = "12:34:56.789 I/SshTunnel: подключение"

        val sanitized = AppLogger.sanitize(raw)

        // Таймстемп не должен превращаться в [REDACTED_IP] из-за двоеточий.
        assertTrue(sanitized.contains("12:34:56.789"))
    }

    @Test
    fun `log stores sanitized message and can be cleared`() {
        AppLogger.e("Test", "password=hunter2", IllegalStateException("boom"))

        val lines = AppLogger.lines.value
        assertTrue(lines.isNotEmpty())
        val joined = lines.joinToString("\n")
        assertFalse("Секрет не должен храниться в буфере", joined.contains("hunter2"))
        assertTrue(joined.contains("E/Test"))

        AppLogger.clear()
        assertEquals(emptyList<String>(), AppLogger.lines.value)
    }
}
