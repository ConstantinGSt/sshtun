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

    @Test
    fun `udp-in-tcp message is logged only once per session`() {
        AppLogger.i(
            "LocalSocks5Proxy",
            "SOCKS5 UDP-in-TCP: подключение принято, DNS будут идти через SSH как DNS-over-TCP"
        )
        // Повторное появление маркера (другой "отклонённый порт" и т.п.) подавляется.
        AppLogger.i("LocalSocks5Proxy", "SOCKS5 UDP-in-TCP: отклонённый целевой порт 443, закрытие сессии")

        val udpLines = AppLogger.lines.value.filter { it.contains("SOCKS5 UDP-in-TCP") }
        assertEquals(1, udpLines.size)
    }

    @Test
    fun `session log file name`() {
        assertEquals("ProxySSH_session.log", AppLogger.SESSION_LOG_FILE_NAME)
    }

    @Test
    fun `lines keep only the last MAX_LINES`() {
        repeat(AppLogger.MAX_LINES + 10) { idx -> AppLogger.i("Test", "line $idx") }

        val lines = AppLogger.lines.value
        assertEquals(AppLogger.MAX_LINES, lines.size)
        // Индексы 0..MAX_LINES+9, последний из них отброшен, последняя останется.
        assertTrue(lines.last().contains("line ${AppLogger.MAX_LINES + 9}"))
    }

    @Test
    fun `network monitor records expected events and masks user ssh host`() {
        AppLogger.recordNetworkEvent(
            kind = NetworkEventKind.SSH_DIRECT,
            destinationHost = "203.0.113.10",
            destinationPort = 2222,
            protocol = "TCP",
            via = "DIRECT_TCP",
            note = "SSH session to user-selected server"
        )
        AppLogger.recordNetworkEvent(
            kind = NetworkEventKind.SOCKS5_LOOPBACK,
            destinationHost = "127.0.0.1",
            destinationPort = 10808,
            protocol = "TCP",
            via = "LOOPBACK",
            note = "local"
        )
        AppLogger.recordNetworkEvent(
            kind = NetworkEventKind.DNS_OVER_SSH,
            destinationHost = "1.1.1.1",
            destinationPort = 53,
            protocol = "TCP",
            via = "SSH_SOCKS5_TCP",
            note = "dns"
        )

        val events = AppLogger.networkEventsSnapshot()
        assertEquals(3, events.size)
        // Реальный адрес пользовательского SSH-сервера не должен храниться в мониторе.
        assertTrue(events[0].destination.startsWith(AppLogger.USER_SSH_SERVER_LABEL + ":"))
        assertFalse(events.joinToString("\n") { it.destination }.contains("203.0.113.10"))
        assertTrue(AppLogger.isExpectedNetworkEvent(events[0]))
        assertTrue(AppLogger.isExpectedNetworkEvent(events[1]))
        assertTrue(AppLogger.isExpectedNetworkEvent(events[2]))

        val summary = AppLogger.networkEventsSummaryText()
        assertTrue(summary.contains("unexpected=0"))
        assertTrue(summary.contains("левые хосты не обнаружены"))
    }

    @Test
    fun `network monitor detects unexpected destination`() {
        AppLogger.recordNetworkEvent(
            kind = NetworkEventKind.HTTPS_PROBE,
            destinationHost = "evil.example",
            destinationPort = 443,
            protocol = "TLS/HTTPS",
            via = "DIRECT_TCP",
            note = "should not happen"
        )

        val events = AppLogger.networkEventsSnapshot()
        assertEquals(1, events.size)
        assertFalse(AppLogger.isExpectedNetworkEvent(events[0]))
        assertTrue(AppLogger.networkEventsSummaryText().contains("unexpected=1"))
    }
}
