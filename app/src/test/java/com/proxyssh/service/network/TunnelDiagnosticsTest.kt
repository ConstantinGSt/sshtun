package com.proxyssh.service.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class TunnelDiagnosticsTest {

    @Test
    fun reportsSuccessWithLatencyWhenTunnelDnsAndNetworkWork() = runBlocking {
        val diagnostics = TunnelDiagnostics(
            ioDispatcher = Dispatchers.IO,
            isNetworkAvailable = { true },
            dnsResolver = { true },
            httpProbe = TunnelHttpProbe { _, _, _ -> 301 }
        )

        val result = diagnostics.checkConnectivity()

        assertTrue(result.tunnelReachable)
        assertNotNull(result.latencyMs)
        assertTrue(result.latencyMs!! >= 0L)
        assertTrue(result.dnsResolved)
        assertTrue(result.networkAvailable)
        assertTrue(result.internetWorking)
        assertTrue(result.summary.matches(Regex("^Задержка: \\d+ мс • Интернет работает$")))
    }

    @Test
    fun reportsTunnelUnavailableWithoutThrowingWhenProbeFails() = runBlocking {
        val diagnostics = TunnelDiagnostics(
            ioDispatcher = Dispatchers.IO,
            isNetworkAvailable = { true },
            dnsResolver = { true },
            httpProbe = TunnelHttpProbe { _, _, _ -> throw IOException("SOCKS5 недоступен") }
        )

        val result = diagnostics.checkConnectivity()

        assertFalse(result.tunnelReachable)
        assertNull(result.latencyMs)
        assertTrue(result.dnsResolved)
        assertTrue(result.networkAvailable)
        assertFalse(result.internetWorking)
        assertEquals("Туннель недоступен • Интернет не работает", result.summary)
    }

    @Test
    fun reportsDnsAndNetworkFailuresInSummary() = runBlocking {
        val diagnostics = TunnelDiagnostics(
            ioDispatcher = Dispatchers.IO,
            isNetworkAvailable = { false },
            dnsResolver = { false },
            httpProbe = TunnelHttpProbe { _, _, _ -> 200 }
        )

        val result = diagnostics.checkConnectivity()

        assertTrue(result.tunnelReachable)
        assertFalse(result.dnsResolved)
        assertFalse(result.networkAvailable)
        assertFalse(result.internetWorking)
        assertTrue(result.summary.contains("Сеть недоступна"))
        assertTrue(result.summary.contains("DNS недоступен"))
        assertFalse(result.summary.contains("Интернет работает"))
    }

    @Test
    fun parsesHttpStatusLine() {
        assertEquals(301, Socks5HttpsProbe.parseHttpStatusCode("HTTP/1.1 301 Moved Permanently"))
        assertEquals(200, Socks5HttpsProbe.parseHttpStatusCode("HTTP/2 200"))
        assertEquals(204, Socks5HttpsProbe.parseHttpStatusCode("HTTP/1.1 204 No Content"))
        assertThrows(IOException::class.java) {
            Socks5HttpsProbe.parseHttpStatusCode("not an http status")
        }
    }

    @Test
    fun rejectsNonLoopbackSocksHost() {
        assertThrows(IllegalArgumentException::class.java) {
            TunnelDiagnostics(socksHost = "192.168.1.10")
        }
        assertThrows(IllegalArgumentException::class.java) {
            Socks5HttpsProbe(socksHost = "10.0.0.1")
        }
    }

    @Test
    fun socks5ProbeSendsConnectForTargetAndFailsOnProxyError() {
        val server = FakeFailingSocks5Server()
        try {
            val probe = Socks5HttpsProbe(
                socksHost = "127.0.0.1",
                socksPort = server.port,
                connectTimeoutMs = 2_000,
                readTimeoutMs = 2_000
            )

            assertThrows(IOException::class.java) {
                probe.probe("google.com", 443, "/")
            }
            // Проверяем, что запрос был сформирован именно к google.com:443 (без локального DNS).
            assertEquals("google.com" to 443, server.lastTarget.get())
        } finally {
            server.close()
        }
    }

    /** Простейший SOCKS5-сервер, который принимает CONNECT и отвечает ошибкой 0x05. */
    private class FakeFailingSocks5Server : Closeable {
        private val serverSocket = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port: Int = serverSocket.localPort
        val lastTarget = AtomicReference<Pair<String, Int>?>(null)

        init {
            thread(isDaemon = true, name = "fake-failing-socks5") {
                while (!serverSocket.isClosed) {
                    val client = try {
                        serverSocket.accept()
                    } catch (_: Exception) {
                        break
                    }
                    try {
                        client.use { handle(it) }
                    } catch (_: Exception) {
                        // Ошибка отдельного клиента не должна ронять тестовый сервер.
                    }
                }
            }
        }

        private fun handle(client: Socket) {
            client.soTimeout = 3_000
            val input = DataInputStream(client.getInputStream())
            val output = client.getOutputStream()

            // Приветствие: VER, NMETHODS, METHODS.
            val version = input.readUnsignedByte()
            val methodCount = input.readUnsignedByte()
            val methods = ByteArray(methodCount)
            input.readFully(methods)
            require(version == 0x05 && methods.contains(0x00.toByte()))
            output.write(byteArrayOf(0x05, 0x00))
            output.flush()

            // CONNECT-запрос.
            val requestVersion = input.readUnsignedByte()
            val command = input.readUnsignedByte()
            input.readUnsignedByte() // RSV
            val addressType = input.readUnsignedByte()
            val host = when (addressType) {
                0x01 -> {
                    val bytes = ByteArray(4)
                    input.readFully(bytes)
                    InetAddress.getByAddress(bytes).hostAddress!!
                }
                0x03 -> {
                    val length = input.readUnsignedByte()
                    val bytes = ByteArray(length)
                    input.readFully(bytes)
                    String(bytes, Charsets.UTF_8)
                }
                0x04 -> {
                    val bytes = ByteArray(16)
                    input.readFully(bytes)
                    InetAddress.getByAddress(bytes).hostAddress!!
                }
                else -> error("Неподдерживаемый ATYP: $addressType")
            }
            val targetPort = input.readUnsignedShort()
            require(requestVersion == 0x05 && command == 0x01)
            lastTarget.set(host to targetPort)

            // Ответ с кодом REP=0x05 (connection refused): клиент должен бросить IOException.
            output.write(byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
        }

        override fun close() {
            runCatching { serverSocket.close() }
        }
    }
}
