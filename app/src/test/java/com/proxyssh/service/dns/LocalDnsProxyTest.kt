package com.proxyssh.service.dns

import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.Closeable
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class LocalDnsProxyTest {

    @Test
    fun relaysUdpDnsQueryThroughSocks5AsDnsOverTcp() {
        val query = dnsQuery(transactionId = 0x1234)
        val responsePayload = query.copyOf().also {
            // Устанавливаем QR-бит ответа и меняем последний байт, чтобы отличить ответ.
            it[2] = 0x81.toByte()
            it[it.size - 1] = 0x7F
        }

        val dnsServer = FakeTcpDnsServer { query ->
            query.copyOf().also {
                it[it.size - 1] = 0x7F
                it[2] = 0x81.toByte()
            }
        }
        val socksServer = FakeSocks5RelayServer()
        val udpPort = findFreeUdpPort()
        val proxy = LocalDnsProxy(
            bindHost = "127.0.0.1",
            bindPort = udpPort,
            socksHost = "127.0.0.1",
            socksPort = socksServer.port,
            upstreamDnsHost = "127.0.0.1",
            upstreamDnsPort = dnsServer.port,
            ioDispatcher = Dispatchers.IO,
            connectTimeoutMs = 3_000,
            queryTimeoutMs = 3_000
        )
        try {
            proxy.start()
            assertTrue(proxy.isRunning)

            val actualResponse = sendUdpQuery(port = udpPort, query = query)

            assertArrayEquals(responsePayload, actualResponse)
            assertEquals("127.0.0.1" to dnsServer.port, socksServer.lastTarget.get())
            assertEquals(1, dnsServer.receivedQueries.size)
            assertArrayEquals(query, dnsServer.receivedQueries[0])
            assertNull(socksServer.failure.get())
        } finally {
            proxy.stop()
            socksServer.close()
            dnsServer.close()
        }
        assertFalse(proxy.isRunning)
    }

    @Test
    fun ignoresMalformedDatagramAndStaysRunning() {
        val dnsServer = FakeTcpDnsServer { query -> query.copyOf().also { it[2] = 0x81.toByte() } }
        val socksServer = FakeSocks5RelayServer()
        val udpPort = findFreeUdpPort()
        val proxy = LocalDnsProxy(
            bindHost = "127.0.0.1",
            bindPort = udpPort,
            socksHost = "127.0.0.1",
            socksPort = socksServer.port,
            upstreamDnsHost = "127.0.0.1",
            upstreamDnsPort = dnsServer.port,
            ioDispatcher = Dispatchers.IO,
            connectTimeoutMs = 3_000,
            queryTimeoutMs = 3_000
        )
        try {
            proxy.start()
            DatagramSocket().use { client ->
                client.soTimeout = 3_000
                // Слишком короткий пакет (меньше 12 байт DNS-заголовка) должен быть отброшен.
                val junk = byteArrayOf(1, 2, 3)
                client.send(
                    DatagramPacket(
                        junk,
                        junk.size,
                        InetAddress.getByName("127.0.0.1"),
                        udpPort
                    )
                )
                // После мусорного пакета валидный запрос должен успешно обработаться.
                val query = dnsQuery(transactionId = 0x4321)
                client.send(
                    DatagramPacket(
                        query,
                        query.size,
                        InetAddress.getByName("127.0.0.1"),
                        udpPort
                    )
                )
                val receiveBuffer = ByteArray(2048)
                val responsePacket = DatagramPacket(receiveBuffer, receiveBuffer.size)
                client.receive(responsePacket)

                assertArrayEquals(
                    query.copyOf().also { it[2] = 0x81.toByte() },
                    responsePacket.data.copyOf(responsePacket.length)
                )
            }
            assertTrue(proxy.isRunning)
        } finally {
            proxy.stop()
            socksServer.close()
            dnsServer.close()
        }
    }

    @Test
    fun rejectsNonLoopbackBindOrSocksHost() {
        assertThrows(IllegalArgumentException::class.java) {
            LocalDnsProxy(bindHost = "0.0.0.0")
        }
        assertThrows(IllegalArgumentException::class.java) {
            LocalDnsProxy(socksHost = "192.168.1.10")
        }
    }

    private fun sendUdpQuery(port: Int, query: ByteArray): ByteArray {
        DatagramSocket().use { client ->
            client.soTimeout = 5_000
            client.send(
                DatagramPacket(
                    query,
                    query.size,
                    InetAddress.getByName("127.0.0.1"),
                    port
                )
            )
            val buffer = ByteArray(2048)
            val packet = DatagramPacket(buffer, buffer.size)
            client.receive(packet)
            return packet.data.copyOf(packet.length)
        }
    }

    private fun findFreeUdpPort(): Int =
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { it.localPort }

    private fun dnsQuery(transactionId: Int): ByteArray {
        val header = byteArrayOf(
            ((transactionId ushr 8) and 0xFF).toByte(),
            (transactionId and 0xFF).toByte(),
            0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        )
        val qname = byteArrayOf(7) + "example".toByteArray() + byteArrayOf(3) +
            "com".toByteArray() + byteArrayOf(0)
        val qtypeAndClass = byteArrayOf(0x00, 0x01, 0x00, 0x01)
        return header + qname + qtypeAndClass
    }

    /** Фейковый TCP DNS-сервер: читает DNS-over-TCP фрейм и отвечает через [responder]. */
    private class FakeTcpDnsServer(
        private val responder: (ByteArray) -> ByteArray
    ) : Closeable {
        private val serverSocket = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port: Int = serverSocket.localPort
        val receivedQueries: MutableList<ByteArray> = Collections.synchronizedList(mutableListOf())

        init {
            thread(isDaemon = true, name = "fake-tcp-dns") {
                while (!serverSocket.isClosed) {
                    val client = try {
                        serverSocket.accept()
                    } catch (_: Exception) {
                        break
                    }
                    thread(isDaemon = true) {
                        try {
                            client.use { socket ->
                                socket.soTimeout = 5_000
                                val input = DataInputStream(socket.getInputStream())
                                val output = socket.getOutputStream()
                                val query = DnsTcpFraming.readFrame(input)
                                receivedQueries.add(query)
                                DnsTcpFraming.writeFrame(output, responder(query))
                            }
                        } catch (_: Exception) {
                            // Ошибка отдельного тестового клиента не должна ронять сервер.
                        }
                    }
                }
            }
        }

        override fun close() {
            runCatching { serverSocket.close() }
        }
    }

    /**
     * Фейковый SOCKS5-сервер: принимает NO AUTH, CONNECT, подключается к цели
     * и один раз ретранслирует DNS-over-TCP фрейм в обе стороны.
     */
    private class FakeSocks5RelayServer : Closeable {
        private val serverSocket = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port: Int = serverSocket.localPort
        val lastTarget = AtomicReference<Pair<String, Int>?>(null)
        val failure = AtomicReference<Throwable?>(null)

        init {
            thread(isDaemon = true, name = "fake-socks5") {
                while (!serverSocket.isClosed) {
                    val client = try {
                        serverSocket.accept()
                    } catch (_: Exception) {
                        break
                    }
                    try {
                        client.use { socket -> handle(socket) }
                    } catch (t: Throwable) {
                        failure.compareAndSet(null, t)
                    }
                }
            }
        }

        private fun handle(client: Socket) {
            client.soTimeout = 5_000
            val input = DataInputStream(client.getInputStream())
            val output = client.getOutputStream()

            // Приветствие клиента: VER, NMETHODS, METHODS.
            val version = input.readUnsignedByte()
            val methodCount = input.readUnsignedByte()
            val methods = ByteArray(methodCount)
            input.readFully(methods)
            require(version == 0x05 && methods.contains(0x00.toByte()))
            output.write(byteArrayOf(0x05, 0x00))
            output.flush()

            // CONNECT-запрос: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT.
            val requestVersion = input.readUnsignedByte()
            val command = input.readUnsignedByte()
            val reserved = input.readUnsignedByte()
            val addressType = input.readUnsignedByte()
            require(requestVersion == 0x05 && command == 0x01 && reserved == 0x00)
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
            val port = input.readUnsignedShort()
            lastTarget.set(host to port)

            Socket().use { upstream ->
                upstream.connect(InetSocketAddress(InetAddress.getByName(host), port), 3_000)
                upstream.soTimeout = 5_000
                output.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                output.flush()

                val requestFrame = DnsTcpFraming.readFrame(input)
                DnsTcpFraming.writeFrame(upstream.getOutputStream(), requestFrame)
                val responseFrame = DnsTcpFraming.readFrame(
                    DataInputStream(upstream.getInputStream())
                )
                DnsTcpFraming.writeFrame(output, responseFrame)
            }
        }

        override fun close() {
            runCatching { serverSocket.close() }
        }
    }
}
