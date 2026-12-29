package com.proxyssh.service.ssh

import com.jcraft.jsch.JSch
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.DataInputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Unit-тесты локального SOCKS5-прокси (Task 20.1).
 *
 * Вместо реального SSH-сервера используется подменяемый [Socks5Upstream],
 * который подключается к локальному TCP-эхо-серверу. Это позволяет проверить:
 * - поддержку всех типов адресов CONNECT (IPv4, домен, IPv6);
 * - отправку SOCKS5-ответа об успехе только после реального открытия канала;
 * - двунаправленную перекачку TLS-подобных блоков без таймаута и потери данных.
 */
class LocalSocks5ProxyTest {

    @Test
    fun relaysTlsLikeBlocksForIpv4TargetWithoutTimeout() {
        runEchoScenario(Socks5Protocol.ATYP_IPV4) { target ->
            assertEquals("127.0.0.1", target.host)
            assertEquals(TARGET_PORT, target.port)
        }
    }

    @Test
    fun relaysTlsLikeBlocksForDomainTargetWithoutTimeout() {
        runEchoScenario(Socks5Protocol.ATYP_DOMAIN) { target ->
            assertEquals(TEST_DOMAIN, target.host)
            assertEquals(TARGET_PORT, target.port)
        }
    }

    @Test
    fun relaysTlsLikeBlocksForIpv6TargetWithoutTimeout() {
        runEchoScenario(Socks5Protocol.ATYP_IPV6) { target ->
            // Допускаем любую каноническую запись IPv6 (сжатая или полная).
            assertEquals(InetAddress.getByName("::1"), InetAddress.getByName(target.host))
            assertEquals(TARGET_PORT, target.port)
        }
    }

    @Test
    fun sendsErrorReplyWhenUpstreamCannotOpenChannel() {
        val failingUpstream = object : Socks5Upstream {
            override fun open(target: Socks5ConnectTarget, client: Socket): Socks5UpstreamChannel? = null
        }
        val proxy = newProxy(upstream = failingUpstream)
        proxy.start()
        try {
            Socket("127.0.0.1", proxy.boundPort).use { client ->
                client.soTimeout = READ_TIMEOUT_MS
                val output = client.getOutputStream()
                val input = DataInputStream(client.getInputStream())

                output.write(byteArrayOf(0x05, 0x01, 0x00))
                output.flush()
                assertEquals(0x05, input.readUnsignedByte())
                assertEquals(0x00, input.readUnsignedByte())

                writeConnectRequest(output, Socks5Protocol.ATYP_IPV4)
                val reply = ByteArray(10)
                input.readFully(reply)
                assertEquals(0x05, reply[0].toInt() and 0xFF)
                // Успешный ответ запрещён, иначе клиент начнёт TLS handshake в закрытый канал.
                assertEquals(Socks5Protocol.REP_CONNECTION_REFUSED, reply[1].toInt() and 0xFF)
            }
        } finally {
            proxy.stop()
        }
    }

    private fun runEchoScenario(
        addressType: Int,
        verifyTarget: (Socks5ConnectTarget) -> Unit
    ) {
        val echoServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val echoThread = Thread {
            try {
                echoServer.accept().use { connection ->
                    connection.tcpNoDelay = true
                    val input = connection.getInputStream()
                    val output = connection.getOutputStream()
                    val buffer = ByteArray(ECHO_BUFFER_SIZE)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        output.write(buffer, 0, read)
                        output.flush()
                    }
                }
            } catch (_: Exception) {
                // Закрытие сервера в finally теста — штатная ситуация.
            }
        }.apply {
            isDaemon = true
            name = "local-socks5-echo-server"
            start()
        }

        val requestedTargets = CopyOnWriteArrayList<Socks5ConnectTarget>()
        val echoUpstream = object : Socks5Upstream {
            override fun open(target: Socks5ConnectTarget, client: Socket): Socks5UpstreamChannel? {
                requestedTargets += target
                val socket = Socket()
                return try {
                    socket.tcpNoDelay = true
                    socket.connect(
                        InetSocketAddress(InetAddress.getByName("127.0.0.1"), echoServer.localPort),
                        CONNECT_TIMEOUT_MS
                    )
                    object : Socks5UpstreamChannel {
                        override val input = socket.getInputStream()
                        override val output = socket.getOutputStream()
                        override fun close() {
                            runCatching { socket.close() }
                        }
                    }
                } catch (_: Exception) {
                    runCatching { socket.close() }
                    null
                }
            }
        }

        val proxy = newProxy(upstream = echoUpstream)
        proxy.start()
        try {
            Socket("127.0.0.1", proxy.boundPort).use { client ->
                client.tcpNoDelay = true
                // Таймаут нужен, чтобы зависший relay гарантированно уронил тест.
                client.soTimeout = READ_TIMEOUT_MS
                val output = client.getOutputStream()
                val input = DataInputStream(client.getInputStream())

                // 1. Приветствие SOCKS5: предлагаем NO AUTH.
                output.write(byteArrayOf(0x05, 0x01, 0x00))
                output.flush()
                assertEquals(0x05, input.readUnsignedByte())
                assertEquals(0x00, input.readUnsignedByte())

                // 2. CONNECT с указанным типом адреса; ответ должен прийти после открытия канала.
                writeConnectRequest(output, addressType)
                val reply = ByteArray(10)
                input.readFully(reply)
                assertEquals(0x05, reply[0].toInt() and 0xFF)
                assertEquals(Socks5Protocol.REP_SUCCEEDED, reply[1].toInt() and 0xFF)

                assertEquals(1, requestedTargets.size)
                verifyTarget(requestedTargets.first())

                // 3. TLS-подобный ClientHello должен вернуться эхом без таймаута.
                val clientHello = tlsLikeBlock(recordType = 0x16, payloadSize = 220, seed = 1)
                assertEchoed(input, output, clientHello)

                // 4. Блок больше буфера relay (64 КБ) проверяет независимость двух направлений.
                val applicationData = tlsLikeBlock(recordType = 0x17, payloadSize = 96 * 1024, seed = 2)
                assertEchoed(input, output, applicationData)
            }
        } finally {
            proxy.stop()
            runCatching { echoServer.close() }
            echoThread.join(1_000)
        }
    }

    private fun newProxy(upstream: Socks5Upstream): LocalSocks5Proxy {
        // Фиктивная несоединённая JSch-сессия: в тестах используется только подменяемый upstream.
        val dummySession = JSch().getSession("tester", "127.0.0.1", 2222)
        return LocalSocks5Proxy(
            session = dummySession,
            bindHost = "127.0.0.1",
            bindPort = 0,
            ioDispatcher = Dispatchers.IO,
            connectTimeoutMs = CONNECT_TIMEOUT_MS,
            upstream = upstream
        )
    }

    private fun assertEchoed(input: DataInputStream, output: OutputStream, block: ByteArray) {
        output.write(block)
        output.flush()
        val received = ByteArray(block.size)
        // readFully бросит SocketTimeoutException, если хоть один байт застрял в буфере relay.
        input.readFully(received)
        assertArrayEquals(block, received)
    }

    private fun writeConnectRequest(output: OutputStream, addressType: Int) {
        val portHigh = ((TARGET_PORT ushr 8) and 0xFF).toByte()
        val portLow = (TARGET_PORT and 0xFF).toByte()
        val request = when (addressType) {
            Socks5Protocol.ATYP_IPV4 -> byteArrayOf(
                0x05, 0x01, 0x00, 0x01,
                127, 0, 0, 1,
                portHigh, portLow
            )
            Socks5Protocol.ATYP_DOMAIN -> {
                val domain = TEST_DOMAIN.toByteArray(Charsets.UTF_8)
                byteArrayOf(0x05, 0x01, 0x00, 0x03, domain.size.toByte()) +
                    domain +
                    byteArrayOf(portHigh, portLow)
            }
            Socks5Protocol.ATYP_IPV6 -> {
                val address = InetAddress.getByName("::1").address
                byteArrayOf(0x05, 0x01, 0x00, 0x04) +
                    address +
                    byteArrayOf(portHigh, portLow)
            }
            else -> throw IllegalArgumentException("Неподдерживаемый тип адреса в тесте")
        }
        output.write(request)
        output.flush()
    }

    /** Формирует блок, похожий на TLS-запись: тип записи + версия + длина + детерминированный payload. */
    private fun tlsLikeBlock(recordType: Int, payloadSize: Int, seed: Int): ByteArray {
        val block = ByteArray(payloadSize)
        block[0] = recordType.toByte()
        block[1] = 0x03
        block[2] = 0x03
        val recordLength = payloadSize - 5
        block[3] = ((recordLength ushr 8) and 0xFF).toByte()
        block[4] = (recordLength and 0xFF).toByte()
        for (i in 5 until payloadSize) {
            block[i] = ((i * 31 + seed * 17) and 0xFF).toByte()
        }
        return block
    }

    private companion object {
        const val TEST_DOMAIN = "echo.example.test"
        const val TARGET_PORT = 443
        const val CONNECT_TIMEOUT_MS = 2_000
        const val READ_TIMEOUT_MS = 5_000
        const val ECHO_BUFFER_SIZE = 8 * 1024
    }
}
