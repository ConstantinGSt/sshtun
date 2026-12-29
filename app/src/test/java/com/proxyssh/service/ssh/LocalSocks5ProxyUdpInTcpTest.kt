package com.proxyssh.service.ssh

import com.jcraft.jsch.JSch
import com.proxyssh.service.dns.DnsTcpFraming
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.Dispatchers

/**
 * Unit-тесты работы UDP-in-TCP (Task 21.1).
 *
 * Сценарий: клиент поднимает локальный SOCKS5-прокси, отправляет расширенный
 * запрос UDP ASSOCIATE (команда 0x05), после чего прокси обслуживает соединение
 * UDP-in-TCP (кадры с UDP-датаграммами, перечисленные в hev-socks5-tunnel).
 *
 * Проверяемые требования Task 21.1:
 * - целевой порт 53 прокидывается в DNS-over-TCP через SSH;
 * - любой другой целевой порт (в т.ч. 443/QUIC) немедленно закрывает сессию
 *   UDP-in-TCP, не дожидаясь таймаута.
 */
class LocalSocks5ProxyUdpInTcpTest {

    // Ответ DNS, который имитируемный DNS-upstream присылает обратно.
    private val dnsResponsePayload: ByteArray = ByteArray(DnsTcpFraming.MIN_DNS_MESSAGE_SIZE)

    @Test
    fun closesUdpInTcpSessionImmediatelyOnNonDnsTargetPort() {
        val proxy = newProxy(null)
        proxy.start()
        try {
            val client = connectClient(proxy)
            // Запрос UDP ASSOCIATE с нулевым целевым портом: режим активен.
            writeUdpAssociateRequest(client.getOutputStream(), targetPort = 0)
            readUdpAssociateReply(client)

            // UDP-in-TCP кадр с целевым портом 443 (QUIC).
            val frameOut = ByteArrayOutputStream()
            val addressHeader = byteArrayOf(0x01, 127, 0, 0, 1) + portBytes(443)
            UdpInTcpFraming.writeDatagram(frameOut, addressHeader, byteArrayOf(1, 2, 3))
            client.getOutputStream().write(frameOut.toByteArray())
            client.getOutputStream().flush()

            // Сессия UDP-in-TCP должна закрыться немедленно: EOF без ожидания таймаута.
            client.soTimeout = 2_000
            val b = client.getInputStream().read()
            assertEquals(-1, b)
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun closesConnectionWhenUdpAssociateRequestNamesNonDnsPort() {
        val proxy = newProxy(null)
        proxy.start()
        try {
            val client = connectClient(proxy)
            // Запрос UDP ASSOCIATE с явным целевым портом 443.
            writeUdpAssociateRequest(client.getOutputStream(), targetPort = 443)
            // Прокси закрывает соединение без REP_SUCCEEDED.
            client.soTimeout = 1_000
            val b = client.getInputStream().read()
            assertEquals(-1, b)
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun proxiesDnsDatagramOverDnsOverTcp() {
        val queries = CopyOnWriteArrayList<ByteArray>()
        val dnsServer = startDnsUpstream { queries.add(it) }
        val upstream = object : Socks5Upstream {
            override fun open(target: Socks5ConnectTarget, client: Socket): Socks5UpstreamChannel? {
                val socket = Socket()
                socket.connect(
                    InetSocketAddress(InetAddress.getByName("127.0.0.1"), dnsServer.localPort),
                    CONNECT_TIMEOUT_MS
                )
                return object : Socks5UpstreamChannel {
                    override val input = socket.getInputStream()
                    override val output = socket.getOutputStream()
                    override fun close() {
                        runCatching { socket.close() }
                    }
                }
            }
        }
        val proxy = newProxy(upstream)
        proxy.start()
        try {
            val client = connectClient(proxy)
            writeUdpAssociateRequest(client.getOutputStream(), targetPort = 0)
            readUdpAssociateReply(client)

            // UDP-in-TCP кадр с DNS (порт 53) и DNS-запросом из минимального размера.
            val frameOut = ByteArrayOutputStream()
            val addressHeader = byteArrayOf(0x01, 127, 0, 0, 1) + portBytes(53)
            val dnsQuery = ByteArray(DnsTcpFraming.MIN_DNS_MESSAGE_SIZE)
            UdpInTcpFraming.writeDatagram(frameOut, addressHeader, dnsQuery)
            client.getOutputStream().write(frameOut.toByteArray())
            client.getOutputStream().flush()

            // Ответ прокси: UDP-in-TCP кадр с той же адресной шапкой и ответом DNS.
            client.soTimeout = 5_000
            val input = DataInputStream(client.getInputStream())
            val datagram = UdpInTcpFraming.readDatagram(input)
            assertEquals(53, datagram.target.port)
            assertArrayEquals(dnsResponsePayload, datagram.payload)

            // DNS-запрос ушёл через upstream (SSH direct-tcpip -> DNS-over-TCP).
            assertEquals(1, queries.size)
            assertArrayEquals(dnsQuery, queries[0])
        } finally {
            proxy.stop()
            runCatching { dnsServer.close() }
        }
    }

    /** Поднимает «DNS upstream»: принимает один DNS-over-TCP фрейм и отвечает заранее известным payload. */
    private fun startDnsUpstream(onQuery: (ByteArray) -> Unit): ServerSocket {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        Thread {
            try {
                server.accept().use { socket ->
                    socket.tcpNoDelay = true
                    val input = DataInputStream(socket.getInputStream())
                    val output = socket.getOutputStream()
                    val query = DnsTcpFraming.readFrame(input)
                    onQuery(query)
                    DnsTcpFraming.writeFrame(output, dnsResponsePayload)
                }
            } catch (_: Exception) {
                // Закрытие сервера в finally теста — штатная ситуация.
            }
        }.apply {
            isDaemon = true
            name = "local-socks5-dns-upstream"
        }.start()
        return server
    }

    /** Поднимает SOCKS5 handshake (NO AUTH) и возвращает клиентский сокет. */
    private fun connectClient(proxy: LocalSocks5Proxy): Socket {
        val client = Socket("127.0.0.1", proxy.boundPort)
        client.soTimeout = 5_000
        val output = client.getOutputStream()
        val input = DataInputStream(client.getInputStream())
        // Приветствие SOCKS5: версия 5 + один метод NO AUTH.
        output.write(byteArrayOf(0x05, 0x01, 0x00))
        output.flush()
        assertEquals(0x05, input.readUnsignedByte())
        assertEquals(0x00, input.readUnsignedByte())
        return client
    }

    /** Открывает запрос UDP ASSOCIATE (команда 0x05) с целевым портом. */
    private fun writeUdpAssociateRequest(output: OutputStream, targetPort: Int) {
        val portHigh = ((targetPort ushr 8) and 0xFF).toByte()
        val portLow = (targetPort and 0xFF).toByte()
        val request = byteArrayOf(0x05, 0x05, 0x00, 0x01, 127, 0, 0, 1, portHigh, portLow)
        output.write(request)
        output.flush()
    }

    /** Читает 10-байтный ответ REP_SUCCEEDED на UDP ASSOCIATE. */
    private fun readUdpAssociateReply(client: Socket) {
        val input = DataInputStream(client.getInputStream())
        val reply = ByteArray(10)
        input.readFully(reply)
        assertEquals(Socks5Protocol.REP_SUCCEEDED, reply[1].toInt() and 0xFF)
    }

    /** Два байта big-endian для указанного порта. */
    private fun portBytes(port: Int): ByteArray {
        return byteArrayOf(((port ushr 8) and 0xFF).toByte(), (port and 0xFF).toByte())
    }

    private fun newProxy(upstream: Socks5Upstream?): LocalSocks5Proxy {
        // Фиктивная несоединённая JSch-сессия: в тестах используется подменяемый upstream.
        val dummySession = JSch().getSession("tester", "127.0.0.1", 2222)
        return LocalSocks5Proxy(
            session = dummySession,
            bindHost = "127.0.0.1",
            bindPort = 0,
            ioDispatcher = Dispatchers.IO,
            connectTimeoutMs = CONNECT_TIMEOUT_MS,
            upstream = upstream ?: object : Socks5Upstream {
                override fun open(target: Socks5ConnectTarget, client: Socket): Socks5UpstreamChannel? = null
            }
        )
    }

    private companion object {
        const val CONNECT_TIMEOUT_MS = 2_000
    }
}
