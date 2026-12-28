package com.proxyssh.service.dns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress

class Socks5ClientProtocolTest {

    @Test
    fun buildsConnectRequestForIpv4DnsServer() {
        val request = Socks5ClientProtocol.buildConnectRequest("1.1.1.1", 53)

        assertArrayEquals(
            byteArrayOf(0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 53),
            request
        )
    }

    @Test
    fun encodesDomainWithoutResolvingItLocally() {
        val request = Socks5ClientProtocol.buildConnectRequest("dns.example.com", 53)

        val domainBytes = "dns.example.com".toByteArray(Charsets.UTF_8)
        assertEquals(0x05, request[0].toInt())
        assertEquals(0x01, request[1].toInt())
        assertEquals(0x03, request[3].toInt())
        assertEquals(domainBytes.size, request[4].toInt())
        assertArrayEquals(domainBytes, request.copyOfRange(5, 5 + domainBytes.size))
        assertEquals(53, ((request[request.size - 2].toInt() and 0xFF) shl 8) or
            (request[request.size - 1].toInt() and 0xFF))
    }

    @Test
    fun buildsConnectRequestForIpv6DnsServer() {
        val ipv6 = InetAddress.getByName("2001:db8::1").address
        val request = Socks5ClientProtocol.buildConnectRequest("2001:db8::1", 5353)

        assertEquals(0x04, request[3].toInt())
        assertArrayEquals(ipv6, request.copyOfRange(4, 20))
        assertEquals(5353, ((request[20].toInt() and 0xFF) shl 8) or (request[21].toInt() and 0xFF))
        assertEquals(22, request.size)
    }

    @Test
    fun rejectsInvalidConnectPort() {
        assertThrows(IllegalArgumentException::class.java) {
            Socks5ClientProtocol.buildConnectRequest("1.1.1.1", 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Socks5ClientProtocol.buildConnectRequest("1.1.1.1", 65536)
        }
    }

    @Test
    fun writesGreetingAndReadsNoAuthSelection() {
        val output = ByteArrayOutputStream()
        Socks5ClientProtocol.writeGreeting(output)
        assertArrayEquals(byteArrayOf(0x05, 0x01, 0x00), output.toByteArray())

        Socks5ClientProtocol.readMethodSelection(
            DataInputStream(ByteArrayInputStream(byteArrayOf(0x05, 0x00)))
        )
    }

    @Test
    fun rejectsRejectedMethodSelection() {
        assertThrows(IOException::class.java) {
            Socks5ClientProtocol.readMethodSelection(
                DataInputStream(ByteArrayInputStream(byteArrayOf(0x05, 0x02)))
            )
        }
    }

    @Test
    fun parsesSuccessfulConnectReplyWithIpv4BindAddress() {
        val reply = byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90.toByte())

        Socks5ClientProtocol.readConnectReply(DataInputStream(ByteArrayInputStream(reply)))
    }

    @Test
    fun rejectsFailedConnectReply() {
        val reply = byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0)

        assertThrows(IOException::class.java) {
            Socks5ClientProtocol.readConnectReply(DataInputStream(ByteArrayInputStream(reply)))
        }
    }
}
