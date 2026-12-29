package com.proxyssh.service.ssh

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.net.InetAddress

class Socks5ProtocolTest {

    @Test
    fun selectsNoAuthWhenOffered() {
        val input = dataInput(0x05, 0x02, 0x02, 0x00)
        assertEquals(Socks5Protocol.METHOD_NO_AUTH, Socks5Protocol.readClientMethods(input))
    }

    @Test
    fun returnsNoAcceptableWhenNoAuthNotOffered() {
        val input = dataInput(0x05, 0x01, 0x02)
        assertEquals(Socks5Protocol.METHOD_NO_ACCEPTABLE, Socks5Protocol.readClientMethods(input))
    }

    @Test
    fun rejectsInvalidGreetingVersion() {
        val input = dataInput(0x04, 0x01, 0x00)
        assertNull(Socks5Protocol.readClientMethods(input))
    }

    @Test
    fun parsesIpv4ConnectRequest() {
        val input = dataInput(
            0x05, 0x01, 0x00, 0x01,
            127, 0, 0, 1,
            0x01, 0xBB
        )
        val target = Socks5Protocol.readConnectTarget(input)
        assertEquals("127.0.0.1", target.host)
        assertEquals(443, target.port)
    }

    @Test
    fun parsesDomainConnectRequest() {
        val domain = "example.com".toByteArray(Charsets.UTF_8)
        val input = dataInput(
            0x05, 0x01, 0x00, 0x03,
            domain.size,
            *domain.map { it.toInt() and 0xFF }.toIntArray(),
            0x00, 0x50
        )
        val target = Socks5Protocol.readConnectTarget(input)
        assertEquals("example.com", target.host)
        assertEquals(80, target.port)
    }

    @Test
    fun parsesIpv6ConnectRequest() {
        val ipv6 = InetAddress.getByName("2001:db8::1").address
        val payload = intArrayOf(0x05, 0x01, 0x00, 0x04) +
            ipv6.map { it.toInt() and 0xFF }.toIntArray() +
            intArrayOf(0x00, 0x16)
        val target = Socks5Protocol.readConnectTarget(dataInput(*payload))
        assertEquals(InetAddress.getByName("2001:db8::1").hostAddress, target.host)
        assertEquals(22, target.port)
    }

    @Test
    fun parsesFwdUdpRequestWithZeroTarget() {
        // hev-socks5-tunnel при udp: 'tcp' отправляет CMD=0x05 с нулевой целью 0.0.0.0:0.
        val input = dataInput(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
        val request = Socks5Protocol.readRequest(input)
        assertEquals(Socks5Protocol.CMD_FWD_UDP, request.command)
        assertEquals("0.0.0.0", request.target.host)
        assertEquals(0, request.target.port)
    }

    @Test
    fun readConnectTargetRejectsFwdUdp() {
        val input = dataInput(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
        val error = assertThrows(Socks5ProtocolException::class.java) {
            Socks5Protocol.readConnectTarget(input)
        }
        assertEquals(Socks5Protocol.REP_COMMAND_NOT_SUPPORTED, error.replyCode)
    }

    @Test
    fun parsesRawAddressHeaderForUdpInTcp() {
        val target = Socks5Protocol.parseAddressHeader(
            byteArrayOf(0x01, 127, 0, 0, 1, 0x00, 0x35)
        )
        assertEquals("127.0.0.1", target.host)
        assertEquals(53, target.port)
    }

    @Test
    fun rejectsUnsupportedCommand() {
        val input = dataInput(0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80)
        val error = assertThrows(Socks5ProtocolException::class.java) {
            Socks5Protocol.readConnectTarget(input)
        }
        assertEquals(Socks5Protocol.REP_COMMAND_NOT_SUPPORTED, error.replyCode)
    }

    @Test
    fun rejectsUnsupportedAddressType() {
        val input = dataInput(0x05, 0x01, 0x00, 0x02, 0, 80)
        val error = assertThrows(Socks5ProtocolException::class.java) {
            Socks5Protocol.readConnectTarget(input)
        }
        assertEquals(Socks5Protocol.REP_ADDRESS_TYPE_NOT_SUPPORTED, error.replyCode)
    }

    @Test
    fun rejectsZeroDestinationPort() {
        val input = dataInput(0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0)
        val error = assertThrows(Socks5ProtocolException::class.java) {
            Socks5Protocol.readConnectTarget(input)
        }
        assertEquals(Socks5Protocol.REP_GENERAL_FAILURE, error.replyCode)
    }

    @Test
    fun writesSuccessReplyInRfc1928Format() {
        val output = ByteArrayOutputStream()
        Socks5Protocol.writeReply(output, Socks5Protocol.REP_SUCCEEDED)
        assertArrayEquals(
            byteArrayOf(0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
            output.toByteArray()
        )
    }

    private fun dataInput(vararg bytes: Int): DataInputStream =
        DataInputStream(ByteArrayInputStream(ByteArray(bytes.size) { bytes[it].toByte() }))
}
