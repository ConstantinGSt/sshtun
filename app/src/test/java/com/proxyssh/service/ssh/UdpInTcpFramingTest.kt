package com.proxyssh.service.ssh

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException

class UdpInTcpFramingTest {

    @Test
    fun writesAndReadsIpv4DnsDatagram() {
        // Адресный заголовок: ATYP=IPv4 + 127.0.0.1 + порт 53.
        val addressHeader = byteArrayOf(0x01, 127, 0, 0, 1, 0x00, 0x35)
        val payload = dnsQuery(0x1234)
        val output = ByteArrayOutputStream()

        UdpInTcpFraming.writeDatagram(output, addressHeader, payload)
        val wire = output.toByteArray()
        // 2 байта DATLEN + 1 байт HDRLEN + 7 байт адреса + payload.
        assertEquals(3 + addressHeader.size + payload.size, wire.size)
        // HDRLEN = 3 + длина адресного заголовка.
        assertEquals(10.toByte(), wire[2])

        val datagram = UdpInTcpFraming.readDatagram(DataInputStream(ByteArrayInputStream(wire)))
        assertArrayEquals(addressHeader, datagram.addressHeader)
        assertEquals("127.0.0.1", datagram.target.host)
        assertEquals(53, datagram.target.port)
        assertArrayEquals(payload, datagram.payload)
    }

    @Test
    fun readsDatagramWithDomainAddressHeader() {
        val domain = "dns.example".toByteArray(Charsets.UTF_8)
        val header = byteArrayOf(0x03, domain.size.toByte()) + domain + byteArrayOf(0x00, 0x35)
        val payload = dnsQuery(0x2222)
        val wire = frame(header, payload)

        val datagram = UdpInTcpFraming.readDatagram(
            DataInputStream(ByteArrayInputStream(wire))
        )
        assertEquals("dns.example", datagram.target.host)
        assertEquals(53, datagram.target.port)
        assertArrayEquals(payload, datagram.payload)
    }

    @Test
    fun rejectsZeroPortInDatagramAddressHeader() {
        val header = byteArrayOf(0x01, 127, 0, 0, 1, 0x00, 0x00)
        val wire = frame(header, dnsQuery(0x3333))
        assertThrows(IllegalArgumentException::class.java) {
            UdpInTcpFraming.readDatagram(DataInputStream(ByteArrayInputStream(wire)))
        }
    }

    @Test
    fun rejectsTruncatedHeaderLength() {
        // HDRLEN=3 даёт пустой адресный заголовок — это повреждённый кадр.
        val input = DataInputStream(ByteArrayInputStream(byteArrayOf(0, 1, 3)))
        assertThrows(IOException::class.java) {
            UdpInTcpFraming.readDatagram(input)
        }
    }

    @Test
    fun throwsEofOnEmptyStream() {
        assertNotNull(
            assertThrows(EOFException::class.java) {
                UdpInTcpFraming.readDatagram(DataInputStream(ByteArrayInputStream(ByteArray(0))))
            }
        )
    }

    private fun frame(header: ByteArray, payload: ByteArray): ByteArray {
        val output = ByteArrayOutputStream()
        UdpInTcpFraming.writeDatagram(output, header, payload)
        return output.toByteArray()
    }

    private fun dnsQuery(transactionId: Int): ByteArray {
        val header = byteArrayOf(
            ((transactionId ushr 8) and 0xFF).toByte(),
            (transactionId and 0xFF).toByte(),
            0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        )
        val qname = byteArrayOf(7) + "example".toByteArray() + byteArrayOf(3) +
            "com".toByteArray() + byteArrayOf(0)
        return header + qname + byteArrayOf(0x00, 0x01, 0x00, 0x01)
    }
}
