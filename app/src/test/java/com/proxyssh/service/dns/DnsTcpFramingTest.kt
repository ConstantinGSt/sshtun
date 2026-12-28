package com.proxyssh.service.dns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException

class DnsTcpFramingTest {

    @Test
    fun writesTwoByteLengthPrefixBeforeDnsPayload() {
        val payload = dnsMessage(0x12, 0x34)
        val output = ByteArrayOutputStream()

        DnsTcpFraming.writeFrame(output, payload)

        val bytes = output.toByteArray()
        val expectedLength = payload.size
        assertArrayEquals(
            byteArrayOf(
                ((expectedLength ushr 8) and 0xFF).toByte(),
                (expectedLength and 0xFF).toByte()
            ) + payload,
            bytes
        )
    }

    @Test
    fun readsFramedDnsPayload() {
        val payload = dnsMessage(0xAB, 0xCD)
        val framed = byteArrayOf(0x00, payload.size.toByte()) + payload

        val restored = DnsTcpFraming.readFrame(DataInputStream(ByteArrayInputStream(framed)))

        assertArrayEquals(payload, restored)
    }

    @Test
    fun rejectsTooShortPayloadWhenWriting() {
        assertThrows(IllegalArgumentException::class.java) {
            DnsTcpFraming.writeFrame(ByteArrayOutputStream(), ByteArray(11))
        }
    }

    @Test
    fun rejectsInvalidLengthWhenReading() {
        val zeroLength = byteArrayOf(0x00, 0x00)
        assertThrows(IOException::class.java) {
            DnsTcpFraming.readFrame(DataInputStream(ByteArrayInputStream(zeroLength)))
        }
    }

    private fun dnsMessage(vararg headerBytes: Int): ByteArray =
        ByteArray(12) { index ->
            if (index < headerBytes.size) headerBytes[index].toByte() else 0
        }
}
