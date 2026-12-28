package com.proxyssh.service.dns

import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream

/**
 * Кадрирование DNS-over-TCP (RFC 1035 §4.2.2):
 * каждый DNS-пакет предваряется 2-байтовым big-endian префиксом длины.
 */
internal object DnsTcpFraming {
    // Минимальный DNS-пакет — 12 байт заголовка (ID, флаги, счётчики секций).
    const val MIN_DNS_MESSAGE_SIZE = 12
    // 2-байтовое поле длины задаёт максимальный размер фрейма 65535 байт.
    const val MAX_FRAME_PAYLOAD_SIZE = 0xFFFF

    /** Записывает фрейм [payload] в [output] и сбрасывает буфер. */
    fun writeFrame(output: OutputStream, payload: ByteArray) {
        require(payload.size >= MIN_DNS_MESSAGE_SIZE) {
            "DNS-пакет слишком короткий для TCP-фрейма"
        }
        require(payload.size <= MAX_FRAME_PAYLOAD_SIZE) {
            "DNS-пакет превышает лимит длины TCP-фрейма"
        }
        // Big-endian префикс длины: старший байт, затем младший.
        output.write((payload.size ushr 8) and 0xFF)
        output.write(payload.size and 0xFF)
        output.write(payload)
        output.flush()
    }

    /**
     * Читает один DNS-фрейм из [input].
     * @throws IOException при некорректной длине или обрыве потока.
     */
    fun readFrame(input: DataInputStream): ByteArray {
        val length = input.readUnsignedShort()
        if (length < MIN_DNS_MESSAGE_SIZE) {
            throw IOException("Некорректная длина DNS-over-TCP фрейма: $length")
        }
        val payload = ByteArray(length)
        input.readFully(payload)
        return payload
    }
}
