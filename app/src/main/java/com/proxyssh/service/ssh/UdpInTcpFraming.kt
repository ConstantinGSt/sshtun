package com.proxyssh.service.ssh

import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream

/**
 * Кадрирование UDP-in-TCP из hev-socks5-core (используется hev-socks5-tunnel при `socks5.udp: 'tcp'`).
 *
 * Каждый UDP-пакет передаётся по TCP-соединению SOCKS5 как:
 * [DATLEN: 2 байта big-endian][HDRLEN: 1 байт][ATYP + DST.ADDR + DST.PORT][DATA].
 * HDRLEN включает 3 байта префикса (DATLEN + HDRLEN) и длину адресного заголовка.
 */
internal object UdpInTcpFraming {
    // Размер префикса: 2 байта DATLEN + 1 байт HDRLEN.
    private const val PREFIX_SIZE = 3
    // Минимальный размер адресного заголовка: ATYP(1) + IPv4(4) + PORT(2).
    private const val MIN_ADDRESS_HEADER_SIZE = 7
    // HDRLEN — один байт, значит адресный заголовок не больше 255 - 3 байт.
    private const val MAX_ADDRESS_HEADER_SIZE = 252
    // DATLEN — два беззнаковых байта.
    const val MAX_PAYLOAD_SIZE = 0xFFFF

    /** Разобранная UDP-датаграмма: исходный адресный заголовок, цель и payload. */
    data class Datagram(
        val addressHeader: ByteArray,
        val target: Socks5ConnectTarget,
        val payload: ByteArray
    )

    /** Читает один кадр UDP-in-TCP. При обрыве потока бросает EOFException. */
    fun readDatagram(input: DataInputStream): Datagram {
        val datLen = input.readUnsignedShort()
        val hdrLen = input.readUnsignedByte()
        val addrLen = hdrLen - PREFIX_SIZE
        if (addrLen < MIN_ADDRESS_HEADER_SIZE || addrLen > MAX_ADDRESS_HEADER_SIZE) {
            throw IOException("Некорректная длина заголовка UDP-in-TCP: $hdrLen")
        }
        // Адресный заголовок сохраняем как есть, чтобы вернуть его в ответном кадре.
        val addressHeader = ByteArray(addrLen)
        input.readFully(addressHeader)
        val target = Socks5Protocol.parseAddressHeader(addressHeader)
        val payload = ByteArray(datLen)
        input.readFully(payload)
        return Datagram(addressHeader = addressHeader, target = target, payload = payload)
    }

    /** Записывает один кадр UDP-in-TCP и сбрасывает буфер в поток. */
    fun writeDatagram(output: OutputStream, addressHeader: ByteArray, payload: ByteArray) {
        require(payload.size <= MAX_PAYLOAD_SIZE) { "UDP-датаграмма превышает лимит 65535 байт" }
        require(addressHeader.size in MIN_ADDRESS_HEADER_SIZE..MAX_ADDRESS_HEADER_SIZE) {
            "Некорректная длина адресного заголовка UDP-in-TCP"
        }
        val hdrLen = PREFIX_SIZE + addressHeader.size
        // DATLEN: длина только полезной нагрузки, два байта big-endian.
        output.write((payload.size ushr 8) and 0xFF)
        output.write(payload.size and 0xFF)
        // HDRLEN: префикс + адресный заголовок.
        output.write(hdrLen)
        output.write(addressHeader)
        output.write(payload)
        output.flush()
    }
}
