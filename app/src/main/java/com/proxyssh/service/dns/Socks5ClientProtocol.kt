package com.proxyssh.service.dns

import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Минимальный клиент SOCKS5 (RFC 1928) для DNS-over-TCP:
 * поддерживается только метод NO AUTH (0x00) и команда CONNECT (0x01).
 * Используется только для подключения к локальному loopback-прокси.
 */
internal object Socks5ClientProtocol {
    const val VERSION = 0x05
    const val METHOD_NO_AUTH = 0x00
    const val CMD_CONNECT = 0x01
    const val ATYP_IPV4 = 0x01
    const val ATYP_DOMAIN = 0x03
    const val ATYP_IPV6 = 0x04
    const val REP_SUCCEEDED = 0x00

    /** Отправляет приветствие с единственным методом NO AUTH. */
    fun writeGreeting(output: OutputStream) {
        output.write(byteArrayOf(VERSION.toByte(), 0x01, METHOD_NO_AUTH.toByte()))
        output.flush()
    }

    /** Читает выбор метода сервера и проверяет, что выбран NO AUTH. */
    fun readMethodSelection(input: DataInputStream) {
        val version = input.readUnsignedByte()
        val method = input.readUnsignedByte()
        if (version != VERSION || method != METHOD_NO_AUTH) {
            throw IOException("SOCKS5-прокси отклонил метод без аутентификации")
        }
    }

    /**
     * Формирует CONNECT-запрос к [host]:[port].
     * Доменное имя кодируется как ATYP_DOMAIN, чтобы не выполнять DNS-резолв на устройстве.
     */
    fun buildConnectRequest(host: String, port: Int): ByteArray {
        require(port in 1..65535) { "Некорректный порт SOCKS5-назначения" }
        val address = encodeAddress(host)
        // 3 байта заголовка (VER, CMD, RSV) + ATYP с адресом + 2 байта порта.
        val request = ByteArray(3 + address.size + 2)
        request[0] = VERSION.toByte()
        request[1] = CMD_CONNECT.toByte()
        // RSV всегда 0x00 по RFC 1928.
        request[2] = 0x00
        // encodeAddress уже включает байт ATYP, поэтому копируем с позиции 3.
        address.copyInto(request, destinationOffset = 3)
        // Порт назначения в big-endian.
        request[request.size - 2] = ((port ushr 8) and 0xFF).toByte()
        request[request.size - 1] = (port and 0xFF).toByte()
        return request
    }

    /** Кодирует адрес в формате ATYP + адресные байты для SOCKS5-запроса. */
    fun encodeAddress(host: String): ByteArray {
        val trimmed = host.trim()
        require(trimmed.isNotEmpty()) { "Пустой адрес SOCKS5-назначения" }
        require(!trimmed.contains('\u0000')) { "Некорректный адрес SOCKS5-назначения" }

        parseIpv4Literal(trimmed)?.let { ipv4 ->
            return byteArrayOf(ATYP_IPV4.toByte()) + ipv4
        }

        // Двоеточие однозначно указывает на IPv6-литерал: резолв имени не выполняется.
        if (trimmed.contains(':')) {
            val address = InetAddress.getByName(trimmed)
            if (address !is Inet6Address) {
                throw IllegalArgumentException("Некорректный IPv6-адрес SOCKS5-назначения")
            }
            return byteArrayOf(ATYP_IPV6.toByte()) + address.address
        }

        val domainBytes = trimmed.toByteArray(Charsets.UTF_8)
        require(domainBytes.size <= 255) { "Домен SOCKS5-назначения длиннее 255 байт" }
        return byteArrayOf(ATYP_DOMAIN.toByte(), domainBytes.size.toByte()) + domainBytes
    }

    /** Отправляет сформированный CONNECT-запрос. */
    fun writeConnectRequest(output: OutputStream, request: ByteArray) {
        output.write(request)
        output.flush()
    }

    /**
     * Читает полный ответ на CONNECT и проверяет успешный код ответа.
     * @throws IOException при ошибке протокола или отказе прокси.
     */
    fun readConnectReply(input: DataInputStream) {
        val version = input.readUnsignedByte()
        val replyCode = input.readUnsignedByte()
        val reserved = input.readUnsignedByte()
        val addressType = input.readUnsignedByte()
        if (version != VERSION || reserved != 0) {
            throw IOException("Некорректный ответ SOCKS5")
        }
        if (replyCode != REP_SUCCEEDED) {
            throw IOException("SOCKS5 CONNECT отклонён, код=$replyCode")
        }
        // Пропускаем BND.ADDR переменной длины в зависимости от типа адреса.
        when (addressType) {
            ATYP_IPV4 -> skipFully(input, 4)
            ATYP_DOMAIN -> {
                val length = input.readUnsignedByte()
                skipFully(input, length)
            }
            ATYP_IPV6 -> skipFully(input, 16)
            else -> throw IOException("Неподдерживаемый тип адреса в ответе SOCKS5")
        }
        // Пропускаем 2 байта BND.PORT.
        input.readUnsignedShort()
    }

    private fun skipFully(input: DataInputStream, count: Int) {
        if (count == 0) return
        val buffer = ByteArray(count)
        input.readFully(buffer)
    }

    /** Строгий разбор IPv4-литерала без обращения к DNS. */
    private fun parseIpv4Literal(host: String): ByteArray? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val result = ByteArray(4)
        for (index in 0 until 4) {
            val part = parts[index]
            if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) return null
            val value = part.toIntOrNull() ?: return null
            if (value !in 0..255) return null
            result[index] = value.toByte()
        }
        return result
    }
}
