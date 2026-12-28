package com.proxyssh.service.ssh

import java.io.DataInputStream
import java.io.OutputStream
import java.net.InetAddress

/** Цель SOCKS5 CONNECT-запроса: домен/адрес и TCP-порт назначения. */
internal data class Socks5ConnectTarget(
    val host: String,
    val port: Int
)

/** Ошибка SOCKS5-протокола с кодом ответа, который нужно вернуть клиенту. */
internal class Socks5ProtocolException(
    val replyCode: Int,
    message: String
) : Exception(message)

/**
 * Минимальный разбор/формирование бинарных сообщений SOCKS5 (RFC 1928).
 * Поддерживается только метод NO AUTH (0x00) и команда CONNECT (0x01),
 * так как прокси слушает исключительно loopback и используется tun2socks.
 */
internal object Socks5Protocol {
    const val VERSION = 0x05
    const val METHOD_NO_AUTH = 0x00
    const val METHOD_NO_ACCEPTABLE = 0xFF

    const val CMD_CONNECT = 0x01
    const val ATYP_IPV4 = 0x01
    const val ATYP_DOMAIN = 0x03
    const val ATYP_IPV6 = 0x04

    const val REP_SUCCEEDED = 0x00
    const val REP_GENERAL_FAILURE = 0x01
    const val REP_CONNECTION_REFUSED = 0x05
    const val REP_COMMAND_NOT_SUPPORTED = 0x07
    const val REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08

    /**
     * Читает приветствие клиента и выбирает метод аутентификации.
     * Возвращает [METHOD_NO_AUTH], [METHOD_NO_ACCEPTABLE] или null при некорректном пакете.
     */
    fun readClientMethods(input: DataInputStream): Int? {
        val version = input.read()
        if (version != VERSION) return null
        val methodCount = input.read()
        if (methodCount <= 0) return null
        val methods = ByteArray(methodCount)
        input.readFully(methods)
        return if (methods.any { (it.toInt() and 0xFF) == METHOD_NO_AUTH }) {
            METHOD_NO_AUTH
        } else {
            METHOD_NO_ACCEPTABLE
        }
    }

    /** Отправляет клиенту выбранный метод аутентификации. */
    fun writeMethodSelection(output: OutputStream, method: Int) {
        output.write(byteArrayOf(VERSION.toByte(), method.toByte()))
        output.flush()
    }

    /**
     * Читает CONNECT-запрос и возвращает цель.
     * При неподдерживаемых параметрах бросает [Socks5ProtocolException] с кодом ответа.
     */
    fun readConnectTarget(input: DataInputStream): Socks5ConnectTarget {
        val version = input.read()
        if (version != VERSION) {
            throw Socks5ProtocolException(REP_GENERAL_FAILURE, "Неподдерживаемая версия SOCKS")
        }
        val command = input.read()
        if (command != CMD_CONNECT) {
            throw Socks5ProtocolException(
                REP_COMMAND_NOT_SUPPORTED,
                "Поддерживается только команда CONNECT"
            )
        }
        val reserved = input.read()
        if (reserved != 0x00) {
            throw Socks5ProtocolException(REP_GENERAL_FAILURE, "Некорректный зарезервированный байт")
        }

        val addressType = input.read()
        val host = when (addressType) {
            ATYP_IPV4 -> readIpAddress(input, 4)
            ATYP_IPV6 -> readIpAddress(input, 16)
            ATYP_DOMAIN -> readDomain(input)
            else -> throw Socks5ProtocolException(
                REP_ADDRESS_TYPE_NOT_SUPPORTED,
                "Неподдерживаемый тип адреса SOCKS5"
            )
        }
        val port = input.readUnsignedShort()
        if (port !in 1..65535) {
            throw Socks5ProtocolException(REP_GENERAL_FAILURE, "Некорректный порт назначения")
        }
        return Socks5ConnectTarget(host = host, port = port)
    }

    /** Формирует стандартный ответ SOCKS5 (BND.ADDR = 0.0.0.0, BND.PORT = 0). */
    fun writeReply(output: OutputStream, replyCode: Int) {
        val reply = byteArrayOf(
            VERSION.toByte(),
            replyCode.toByte(),
            0x00,
            ATYP_IPV4.toByte(),
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00
        )
        output.write(reply)
        output.flush()
    }

    private fun readIpAddress(input: DataInputStream, length: Int): String {
        val bytes = ByteArray(length)
        input.readFully(bytes)
        // Преобразуем ровно 4/16 байт в текстовый IPv4/IPv6 без DNS-запросов.
        return InetAddress.getByAddress(bytes).hostAddress
            ?: throw Socks5ProtocolException(REP_GENERAL_FAILURE, "Некорректный IP-адрес")
    }

    private fun readDomain(input: DataInputStream): String {
        val length = input.read()
        if (length <= 0) {
            throw Socks5ProtocolException(REP_GENERAL_FAILURE, "Некорректная длина домена")
        }
        val bytes = ByteArray(length)
        input.readFully(bytes)
        val host = String(bytes, Charsets.UTF_8)
        if (host.isBlank() || host.contains('\u0000')) {
            throw Socks5ProtocolException(REP_GENERAL_FAILURE, "Некорректное доменное имя")
        }
        return host
    }
}
