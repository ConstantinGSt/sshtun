package com.proxyssh.service.ssh

import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.OutputStream
import java.net.InetAddress

/** Цель SOCKS5 CONNECT-запроса: домен/адрес и TCP-порт назначения. */
internal data class Socks5ConnectTarget(
    val host: String,
    val port: Int
)

/** Разобранный SOCKS5-запрос: команда и цель (для FWD UDP цель может быть нулевой). */
internal data class Socks5Request(
    val command: Int,
    val target: Socks5ConnectTarget
)

/** Ошибка SOCKS5-протокола с кодом ответа, который нужно вернуть клиенту. */
internal class Socks5ProtocolException(
    val replyCode: Int,
    message: String
) : Exception(message)

/**
 * Минимальный разбор/формирование бинарных сообщений SOCKS5 (RFC 1928).
 * Поддерживается только метод NO AUTH (0x00), команда CONNECT (0x01)
 * и расширенная команда FWD UDP (0x05) из hev-socks5-core (UDP-in-TCP).
 */
internal object Socks5Protocol {
    const val VERSION = 0x05
    const val METHOD_NO_AUTH = 0x00
    const val METHOD_NO_ACCEPTABLE = 0xFF

    const val CMD_CONNECT = 0x01
    const val CMD_FWD_UDP = 0x05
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
     * Читает SOCKS5-запрос и возвращает команду и цель.
     * Поддерживаются CONNECT (0x01) и FWD UDP (0x05, UDP-in-TCP из hev-socks5-core).
     * Для FWD UDP цель может быть 0.0.0.0:0 — реальные адреса приходят в каждом кадре датаграммы.
     */
    fun readRequest(input: DataInputStream): Socks5Request {
        val version = input.read()
        if (version != VERSION) {
            throw Socks5ProtocolException(REP_GENERAL_FAILURE, "Неподдерживаемая версия SOCKS")
        }
        val command = input.read()
        if (command != CMD_CONNECT && command != CMD_FWD_UDP) {
            throw Socks5ProtocolException(
                REP_COMMAND_NOT_SUPPORTED,
                "Поддерживаются только команды CONNECT и FWD UDP"
            )
        }
        val reserved = input.read()
        if (reserved != 0x00) {
            throw Socks5ProtocolException(REP_GENERAL_FAILURE, "Некорректный зарезервированный байт")
        }

        // Для FWD UDP начальный DST.ADDR/PORT может быть нулевым (0.0.0.0:0).
        val target = readTarget(input, allowZeroPort = command == CMD_FWD_UDP)
        return Socks5Request(command = command, target = target)
    }

    /**
     * Читает CONNECT-запрос и возвращает цель.
     * При неподдерживаемых параметрах бросает [Socks5ProtocolException] с кодом ответа.
     */
    fun readConnectTarget(input: DataInputStream): Socks5ConnectTarget {
        val request = readRequest(input)
        if (request.command != CMD_CONNECT) {
            throw Socks5ProtocolException(
                REP_COMMAND_NOT_SUPPORTED,
                "Поддерживается только команда CONNECT"
            )
        }
        return request.target
    }

    /**
     * Разбирает сырой заголовок адреса из UDP-in-TCP кадра: ATYP + DST.ADDR + DST.PORT.
     * Должен занимать весь массив, иначе это признак повреждённого кадра.
     */
    fun parseAddressHeader(addressHeader: ByteArray): Socks5ConnectTarget {
        val input = DataInputStream(ByteArrayInputStream(addressHeader))
        val target = try {
            readTarget(input, allowZeroPort = false)
        } catch (e: Socks5ProtocolException) {
            throw IllegalArgumentException("Некорректный адресный заголовок UDP-in-TCP: ${e.message}", e)
        }
        if (input.available() != 0) {
            throw IllegalArgumentException("Лишние байты в адресном заголовке UDP-in-TCP")
        }
        return target
    }

    /** Читает ATYP + адрес + порт из потока. */
    private fun readTarget(input: DataInputStream, allowZeroPort: Boolean): Socks5ConnectTarget {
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
        // Для CONNECT и реальных датаграмм порт 0 недопустим; для FWD UDP-запроса допускаем 0.
        if (!allowZeroPort && port == 0) {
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
