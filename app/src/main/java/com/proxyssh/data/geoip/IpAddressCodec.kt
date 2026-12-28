package com.proxyssh.data.geoip

/**
 * Парсер и форматтер IPv4/IPv6 без сетевых/DNS-вызовов и без Android-зависимостей.
 * Нужен для разбора офлайн-списков CIDR и для канонического вывода адресов в роутах VpnService.
 */
internal object IpAddressCodec {
    private const val IPV4_BYTES = 4
    private const val IPV6_BYTES = 16

    /** Разбирает IPv4 или IPv6; возвращает 4 или 16 байт либо null при ошибке. */
    fun parse(raw: String): ByteArray? {
        val value = raw.trim()
        if (value.isEmpty()) return null
        return if (value.contains(':')) parseIpv6(value) else parseIpv4(value)
    }

    /** Форматирует 4 или 16 байт в читаемый IPv4/IPv6 (IPv6 по RFC 5952). */
    fun format(bytes: ByteArray): String = when (bytes.size) {
        IPV4_BYTES -> bytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
        IPV6_BYTES -> formatIpv6(bytes)
        else -> throw IllegalArgumentException("IP-адрес должен состоять из 4 или 16 байт")
    }

    private fun parseIpv4(text: String): ByteArray? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        val result = ByteArray(4)
        for ((index, part) in parts.withIndex()) {
            if (part.isEmpty() || part.length > 3) return null
            // Ведущие нули запрещены: "01.2.3.4" неоднозначно трактуется парсерами.
            if (part.length > 1 && part[0] == '0') return null
            if (!part.all { it in '0'..'9' }) return null
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            result[index] = octet.toByte()
        }
        return result
    }

    private fun parseIpv6(text: String): ByteArray? {
        if (text.contains('%') || text.contains(":::")) return null
        val doubleColonIndex = text.indexOf("::")
        if (doubleColonIndex >= 0 && text.indexOf("::", doubleColonIndex + 1) >= 0) return null

        val groups = IntArray(8)
        if (doubleColonIndex >= 0) {
            val leftText = text.substring(0, doubleColonIndex)
            val rightText = text.substring(doubleColonIndex + 2)
            val left = parseIpv6Groups(leftText, allowIpv4Tail = false) ?: return null
            val right = parseIpv6Groups(rightText, allowIpv4Tail = true) ?: return null
            // "::" обязан заменять минимум одну 16-битную группу.
            if (left.size + right.size > 7) return null
            left.copyInto(groups, 0)
            right.copyInto(groups, 8 - right.size)
        } else {
            val all = parseIpv6Groups(text, allowIpv4Tail = true) ?: return null
            if (all.size != 8) return null
            all.copyInto(groups, 0)
        }

        val result = ByteArray(IPV6_BYTES)
        for (index in 0 until 8) {
            result[index * 2] = (groups[index] ushr 8).toByte()
            result[index * 2 + 1] = (groups[index] and 0xFF).toByte()
        }
        return result
    }

    /** Возвращает список 16-битных групп; IPv4-хвост допустим только в конце и даёт 2 группы. */
    private fun parseIpv6Groups(text: String, allowIpv4Tail: Boolean): IntArray? {
        if (text.isEmpty()) return IntArray(0)
        val tokens = text.split(':')
        if (tokens.any { it.isEmpty() }) return null
        val result = ArrayList<Int>(8)
        tokens.forEachIndexed { index, token ->
            if (token.contains('.')) {
                if (!allowIpv4Tail || index != tokens.lastIndex) return null
                val ipv4 = parseIpv4(token) ?: return null
                result.add(
                    ((ipv4[0].toInt() and 0xFF) shl 8) or (ipv4[1].toInt() and 0xFF)
                )
                result.add(
                    ((ipv4[2].toInt() and 0xFF) shl 8) or (ipv4[3].toInt() and 0xFF)
                )
            } else {
                if (token.length > 4) return null
                if (!token.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
                result.add(token.toInt(16))
            }
        }
        return result.toIntArray()
    }

    private fun formatIpv6(bytes: ByteArray): String {
        val groups = IntArray(8) { index ->
            ((bytes[index * 2].toInt() and 0xFF) shl 8) or
                (bytes[index * 2 + 1].toInt() and 0xFF)
        }
        // RFC 5952: сжимаем самую длинную серию нулей длиной >= 2 (при равенстве — первую).
        var bestStart = -1
        var bestLength = 0
        var index = 0
        while (index < 8) {
            if (groups[index] == 0) {
                var end = index
                while (end < 8 && groups[end] == 0) end++
                val length = end - index
                if (length >= 2 && length > bestLength) {
                    bestStart = index
                    bestLength = length
                }
                index = end
            } else {
                index++
            }
        }

        val builder = StringBuilder(39)
        index = 0
        while (index < 8) {
            if (index == bestStart) {
                builder.append("::")
                index += bestLength
                continue
            }
            builder.append(groups[index].toString(16))
            if (index != 7) {
                // Перед сжатым блоком двоеточие добавит само "::".
                if (index + 1 != bestStart) builder.append(':')
            }
            index++
        }
        return builder.toString()
    }
}
