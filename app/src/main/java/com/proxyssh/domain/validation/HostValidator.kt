package com.proxyssh.domain.validation

/**
 * Чистая (не зависящая от Android) валидация параметров SSH-профиля:
 * IPv4, IPv6, доменного имени и TCP-порта.
 * Использование обычных функций вместо regex упрощает тестирование на JVM.
 */
object HostValidator {

    /** Проверяет, что строка является корректным IPv4, IPv6 или доменным именем. */
    fun isValidHost(raw: String): Boolean {
        val host = raw.trim()
        if (host.isEmpty()) return false
        return isValidIpv4(host) || isValidIpv6(host) || isValidDomain(host)
    }

    /** Строгий IPv4: ровно 4 октета 0..255 без ведущих нулей (кроме "0"). */
    fun isValidIpv4(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { octet ->
            if (octet.isEmpty() || octet.length > 3) return@all false
            // Ведущие нули запрещены: "01.2.3.4" неоднозначно трактуется разными парсерами.
            if (octet.length > 1 && octet[0] == '0') return@all false
            if (!octet.all { it in '0'..'9' }) return@all false
            val value = octet.toIntOrNull() ?: return@all false
            value in 0..255
        }
    }

    /**
     * Строгий IPv6-парсер без DNS-запросов:
     * поддерживает сжатие "::", встроенный IPv4-хвост и отсекает zone-id.
     */
    fun isValidIpv6(raw: String): Boolean {
        val host = raw.trim()
        // Zone-id (fe80::1%eth0) в адресе сервера не поддерживаем.
        if (!host.contains(':') || host.contains('%')) return false
        if (host.contains(":::")) return false

        val doubleColonIndex = host.indexOf("::")
        if (doubleColonIndex >= 0) {
            // Второе вхождение "::" делает адрес неоднозначным.
            if (host.indexOf("::", doubleColonIndex + 1) >= 0) return false
            val leftPart = host.substring(0, doubleColonIndex)
            val rightPart = host.substring(doubleColonIndex + 2)
            val left = parseIpv6Groups(leftPart, allowIpv4Tail = false) ?: return false
            val right = parseIpv6Groups(rightPart, allowIpv4Tail = true) ?: return false
            // "::" заменяет как минимум одну группу из 8 (16 бит).
            return left + right <= 7
        }

        return parseIpv6Groups(host, allowIpv4Tail = true) == 8
    }

    /**
     * Доменное имя в ASCII-форме: минимум два label, каждый 1..63 символа,
     * допустимы латиница, цифры и дефис (не в начале/конце label).
     */
    fun isValidDomain(raw: String): Boolean {
        val host = raw.trim()
        if (host.isEmpty() || host.length > 253) return false
        if (host.startsWith('.') || host.endsWith('.') || host.contains("..")) return false

        val labels = host.split('.')
        if (labels.size < 2) return false
        if (labels.any { it.length !in 1..63 }) return false
        if (labels.any { label -> label.first() == '-' || label.last() == '-' }) return false
        if (labels.any { label -> label.any { ch -> !isAsciiAlphanumeric(ch) && ch != '-' } }) return false

        val tld = labels.last()
        // TLD не может быть короче 2 символов и целиком состоять из цифр
        // (иначе "999.999.999.999" прошёл бы как домен).
        if (tld.length < 2) return false
        return tld.any { ch -> ch in 'a'..'z' || ch in 'A'..'Z' }
    }

    /**
     * Парсит порт из строки: только цифры, значение 1..65535.
     * Возвращает null для пустой/некорректной строки.
     */
    fun parsePort(raw: String): Int? {
        val value = raw.trim()
        if (value.isEmpty() || value.length > 5) return null
        if (!value.all { it in '0'..'9' }) return null
        val port = value.toIntOrNull() ?: return null
        return port.takeIf { it in 1..65535 }
    }

    /** Разбирает список 16-битных групп (или IPv4-хвоста как двух групп). */
    private fun parseIpv6Groups(part: String, allowIpv4Tail: Boolean): Int? {
        if (part.isEmpty()) return 0
        val tokens = part.split(':')
        var groups = 0
        tokens.forEachIndexed { index, token ->
            if (token.isEmpty()) return null
            if (token.contains('.')) {
                // Встроенный IPv4 допустим только в самом конце и занимает 2 группы.
                if (!allowIpv4Tail || index != tokens.lastIndex || !isValidIpv4(token)) return null
                groups += 2
            } else {
                if (token.length > 4) return null
                if (!token.all { ch -> ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F' }) return null
                groups += 1
            }
        }
        return groups
    }

    private fun isAsciiAlphanumeric(ch: Char): Boolean =
        ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9'
}
