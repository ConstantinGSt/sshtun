package com.proxyssh.data.transfer

import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.domain.validation.HostValidator

/**
 * Разобранное содержимое файла профиля `.proxyssh.json` (Task 20.2).
 * Содержит секрет в открытом виде, поэтому НЕ должен попадать в логи и UI-состояние списка.
 */
data class DecodedProfileFile(
    val name: String,
    val host: String,
    val port: Int,
    val username: String,
    val authType: AuthType,
    val secret: String,
    val passphrase: String?
)

/**
 * Чистый Kotlin-кодек JSON-файла профиля (без org.json, чтобы работать в JVM unit-тестах).
 *
 * Формат (плоский JSON-объект):
 * `{ "name": "...", "host": "...", "port": 22, "username": "...",
 *    "authType": "PASSWORD"|"KEY", "secret": "...", "passphrase": "..." }`
 *
 * ВАЖНО (security): файл содержит пароль/приватный ключ в открытом виде.
 * Экспорт разрешён только для незалоченных профилей (см. SettingsViewModel).
 */
object ProfileJsonCodec {

    private const val KEY_NAME = "name"
    private const val KEY_HOST = "host"
    private const val KEY_PORT = "port"
    private const val KEY_USERNAME = "username"
    private const val KEY_AUTH_TYPE = "authType"
    private const val KEY_SECRET = "secret"
    private const val KEY_PASSPHRASE = "passphrase"

    /** Сериализует профиль и секрет в JSON-строку. */
    fun encode(profile: ServerProfile, secret: ServerSecret): String {
        // Извлекаем строковые значения секрета в зависимости от типа аутентификации.
        val rawSecret = when (secret) {
            is ServerSecret.Password -> secret.password
            is ServerSecret.PrivateKey -> secret.privateKey
        }
        val passphrase = (secret as? ServerSecret.PrivateKey)?.passphrase.orEmpty()

        return buildString {
            append("{\n")
            appendStringField(KEY_NAME, profile.name, comma = true)
            appendStringField(KEY_HOST, profile.host, comma = true)
            // Порт пишем числом (без кавычек), как требует формат.
            append("  \"").append(KEY_PORT).append("\": ").append(profile.port).append(",\n")
            appendStringField(KEY_USERNAME, profile.username, comma = true)
            appendStringField(KEY_AUTH_TYPE, profile.authType.name, comma = true)
            appendStringField(KEY_SECRET, rawSecret, comma = true)
            appendStringField(KEY_PASSPHRASE, passphrase, comma = false)
            append("}\n")
        }
    }

    /**
     * Разбирает и валидирует JSON-файл профиля.
     * @throws IllegalArgumentException если JSON битый или поля не проходят валидацию.
     */
    fun decode(json: String): DecodedProfileFile {
        // BOM иногда добавляют файловые редакторы — безопасно отрезаем перед парсингом.
        val normalized = json.removePrefix("\uFEFF")
        val obj = JsonParser(normalized).parse()

        val name = obj.optionalString(KEY_NAME).orEmpty()
        val host = obj.requireString(KEY_HOST).trim()
        require(HostValidator.isValidHost(host)) { "Некорректный адрес сервера в файле профиля" }

        val port = parsePort(obj[KEY_PORT])
        val username = obj.requireString(KEY_USERNAME).trim()
        require(username.isNotEmpty()) { "Не указан логин в файле профиля" }

        val authType = when (obj.requireString(KEY_AUTH_TYPE).trim().uppercase()) {
            "PASSWORD" -> AuthType.PASSWORD
            "KEY", "PRIVATE_KEY" -> AuthType.KEY
            else -> throw IllegalArgumentException("Неизвестный тип аутентификации в файле профиля")
        }

        val secret = obj.requireString(KEY_SECRET)
        // Для пароля пустая строка недопустима; для ключа — только пробелы/переводы строк.
        if (authType == AuthType.PASSWORD) {
            require(secret.isNotEmpty()) { "Пустой пароль в файле профиля" }
        } else {
            require(secret.isNotBlank()) { "Пустой приватный ключ в файле профиля" }
        }

        // Passphrase имеет смысл только для ключа; пустую строку храним как null.
        val passphrase = obj.optionalString(KEY_PASSPHRASE)?.takeIf { it.isNotEmpty() }

        return DecodedProfileFile(
            name = name,
            host = host,
            port = port,
            username = username,
            authType = authType,
            secret = secret,
            passphrase = passphrase
        )
    }

    private fun StringBuilder.appendStringField(key: String, value: String, comma: Boolean) {
        append("  \"").append(key).append("\": \"").append(escapeJson(value)).append('"')
        if (comma) append(',')
        append('\n')
    }

    /** Экранирует строку по правилам JSON (RFC 8259), включая управляющие символы. */
    private fun escapeJson(value: String): String = buildString(value.length + 16) {
        for (ch in value) {
            when (ch) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                else -> {
                    if (ch < ' ') {
                        // Остальные управляющие символы кодируем как \uXXXX.
                        append("\\u").append(ch.code.toString(16).padStart(4, '0'))
                    } else {
                        append(ch)
                    }
                }
            }
        }
    }

    private fun parsePort(value: Any?): Int {
        val port: Int? = when (value) {
            is Long -> value.takeIf { it in 1L..65535L }?.toInt()
            is Double -> value.takeIf { it % 1.0 == 0.0 && it in 1.0..65535.0 }?.toInt()
            // Терпимо принимаем порт строкой ("22"), если файл поправили вручную.
            is String -> value.trim().toIntOrNull()?.takeIf { it in 1..65535 }
            else -> null
        }
        return port ?: throw IllegalArgumentException("Некорректный порт в файле профиля (1..65535)")
    }

    private fun Map<String, Any?>.requireString(key: String): String =
        this[key] as? String ?: throw IllegalArgumentException("Отсутствует поле \"$key\"")

    private fun Map<String, Any?>.optionalString(key: String): String? = when (val value = this[key]) {
        null -> null
        is String -> value
        else -> throw IllegalArgumentException("Поле \"$key\" должно быть строкой")
    }

    /** Минимальный рекурсивный JSON-парсер: объекты, массивы, строки, числа, bool, null. */
    private class JsonParser(private val source: String) {
        private var index = 0

        fun parse(): Map<String, Any?> {
            skipWhitespace()
            val value = parseValue()
            skipWhitespace()
            if (index != source.length) fail("Лишние символы после JSON-объекта")
            @Suppress("UNCHECKED_CAST")
            return value as? Map<String, Any?> ?: fail("Ожидался JSON-объект")
        }

        private fun parseValue(): Any? {
            skipWhitespace()
            if (index >= source.length) fail("Неожиданный конец файла")
            return when (val ch = source[index]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> { expectLiteral("true"); true }
                'f' -> { expectLiteral("false"); false }
                'n' -> { expectLiteral("null"); null }
                else -> if (ch == '-' || ch in '0'..'9') parseNumber() else fail("Неожиданный символ '$ch'")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            expect('{')
            val result = LinkedHashMap<String, Any?>()
            skipWhitespace()
            if (peek() == '}') {
                index++
                return result
            }
            while (true) {
                skipWhitespace()
                val key = parseString()
                skipWhitespace()
                expect(':')
                result[key] = parseValue()
                skipWhitespace()
                when (peek()) {
                    ',' -> index++
                    '}' -> {
                        index++
                        return result
                    }
                    else -> fail("Ожидалась ',' или '}'")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            expect('[')
            val result = ArrayList<Any?>()
            skipWhitespace()
            if (peek() == ']') {
                index++
                return result
            }
            while (true) {
                result.add(parseValue())
                skipWhitespace()
                when (peek()) {
                    ',' -> index++
                    ']' -> {
                        index++
                        return result
                    }
                    else -> fail("Ожидалась ',' или ']'")
                }
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (true) {
                if (index >= source.length) fail("Незакрытая строка")
                val ch = source[index++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> {
                        if (index >= source.length) fail("Незавершённая escape-последовательность")
                        when (val esc = source[index++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (index + 4 > source.length) fail("Неверная \\u-последовательность")
                                val hex = source.substring(index, index + 4)
                                val code = hex.toIntOrNull(16) ?: fail("Неверная \\u-последовательность")
                                sb.append(code.toChar())
                                index += 4
                            }
                            else -> fail("Неизвестная escape-последовательность \\$esc")
                        }
                    }
                    ch < ' ' -> fail("Управляющий символ внутри строки")
                    else -> sb.append(ch)
                }
            }
        }

        private fun parseNumber(): Number {
            val start = index
            if (source[index] == '-') index++
            while (index < source.length && source[index] in '0'..'9') index++
            var isFractional = false
            if (index < source.length && source[index] == '.') {
                isFractional = true
                index++
                while (index < source.length && source[index] in '0'..'9') index++
            }
            if (index < source.length && (source[index] == 'e' || source[index] == 'E')) {
                isFractional = true
                index++
                if (index < source.length && (source[index] == '+' || source[index] == '-')) index++
                while (index < source.length && source[index] in '0'..'9') index++
            }
            val raw = source.substring(start, index)
            return if (isFractional) {
                raw.toDoubleOrNull() ?: fail("Некорректное число '$raw'")
            } else {
                raw.toLongOrNull() ?: fail("Некорректное число '$raw'")
            }
        }

        private fun expectLiteral(literal: String) {
            if (!source.startsWith(literal, index)) fail("Ожидалось '$literal'")
            index += literal.length
        }

        private fun expect(expected: Char) {
            skipWhitespace()
            if (index >= source.length || source[index] != expected) fail("Ожидался символ '$expected'")
            index++
        }

        private fun peek(): Char = source.getOrNull(index) ?: fail("Неожиданный конец файла")

        private fun skipWhitespace() {
            while (index < source.length && source[index].let { it == ' ' || it == '\t' || it == '\n' || it == '\r' }) {
                index++
            }
        }

        private fun fail(message: String): Nothing =
            throw IllegalArgumentException("Некорректный JSON профиля: $message")
    }
}
