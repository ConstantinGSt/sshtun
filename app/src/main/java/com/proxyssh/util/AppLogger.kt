package com.proxyssh.util

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Глобальный логгер приложения (Task 9.1).
 *
 * - Хранит логи в памяти как [StateFlow] списка строк, чтобы UI мог подписаться и
 *   показывать их в реальном времени (окно логов на главном экране, Task 9.3).
 * - Потокобезопасен: записи могут идти с IO-потоков SSH/VPN/DNS.
 * - Обязательно фильтрует секреты (пароли, passphrase, приватные ключи) и
 *   не допускает утечки реальных адресов серверов в лог.
 *
 * ВАЖНО (security): вызывающий код НЕ должен передавать пароли/ключи/хосты.
 * Санитайзер — вторая линия защиты на случай случайной передачи.
 */
object AppLogger {

    /** Максимальное число строк в буфере, чтобы не раздувать память при долгой сессии. */
    const val MAX_LINES: Int = 500

    // Формат времени фиксированный (UTC-подобный локальный не нужен; HH:mm:ss достаточно для отладки).
    private val timeFormat: ThreadLocal<SimpleDateFormat> = ThreadLocal.withInitial {
        SimpleDateFormat("HH:mm:ss.SSS", Locale.US).apply {
            // Локальное время устройства — удобнее при чтении лога пользователем.
            timeZone = TimeZone.getDefault()
        }
    }

    private val _lines = MutableStateFlow<List<String>>(emptyList())

    /** Наблюдаемый снимок логов (последние [MAX_LINES] строк). */
    val lines: StateFlow<List<String>> = _lines.asStateFlow()

    /** Добавляет информационное сообщение с тегом компонента. */
    fun i(tag: String, message: String) {
        append("I", tag, message, throwable = null)
    }

    /** Добавляет предупреждение. */
    fun w(tag: String, message: String, throwable: Throwable? = null) {
        append("W", tag, message, throwable)
    }

    /** Добавляет ошибку; стектрейс (если есть) тоже попадает в лог после фильтрации. */
    fun e(tag: String, message: String, throwable: Throwable? = null) {
        append("E", tag, message, throwable)
    }

    /** Очищает буфер логов (кнопка «Очистить лог», Task 9.2/9.3). */
    fun clear() {
        _lines.value = emptyList()
    }

    @Synchronized
    private fun append(level: String, tag: String, message: String, throwable: Throwable?) {
        val timestamp = requireNotNull(timeFormat.get()).format(Date())
        val safeTag = sanitize(tag)
        val safeMessage = sanitize(message)
        val baseLine = "$timestamp $level/$safeTag: $safeMessage"
        val newLines = buildList {
            add(baseLine)
            if (throwable != null) {
                // Стектрейс полезен для диагностики, но тоже пропускаем через санитайзер.
                val stack = sanitize(stackTraceToString(throwable))
                // Ограничиваем стектрейс, чтобы одна ошибка не вытеснила весь буфер.
                stack.lineSequence().take(MAX_STACK_LINES).forEach { add(it) }
            }
        }
        _lines.update { current ->
            val merged = current + newLines
            if (merged.size <= MAX_LINES) merged else merged.takeLast(MAX_LINES)
        }
    }

    private fun stackTraceToString(throwable: Throwable): String {
        val sw = StringWriter()
        throwable.printStackTrace(PrintWriter(sw))
        return sw.toString().trimEnd()
    }

    /**
     * Удаляет/маскирует секреты и чувствительные данные из строки лога.
     *
     * Фильтруем:
     * - PEM-блоки приватных ключей (OPENSSH/RSA/EC/PKCS8/ENCRYPTED);
     * - пары вида password=..., passphrase=..., secret=..., token=...;
     * - длинные base64-последовательности, похожие на ключевой материал;
     * - реальные (не loopback) IPv4/IPv6 адреса, чтобы не светить адрес сервера.
     */
    internal fun sanitize(input: String): String {
        if (input.isEmpty()) return input
        var s = input

        // PEM-блоки приватных ключей: заменяем целиком, включая тело.
        s = PEM_BLOCK_REGEX.replace(s, "[REDACTED_PRIVATE_KEY]")

        // Явные маркеры секретов в key=value / key: value / JSON-подобных фрагментах.
        s = SECRET_ASSIGNMENT_REGEX.replace(s) { mr ->
            "${mr.groupValues[1]}=[REDACTED]"
        }

        // Длинные base64/ключеподобные токены (не трогаем короткие строки).
        s = LONG_BASE64_REGEX.replace(s, "[REDACTED_KEY_MATERIAL]")

        // Публичные/реальные IP скрываем; loopback оставляем (он нужен для диагностики 127.0.0.1:10808/1053).
        s = IPV4_REGEX.replace(s) { mr ->
            val ip = mr.value
            if (isLoopbackIpv4(ip)) ip else "[REDACTED_IP]"
        }
        s = IPV6_REGEX.replace(s) { mr ->
            val ip = mr.value
            val colonCount = ip.count { it == ':' }
            val hasLetters = ip.any { ch -> ch in 'a'..'f' || ch in 'A'..'F' }
            val hasDoubleColon = ip.contains("::")
            // Таймстемпы вроде 12:34:56 имеют 2 двоеточия и только цифры — это не IPv6.
            val looksLikeIpv6 = hasDoubleColon || colonCount >= 4 || (hasLetters && colonCount >= 2)
            if (!looksLikeIpv6) ip
            else if (isLoopbackIpv6(ip)) ip
            else "[REDACTED_IP]"
        }

        return s
    }

    private fun isLoopbackIpv4(ip: String): Boolean {
        // Loopback нужен в логах для диагностики локальных прокси (127.0.0.1:10808/1053).
        if (ip.startsWith("127.")) return true
        // Публичные DNS-адреса не являются адресом пользовательского SSH-сервера,
        // их полезно видеть в логах при диагностике DNS-over-TCP.
        return ip in PUBLIC_DNS_IPV4_ALLOWLIST
    }

    private fun isLoopbackIpv6(ip: String): Boolean {
        val normalized = ip.lowercase(Locale.US)
        return normalized == "::1" || normalized == "0:0:0:0:0:0:0:1"
    }

    // Публичные DNS, которые приложение использует само (не секреты пользователя).
    private val PUBLIC_DNS_IPV4_ALLOWLIST = setOf(
        "1.1.1.1", "1.0.0.1",      // Cloudflare
        "8.8.8.8", "8.8.4.4",      // Google
        "9.9.9.9"                  // Quad9
    )

    // Максимум строк стектрейса на одну запись.
    private const val MAX_STACK_LINES = 40

    // PEM: от BEGIN до END, включая многострочное тело.
    private val PEM_BLOCK_REGEX = Regex(
        "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    )

    // password/passphrase/secret/token в типичных форматах логов и исключений.
    private val SECRET_ASSIGNMENT_REGEX = Regex(
        "(?i)(password|passphrase|secret|token|private[_-]?key)\\s*[=:]\\s*([^,;\\s\\]]+)"
    )

    // Длинные непрерывные base64/base64url фрагменты (часто куски ключей).
    private val LONG_BASE64_REGEX = Regex(
        "(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{80,}(?![A-Za-z0-9+/=_-])"
    )

    // IPv4 (грубое, но достаточное для санитайзинга логов).
    private val IPV4_REGEX = Regex(
        "\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b"
    )

    // IPv6: кандидат на маскирование (окончательное решение — в коде, чтобы не задеть таймстемпы 12:34:56).
    private val IPV6_REGEX = Regex(
        "(?i)(?<![A-Za-z0-9:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![A-Za-z0-9:])"
    )
}
