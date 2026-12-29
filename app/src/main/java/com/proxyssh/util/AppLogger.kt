package com.proxyssh.util

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.File
import java.io.FileOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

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

    /** Имя файла лога в системной папке Downloads (Task 9.2). */
    const val LOG_FILE_NAME: String = "ProxySSH_log.txt"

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

    // Application context для доступа к ContentResolver/файловой системе. Не держит Activity.
    @Volatile
    private var appContext: Context? = null

    // Однопоточный executor: запись в файл идёт асинхронно и последовательно,
    // чтобы не блокировать сетевые потоки (SSH/VPN/DNS) и не перемешивать строки.
    // Альтернатива: корутины + Mutex, но AppLogger — singleton без lifecycle-scope.
    private val fileExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "AppLogger-FileWriter").apply { isDaemon = true }
    }

    // Uri записи в MediaStore.Downloads (API 29+). null пока не инициализирован или недоступен.
    @Volatile
    private var mediaStoreUri: android.net.Uri? = null

    // Прямой файл для API 26-28 (Environment.DIRECTORY_DOWNLOADS). null если не используется.
    @Volatile
    private var legacyFile: File? = null

    // Гарантируем однократную инициализацию файловой цели.
    @Volatile
    private var fileSinkReady: Boolean = false

    // Гарантируем однократную установку обработчика фатальных исключений.
    @Volatile
    private var crashHandlerInstalled: Boolean = false

    private val initLock = Any()

    /**
     * Инициализирует запись логов в системную папку Downloads (Task 9.2).
     * Безопасно вызывать многократно (из Activity/Service) — повторная инициализация игнорируется.
     *
     * Контекст сохраняется как applicationContext, поэтому утечки Activity не происходит.
     */
    fun init(context: Context) {
        val app = context.applicationContext
        appContext = app
        if (fileSinkReady) return
        synchronized(initLock) {
            if (fileSinkReady) return
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    // Android 10+: MediaStore.Downloads, без разрешений на запись в память.
                    mediaStoreUri = resolveOrCreateDownloadsEntry(app)
                } else {
                    // Android 8-9: прямой путь в системную папку Downloads (без лишних разрешений
                    // по условию задачи; доступ может зависеть от устройства/политик).
                    val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                    if (!dir.exists()) dir.mkdirs()
                    legacyFile = File(dir, LOG_FILE_NAME)
                }
                fileSinkReady = true
                // Сбрасываем уже накопленные in-memory логи в файл, чтобы не терять ранние события.
                val snapshot = _lines.value
                if (snapshot.isNotEmpty()) {
                    val payload = snapshot.joinToString(separator = "\n", postfix = "\n")
                    fileExecutor.execute {
                        try {
                            appendToFileSink(app, payload)
                        } catch (t: Throwable) {
                            android.util.Log.w("AppLogger", "Не удалось записать начальный снимок лога в файл", t)
                        }
                    }
                }
            } catch (t: Throwable) {
                // Не роняем приложение из-за проблем с файловым логом: in-memory лог продолжит работать.
                android.util.Log.w("AppLogger", "Не удалось инициализировать файловый лог в Downloads", t)
            }
        }
    }

    /**
     * Устанавливает process-wide обработчик необработанных исключений (Task 11.2).
     *
     * Зачем: любой фатальный краш (в т.ч. JNI/UnsatisfiedLinkError в tun2socks, NPE в сервисе)
     * должен попасть в AppLogger и в файл Downloads/ProxySSH_log.txt до завершения процесса.
     * Альтернатива: try/catch в отдельных местах — не ловит крэши в фоновых потоках/нативных
     * колбэках и оставляет "пустой" лог.
     */
    fun installCrashHandler() {
        if (crashHandlerInstalled) return
        synchronized(initLock) {
            if (crashHandlerInstalled) return
            val previous = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
                try {
                    // Логируем в память + ставим запись в файловую очередь.
                    e("FATAL", "Uncaught exception in thread=${thread.name}", throwable)
                    // Блокирующая очистка очереди: даём файлу реально дописаться до kill процесса.
                    flushFileExecutorBlocking()
                } catch (_: Throwable) {
                    // Обработчик падения не должен сам падать.
                } finally {
                    // Сохраняем стандартное поведение системы/предыдущего обработчика.
                    previous?.uncaughtException(thread, throwable)
                }
            }
            crashHandlerInstalled = true
        }
    }

    /**
     * Best-effort ожидание записи всех уже поставленных лог-строк в файл.
     * Используется при фатальном краше и для диагностики нативного краша (Task 16.1):
     * если процесс упадёт сразу после JNI-вызова, строки уже будут в ProxySSH_log.txt.
     *
     * @param timeoutMs максимальное время ожидания; по истечении просто возвращаемся.
     */
    fun flushFileLog(timeoutMs: Long = 2_000L) {
        try {
            // no-op задача выполняется после всех предыдущих write-задач (single-thread executor).
            // Это гарантирует, что все append-задачи, поставленные до вызова, уже отработали.
            fileExecutor.submit { }.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {
            // Если не успели — это best-effort; in-memory лог уже обновлён.
        }
    }

    /**
     * Best-effort ожидание записи всех уже поставленных лог-строк в файл.
     * Используется только при фатальном краше, чтобы не потерять последнюю ошибку.
     */
    private fun flushFileExecutorBlocking() {
        // Делегируем в публичный flush с тем же таймаутом 2 секунды.
        flushFileLog(2_000L)
    }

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

    /**
     * Очищает буфер логов в памяти и файл в Downloads (кнопка «Очистить лог»).
     * Файловая очистка выполняется асинхронно, чтобы не блокировать UI.
     */
    fun clear() {
        _lines.value = emptyList()
        val ctx = appContext ?: return
        // Сбрасываем файловую цель и пересоздаём пустой файл, чтобы очистка была надёжной
        // даже если предыдущий Uri/файл стал недоступен.
        fileExecutor.execute {
            try {
                clearFileSink(ctx)
            } catch (t: Throwable) {
                android.util.Log.w("AppLogger", "Не удалось очистить файловый лог", t)
            }
        }
    }

    /**
     * Возвращает текущий лог одной строкой (для копирования/экспорта в следующих задачах).
     * Секреты уже отфильтрованы на этапе записи.
     */
    fun snapshotText(): String = _lines.value.joinToString(separator = "\n")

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
        // Зеркалируем в файл Downloads асинхронно (Task 9.2).
        val ctx = appContext
        if (ctx != null) {
            val payload = newLines.joinToString(separator = "\n", postfix = "\n")
            fileExecutor.execute {
                try {
                    appendToFileSink(ctx, payload)
                } catch (t: Throwable) {
                    // Не используем AppLogger.* здесь, чтобы избежать рекурсии при ошибке записи.
                    android.util.Log.w("AppLogger", "Не удалось записать строку лога в файл", t)
                }
            }
        }
    }

    /**
     * Дописывает готовый (уже санитайзированный) текст в файл лога в Downloads.
     * Вызывается ТОЛЬКО с fileExecutor.
     */
    private fun appendToFileSink(context: Context, payload: String) {
        ensureFileSinkReady(context)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uri = mediaStoreUri ?: return
            // "wa" = write+append: дописываем в конец без перезаписи существующего содержимого.
            context.contentResolver.openOutputStream(uri, "wa")?.use { out ->
                out.write(payload.toByteArray(Charsets.UTF_8))
                out.flush()
            }
        } else {
            val file = legacyFile ?: return
            FileOutputStream(file, true).use { out ->
                out.write(payload.toByteArray(Charsets.UTF_8))
                out.flush()
            }
        }
    }

    /**
     * Очищает файл лога в Downloads. Вызывается ТОЛЬКО с fileExecutor.
     * Для MediaStore перезаписываем содержимое через режим "rwt" (truncate).
     */
    private fun clearFileSink(context: Context) {
        ensureFileSinkReady(context)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uri = mediaStoreUri ?: return
            // "rwt" обрезает файл до нуля, сохраняя ту же запись MediaStore.
            context.contentResolver.openOutputStream(uri, "rwt")?.use { out ->
                out.write(ByteArray(0))
                out.flush()
            }
        } else {
            val file = legacyFile ?: return
            // Перезапись пустым содержимым; файл остаётся в Downloads.
            FileOutputStream(file, false).use { out ->
                out.flush()
            }
        }
    }

    /** Ленивая повторная инициализация файловой цели (если init() ещё не вызывался или сорвался). */
    private fun ensureFileSinkReady(context: Context) {
        if (fileSinkReady) return
        init(context)
    }

    /**
     * Находит существующую запись ProxySSH_log.txt в MediaStore.Downloads или создаёт новую.
     * Возвращает Uri для последующей записи. Вызывать только на API 29+.
     */
    private fun resolveOrCreateDownloadsEntry(context: Context): android.net.Uri? {
        val resolver = context.contentResolver
        val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
        val relativePath = Environment.DIRECTORY_DOWNLOADS + "/"

        // Сначала пытаемся найти уже существующий наш файл, чтобы не плодить дубликаты.
        val projection = arrayOf(MediaStore.Downloads._ID)
        val selection = "${MediaStore.Downloads.DISPLAY_NAME}=? AND ${MediaStore.Downloads.RELATIVE_PATH}=?"
        val selectionArgs = arrayOf(LOG_FILE_NAME, relativePath)
        resolver.query(collection, projection, selection, selectionArgs, null)?.use { cursor ->
            val idIndex = cursor.getColumnIndex(MediaStore.Downloads._ID)
            if (idIndex >= 0 && cursor.moveToFirst()) {
                val id = cursor.getLong(idIndex)
                return android.content.ContentUris.withAppendedId(collection, id)
            }
        }

        // Файла нет — создаём новую запись в Downloads.
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, LOG_FILE_NAME)
            put(MediaStore.Downloads.MIME_TYPE, "text/plain")
            put(MediaStore.Downloads.RELATIVE_PATH, relativePath)
            // IS_PENDING не ставим: файл сразу доступен пользователю; пишем небольшими append-ами.
        }
        return resolver.insert(collection, values)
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
