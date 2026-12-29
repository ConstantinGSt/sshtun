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
 * Глобальный логгер приложения (Task 9.1, Task 21.2).
 *
 * - Хранит логи в памяти как [StateFlow] списка строк, чтобы UI мог подписаться и
 *   показывать их в реальном времени (окно логов на главном экране, Task 9.3).
 * - Потокобезопасен: записи могут идти с IO-потоков SSH/VPN/DNS.
 * - Обязательно фильтрует секреты (пароли, passphrase, приватные ключи) и
 *   не допускает утечки реальных адресов серверов в лог.
 * - Файл [SESSION_LOG_FILE_NAME] в Downloads содержит строго последние
 *   [MAX_LINES] строк текущей сессии; при старте приложения (Application.onCreate)
 *   файл перезаписывается (старый файл из предыдущей установки APK удаляется).
 * - Сообщение с маркером "SOCKS5 UDP-in-TCP" логируется не чаще одного раза за сессию.
 *
 * ВАЖНО (security): вызывающий код НЕ должен передавать пароли/ключи/хосты.
 * Санитайзер — вторая линия защиты на случай случайной передачи.
 */
object AppLogger {

    /** Максимальное число строк в буфере, чтобы не раздувать память при долгой сессии. */
    const val MAX_LINES: Int = 500

    /**
     * Имя файла лога сессии в системной папке Downloads (Task 21.2).
     * Файл перезаписывается при старте приложения и содержит строго
     * последние [MAX_LINES] строк текущей сессии.
     */
    const val SESSION_LOG_FILE_NAME: String = "ProxySSH_session.log"

    /**
     * Маркер сообщения о поднятой UDP-in-TCP сессии (локальный SOCKS5 UDP-in-TCP).
     * Task 21.2: такое сообщение логируется не чаще одного раза за сессию.
     */
    private const val UDP_IN_TCP_LOG_MARKER: String = "SOCKS5 UDP-in-TCP"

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

    // Task 21.2: сообщение "SOCKS5 UDP-in-TCP" логируется не чаще одного раза за сессию.
    // Остальные сообщения с этим маркером (например, "отклонённый целевой порт ...")
    // подавляются вместе с первым, чтобы не спамить UI-терминал и файл.
    @Volatile
    private var udpLoggedOnce: Boolean = false

    // Task 22.1: in-process монитор исходящих сетевых событий.
    // Храним только санитизированные записи (без секретов/реальных IP пользователя).
    private val networkEventsLock = Any()
    private val _networkEvents = ArrayDeque<NetworkConnectionEvent>(MAX_NETWORK_EVENTS)

    private val initLock = Any()

    /**
     * Инициализирует запись логов в системную папку Downloads (Task 9.2, Task 21.2).
     * Безопасно вызывать многократно (из Activity/Service) — повторная инициализация игнорируется.
     *
     * Task 21.2: при первой инициализации (из `Application.onCreate`) начинается новая сессия:
     * буфер логов сбрасывается, а файл [SESSION_LOG_FILE_NAME] перезаписывается
     * (старый файл, например из предыдущей установки APK, больше не остаётся).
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
                // Задача 21.2: новая сессия — чистый буфер и сброс флага уникального лога.
                resetSession()
                // Настраиваем файловую цель (MediaStore.Downloads на API 29+,
                // с автоматическим fallback на прямой файл при SecurityException).
                setupFileSink(app)
                fileSinkReady = true
                // Перезаписываем файл пустым снимком, чтобы старый файл не оставался.
                publishFileSnapshot()
            } catch (t: Throwable) {
                // Не роняем приложение из-за проблем с файловым логом: in-memory лог продолжит работать.
                android.util.Log.w("AppLogger", "Не удалось инициализировать файловый лог в Downloads", t)
            }
        }
    }

    /**
     * Task 21.2: сброс сессии — пустой буфер логов и сброс флага уникального лога
     * сообщения "SOCKS5 UDP-in-TCP".
     * Task 22.1: также сбрасываем монитор сетевых событий, чтобы сводка относилась
     * к текущей сессии процесса.
     */
    private fun resetSession() {
        _lines.value = emptyList()
        udpLoggedOnce = false
        synchronized(networkEventsLock) {
            _networkEvents.clear()
        }
    }

    /**
     * Task 21.2: настраивает файловую цель для [SESSION_LOG_FILE_NAME].
     * Android 10+: MediaStore.Downloads; при SecurityException (запрет доступа)
     * автоматически переходим на прямой файл в системной папке Downloads.
     */
    private fun setupFileSink(app: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            mediaStoreUri = resolveOrCreateDownloadsEntry(app)
        }
        if (mediaStoreUri == null) {
            // Fallback для API 8-9 и для устройств, где MediaStore недоступен (SecurityException).
            val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            if (!dir.exists()) dir.mkdirs()
            legacyFile = File(dir, SESSION_LOG_FILE_NAME)
        }
    }

    /**
     * Устанавливает process-wide обработчик необработанных исключений (Task 11.2).
     *
     * Зачем: любой фатальный краш (в т.ч. JNI/UnsatisfiedLinkError в tun2socks, NPE в сервисе)
     * должен попасть в AppLogger и в файл Downloads/ProxySSH_session.log до завершения процесса.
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
     * если процесс упадёт сразу после JNI-вызова, строки уже будут в ProxySSH_session.log.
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
        // Task 21.2: очистка также сбрасывает флаг уникального лога.
        resetSession()
        val ctx = appContext ?: return
        // Перезаписываем файл пустым снимком (файл содержит 0 строк).
        fileExecutor.execute {
            try {
                writeSessionFile(ctx)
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

    /**
     * Task 22.1: фиксирует сетевое событие процесса в in-memory мониторе.
     *
     * Запись используется в диагностике для подтверждения, что приложение
     * инициирует только ожидаемые соединения (SSH к профилю, loopback SOCKS5,
     * DNS-over-TCP через SSH, проверочный HTTPS через туннель).
     *
     * ВАЖНО (security): destinationHost/destinationPort санитизируются перед сохранением.
     * Для пользовательского SSH-сервера [NetworkEventKind.SSH_DIRECT] хост маскируется
     * как [USER_SSH_SERVER_LABEL], чтобы не раскрывать реальный адрес в логах/отчёте.
     */
    @Synchronized
    fun recordNetworkEvent(
        kind: NetworkEventKind,
        destinationHost: String,
        destinationPort: Int,
        protocol: String,
        via: String,
        allowed: Boolean = true,
        note: String = "",
        alsoLog: Boolean = true
    ) {
        val safeHost = when {
            kind == NetworkEventKind.SSH_DIRECT -> USER_SSH_SERVER_LABEL
            else -> sanitizeDestinationHost(destinationHost)
        }
        val safePort = destinationPort.takeIf { it in 1..65535 }?.toString() ?: "?"
        val event = NetworkConnectionEvent(
            timestamp = requireNotNull(timeFormat.get()).format(Date()),
            kind = kind,
            destination = "$safeHost:$safePort",
            protocol = protocol,
            via = via,
            allowed = allowed,
            note = sanitize(note)
        )
        synchronized(networkEventsLock) {
            if (_networkEvents.size >= MAX_NETWORK_EVENTS) {
                _networkEvents.removeFirst()
            }
            _networkEvents.addLast(event)
        }
        if (alsoLog) {
            val verdict = if (allowed) "ALLOWED" else "BLOCKED"
            i("NetMonitor", "[$verdict] ${event.kind} ${event.destination} proto=${event.protocol} via=${event.via}${if (event.note.isNotBlank()) " (${event.note})" else ""}")
        }
    }

    /** Task 22.1: снимок последних сетевых событий (санитизированный). */
    fun networkEventsSnapshot(): List<NetworkConnectionEvent> = synchronized(networkEventsLock) {
        _networkEvents.toList()
    }

    /**
     * Task 22.1: краткая сводка монитора для диагностики/логов.
     * Показывает счётчики по типам и подтверждает отсутствие неизвестных назначений.
     */
    fun networkEventsSummaryText(): String {
        val events = networkEventsSnapshot()
        if (events.isEmpty()) return "NetMonitor: событий нет (исходящих соединений не зафиксировано)"
        val byKind = events.groupingBy { it.kind }.eachCount().toSortedMap(compareBy { it.name })
        val unexpected = events.filterNot { isExpectedNetworkEvent(it) }
        return buildString {
            append("NetMonitor: всего=").append(events.size)
            byKind.forEach { (kind, count) -> append(", ").append(kind.name).append('=').append(count) }
            append(", unexpected=").append(unexpected.size)
            if (unexpected.isEmpty()) {
                append(" (левые хосты не обнаружены)")
            } else {
                append(" (ВНИМАНИЕ: есть неожиданные назначения)")
            }
        }
    }

    /** Проверка, что событие относится к ожидаемому набору сетевых назначений приложения. */
    internal fun isExpectedNetworkEvent(event: NetworkConnectionEvent): Boolean {
        if (!event.allowed) return false
        return when (event.kind) {
            NetworkEventKind.SSH_DIRECT ->
                event.destination.startsWith("$USER_SSH_SERVER_LABEL:") && event.via == "DIRECT_TCP"
            NetworkEventKind.SOCKS5_LOOPBACK ->
                (event.destination == "127.0.0.1:10808" || event.destination == "::1:10808") &&
                    event.via == "LOOPBACK"
            NetworkEventKind.DNS_OVER_SSH ->
                event.destination in ALLOWED_DNS_DESTINATIONS && event.via == "SSH_SOCKS5_TCP"
            NetworkEventKind.HTTPS_PROBE ->
                event.destination in ALLOWED_PROBE_DESTINATIONS && event.via == "SSH_SOCKS5_TCP"
            NetworkEventKind.SYSTEM_DNS_CHECK ->
                event.destination in ALLOWED_SYSTEM_DNS_CHECK_DESTINATIONS && event.via == "SYSTEM_RESOLVER"
        }
    }

    /** Санитизация адреса назначения для монитора (loopback/public DNS сохраняем, остальное маскируем). */
    private fun sanitizeDestinationHost(host: String): String {
        val trimmed = host.trim()
        if (trimmed.isEmpty()) return "[EMPTY_HOST]"
        val lower = trimmed.lowercase(Locale.US)
        // Явно разрешённые проверочные домены.
        if (lower in ALLOWED_PROBE_DOMAINS) return lower
        // IP-адреса: переиспользуем существующий санитайзер (он оставляет loopback/public DNS).
        val asIp = sanitize(trimmed)
        // Если санитайзер замаскировал IP — это внешний/пользовательский адрес.
        if (asIp != trimmed) return asIp
        // Если это IP-литерал и санитайзер его сохранил (loopback/public DNS) — оставляем.
        if (looksLikeIpLiteral(trimmed)) return trimmed
        // Неизвестные домены маскируем.
        return "[REDACTED_HOST]"
    }

    /** Грубая проверка, что строка — IP-литерал (IPv4/IPv6), а не доменное имя. */
    private fun looksLikeIpLiteral(value: String): Boolean {
        if (value.contains(':')) return true // IPv6 literal (в т.ч. ::1)
        return IPV4_REGEX.matches(value)
    }

    @Synchronized
    private fun append(level: String, tag: String, message: String, throwable: Throwable?) {
        // Task 21.2: сообщение с маркером "SOCKS5 UDP-in-TCP" логируется
        // не чаще одного раза за сессию. Остальные сообщения с этим маркером
        // (например, "отклонённый целевой порт ...") подавляются вместе с первым,
        // чтобы не спамить UI-терминал и файл.
        if (message.contains(UDP_IN_TCP_LOG_MARKER)) {
            if (udpLoggedOnce) return
            udpLoggedOnce = true
        }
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
        // Task 21.2: файл всегда содержит строго последние MAX_LINES строк сессии,
        // поэтому переписываем весь снимок (перезаписывая файл), а не дописываем отдельные строки.
        publishFileSnapshot()
    }

    /**
     * Task 21.2: переписывает файл лога в Downloads на текущее содержимое памяти
     * (строго последние MAX_LINES строк сессии), обрезая старое содержимое.
     * Вызывается из fileExecutor (и из clear()).
     */
    private fun writeSessionFile(context: Context) {
        ensureFileSinkReady(context)
        // Снимок = последние MAX_LINES строк текущей сессии (та же грань, что и в памяти).
        val snapshot = _lines.value
        val payload = snapshot.joinToString(separator = "\n", postfix = "\n")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uri = mediaStoreUri ?: return
            // "rwt" = read+write+truncate: полностью заменяем содержимое записи.
            context.contentResolver.openOutputStream(uri, "rwt")?.use { out ->
                out.write(payload.toByteArray(Charsets.UTF_8))
                out.flush()
            }
        } else {
            val file = legacyFile ?: return
            // Перезапись целиком (режим без append); файл остаётся в Downloads.
            FileOutputStream(file, false).use { out ->
                out.write(payload.toByteArray(Charsets.UTF_8))
                out.flush()
            }
        }
    }

    /**
     * Task 21.2: публикует текущий снимок логов в файл, перезаписывая его.
     * Вызывается из fileExecutor-потока.
     */
    private fun publishFileSnapshot() {
        val ctx = appContext ?: return
        fileExecutor.execute {
            try {
                writeSessionFile(ctx)
            } catch (t: Throwable) {
                // Не используем AppLogger.* здесь, чтобы избежать рекурсии при ошибке записи.
                android.util.Log.w("AppLogger", "Не удалось записать снимок лога в файл", t)
            }
        }
    }

    /** Ленивая повторная инициализация файловой цели (если init() ещё не вызывался или сорвался). */
    private fun ensureFileSinkReady(context: Context) {
        if (fileSinkReady) return
        init(context)
    }

    /**
     * Task 21.2: находит (или создаёт) запись [SESSION_LOG_FILE_NAME] в MediaStore.Downloads.
     * При SecurityException (запрет доступа к MediaStore.Downloads) возвращает null,
     * чтобы вызывающий код переключился на fallback (прямой файл в Downloads).
     */
    private fun resolveOrCreateDownloadsEntry(context: Context): android.net.Uri? {
        return try {
            findOrGetSessionFileEntry(context)
        } catch (t: SecurityException) {
            // Task 21.2: доступ к MediaStore.Downloads запрещён (SecurityException).
            // Возвращаем null — setupFileSink переключится на fallback (прямой файл в Downloads).
            null
        }
    }

    /**
     * Находит существующую запись [SESSION_LOG_FILE_NAME] в MediaStore.Downloads или создаёт новую.
     * Если старый файл остался от предыдущей установки APK, запись автоматически пересоздаётся.
     * Вызывать только на API 29+. Возвращает null, если запись создать не удалось.
     */
    private fun findOrGetSessionFileEntry(context: Context): android.net.Uri? {
        val resolver = context.contentResolver
        val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
        val relativePath = Environment.DIRECTORY_DOWNLOADS + "/"

        // Сначала пытаемся найти уже существующий наш файл, чтобы не плодить дубликаты.
        val projection = arrayOf(MediaStore.Downloads._ID)
        val selection = "${MediaStore.Downloads.DISPLAY_NAME}=? AND ${MediaStore.Downloads.RELATIVE_PATH}=?"
        val selectionArgs = arrayOf(SESSION_LOG_FILE_NAME, relativePath)
        resolver.query(collection, projection, selection, selectionArgs, null)?.use { cursor ->
            val idIndex = cursor.getColumnIndex(MediaStore.Downloads._ID)
            if (idIndex >= 0 && cursor.moveToFirst()) {
                val id = cursor.getLong(idIndex)
                return android.content.ContentUris.withAppendedId(collection, id)
            }
        }

        // Файла нет — создаём новую запись в Downloads.
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, SESSION_LOG_FILE_NAME)
            put(MediaStore.Downloads.MIME_TYPE, "text/plain")
            put(MediaStore.Downloads.RELATIVE_PATH, relativePath)
            // IS_PENDING не ставим: файл сразу доступен пользователю; пишем rewrite-ами.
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

    // Task 22.1: лимит записей монитора сетевых событий (защита от роста памяти).
    private const val MAX_NETWORK_EVENTS = 200
    // Маска для пользовательского SSH-сервера: реальный хост/домен не пишем в лог.
    internal const val USER_SSH_SERVER_LABEL = "[USER_SSH_SERVER]"
    private val ALLOWED_DNS_DESTINATIONS = setOf("1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "8.8.4.4:53", "9.9.9.9:53")
    private val ALLOWED_PROBE_DESTINATIONS = setOf("google.com:443")
    private val ALLOWED_SYSTEM_DNS_CHECK_DESTINATIONS = setOf("google.com:0")
    private val ALLOWED_PROBE_DOMAINS = setOf("google.com")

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

/** Task 22.1: тип ожидаемого сетевого события приложения. */
enum class NetworkEventKind {
    /** Прямое TCP-подключение SSH-клиента к серверу из профиля пользователя. */
    SSH_DIRECT,
    /** Локальное подключение к loopback SOCKS5 (127.0.0.1:10808). */
    SOCKS5_LOOPBACK,
    /** DNS-over-TCP запрос, отправленный через SSH/SOCKS5 к публичному DNS. */
    DNS_OVER_SSH,
    /** HTTPS-проверка связности через локальный SOCKS5/SSH-туннель. */
    HTTPS_PROBE,
    /** Проверка системного DNS-резолвера (без прямого сокета к внешнему хосту). */
    SYSTEM_DNS_CHECK
}

/**
 * Task 22.1: санитизированная запись о сетевом событии процесса.
 * Реальные адреса пользовательского SSH-сервера не хранятся (маскируются).
 */
data class NetworkConnectionEvent(
    val timestamp: String,
    val kind: NetworkEventKind,
    val destination: String,
    val protocol: String,
    val via: String,
    val allowed: Boolean,
    val note: String = ""
)
