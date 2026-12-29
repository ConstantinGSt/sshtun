package com.proxyssh.data.transfer

import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.proxyssh.domain.models.ServerProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream

/**
 * Файловые операции импорта/экспорта профилей (Task 20.2).
 *
 * - API 29+ (Android 10+): запись через `MediaStore.Downloads` без разрешений на память.
 * - API 26-28 (Android 8-9): прямой путь в `Environment.DIRECTORY_DOWNLOADS`
 *   (как в AppLogger; на этих версиях запись может потребовать разрешение/политику устройства).
 *
 * Все операции с диском выполняются строго на [Dispatchers.IO].
 */
object DownloadsFileStore {

    /** Лимит размера импортируемого файла: защита от чтения гигантских/битых файлов в память. */
    const val MAX_IMPORT_BYTES: Int = 512 * 1024

    // Запрещённые для имён файлов символы + управляющие символы (защита от path traversal).
    private val UNSAFE_FILENAME_CHARS = Regex("[\\\\/:*?\"<>|\\p{Cntrl}]")
    private val WHITESPACE = Regex("\\s+")

    /**
     * Формирует безопасное имя файла вида `<имя_профиля>.proxyssh.json`.
     * Если имя пустое — использует хост и порт (адрес не попадает в логи, только в имя файла).
     */
    fun exportFileName(profile: ServerProfile): String {
        val base = profile.name.ifBlank { "${profile.host}_${profile.port}" }
        val sanitized = base
            .replace(UNSAFE_FILENAME_CHARS, "_")
            .replace(WHITESPACE, "_")
            // Точки по краям и ".." недопустимы в имени файла из соображений безопасности.
            .trim('.', '_')
            .take(60)
            .ifBlank { "profile" }
        return "$sanitized.proxyssh.json"
    }

    /** Читает выбранный через GetContent файл как UTF-8 строку с жёстким лимитом размера. */
    suspend fun readTextFromUri(
        context: Context,
        uri: Uri,
        maxBytes: Int = MAX_IMPORT_BYTES
    ): String = withContext(Dispatchers.IO) {
        val input = context.contentResolver.openInputStream(uri)
            ?: throw IllegalStateException("Файл недоступен для чтения")
        input.use { stream ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(8 * 1024)
            while (true) {
                val read = stream.read(buffer)
                if (read < 0) break
                if (output.size() + read > maxBytes) {
                    throw IllegalArgumentException("Файл профиля слишком большой")
                }
                output.write(buffer, 0, read)
            }
            output.toString(Charsets.UTF_8.name())
        }
    }

    /**
     * Сохраняет JSON-текст в системную папку Downloads.
     * При совпадении имени перезаписывает существующий файл, чтобы не плодить дубликаты.
     *
     * @return имя сохранённого файла (для уведомления пользователю).
     */
    suspend fun exportJsonToDownloads(
        context: Context,
        fileName: String,
        json: String
    ): String = withContext(Dispatchers.IO) {
        val bytes = json.toByteArray(Charsets.UTF_8)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            writeViaMediaStore(context, fileName, bytes)
        } else {
            writeLegacyDownloads(fileName, bytes)
        }
        fileName
    }

    private fun writeViaMediaStore(context: Context, fileName: String, bytes: ByteArray) {
        val resolver = context.contentResolver
        val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
        val relativePath = Environment.DIRECTORY_DOWNLOADS + "/"

        // Ищем уже существующий файл с тем же именем, чтобы перезаписать его, а не создать копию "(1)".
        val existingUri = resolver.query(
            collection,
            arrayOf(MediaStore.Downloads._ID),
            "${MediaStore.Downloads.DISPLAY_NAME}=? AND ${MediaStore.Downloads.RELATIVE_PATH}=?",
            arrayOf(fileName, relativePath),
            null
        )?.use { cursor ->
            val idIndex = cursor.getColumnIndex(MediaStore.Downloads._ID)
            if (idIndex >= 0 && cursor.moveToFirst()) {
                ContentUris.withAppendedId(collection, cursor.getLong(idIndex))
            } else {
                null
            }
        }

        val targetUri = existingUri ?: resolver.insert(
            collection,
            ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                put(MediaStore.Downloads.MIME_TYPE, "application/json")
                put(MediaStore.Downloads.RELATIVE_PATH, relativePath)
            }
        ) ?: throw IllegalStateException("Не удалось создать файл в Downloads")

        // "rwt" = read+write+truncate: полностью заменяем содержимое существующей записи.
        resolver.openOutputStream(targetUri, "rwt")?.use { out ->
            out.write(bytes)
            out.flush()
        } ?: throw IllegalStateException("Не удалось открыть файл в Downloads для записи")
    }

    private fun writeLegacyDownloads(fileName: String, bytes: ByteArray) {
        val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        if (!dir.exists() && !dir.mkdirs()) {
            throw IllegalStateException("Не удалось открыть папку Downloads")
        }
        val file = File(dir, fileName)
        FileOutputStream(file, false).use { out ->
            out.write(bytes)
            out.flush()
        }
    }
}
