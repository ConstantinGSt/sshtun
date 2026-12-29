package com.proxyssh.ui.locale

import android.content.Context
import android.content.res.Configuration
import java.util.Locale
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Поддерживаемые языки UI.
 *
 * @property tag BCP-47 тег локали (сохраняется в prefs и применяется к Configuration).
 * @property nativeLabel Название языка на самом языке (показывается в переключателе без перевода).
 */
enum class AppLanguage(val tag: String, val nativeLabel: String) {
    ENGLISH("en", "English"),
    RUSSIAN("ru", "Русский");

    companion object {
        fun fromTag(tag: String?): AppLanguage = when (tag) {
            RUSSIAN.tag -> RUSSIAN
            ENGLISH.tag -> ENGLISH
            else -> ENGLISH
        }
    }
}

/**
 * Менеджер языка приложения (Task 23.1).
 *
 * Почему singleton + SharedPreferences (а не DataStore):
 * - нужен синхронный доступ при старте Activity, чтобы сразу обернуть контекст;
 * - зависимость DataStore в проекте не подключена, а добавлять её ради одного ключа избыточно.
 * Альтернатива: per-app locales через AppCompatDelegate.setApplicationLocales(), но она
 * пересоздаёт Activity; требование задачи — мгновенное переключение без перезапуска.
 *
 * Выбранный язык хранится как явное значение "ru"/"en". Если пользователь ещё не выбирал,
 * по умолчанию берём язык системы (ru -> русский, иначе -> английский).
 */
object LanguageManager {

    private const val PREFS_NAME = "proxyssh_prefs"
    private const val KEY_LANGUAGE = "app_language"

    private val _language = MutableStateFlow(AppLanguage.ENGLISH)
    /** Текущий выбранный язык (наблюдается из Compose). */
    val language: StateFlow<AppLanguage> = _language.asStateFlow()

    @Volatile
    private var initialized = false

    /**
     * Инициализация из SharedPreferences. Безопасно вызывать многократно.
     * Должна быть вызвана до первого чтения [language] (MainActivity.onCreate / Application).
     */
    @Synchronized
    fun init(context: Context) {
        if (initialized) return
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val saved = prefs.getString(KEY_LANGUAGE, null)
        _language.value = if (saved != null) {
            // Пользователь уже сделал ручной выбор — уважаем его.
            AppLanguage.fromTag(saved)
        } else {
            // Первый запуск: определяем язык системы устройства.
            defaultFromSystem()
        }
        initialized = true
    }

    /** Сохраняет ручной выбор пользователя и мгновенно обновляет StateFlow. */
    fun setLanguage(context: Context, language: AppLanguage) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        // commit() не нужен: apply() достаточно, а значение уже в памяти через StateFlow.
        prefs.edit().putString(KEY_LANGUAGE, language.tag).apply()
        _language.value = language
    }

    /**
     * Возвращает копию контекста с локалью выбранного языка.
     *
     * Используется в Compose через CompositionLocalProvider(LocalContext provides ...),
     * чтобы stringResource() и context.getString() брали строки из нужной папки values-XX.
     */
    fun localizedContext(base: Context, language: AppLanguage = _language.value): Context {
        val locale = Locale.forLanguageTag(language.tag)
        Locale.setDefault(locale)
        val config = Configuration(base.resources.configuration)
        config.setLocale(locale)
        config.setLayoutDirection(locale)
        return base.createConfigurationContext(config)
    }

    /** Язык по умолчанию: русский для ru-локали системы, иначе английский. */
    private fun defaultFromSystem(): AppLanguage {
        val systemTag = Locale.getDefault().language.lowercase(Locale.ROOT)
        return if (systemTag == "ru") AppLanguage.RUSSIAN else AppLanguage.ENGLISH
    }
}
