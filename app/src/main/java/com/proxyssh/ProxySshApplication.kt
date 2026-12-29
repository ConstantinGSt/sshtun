package com.proxyssh

import android.app.Application
import com.proxyssh.ui.locale.LanguageManager
import com.proxyssh.util.AppLogger

/**
 * Точка инициализации процесса приложения (Task 11.2).
 *
 * Регистрирует глобальный обработчик необработанных исключений до создания Activity/Service,
 * чтобы фатальные ошибки (включая JNI/стартап VPN-сервиса) попадали в ProxySSH_session.log.
 */
class ProxySshApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        // Инициализируем файловый лог как можно раньше (Downloads/ProxySSH_session.log).
        AppLogger.init(this)
        // Устанавливаем process-wide crash handler; предыдущий handler сохраняется и вызывается после логирования.
        AppLogger.installCrashHandler()
        // Загружаем сохранённый выбор языка (или дефолт по системной локали) до старта UI/сервисов.
        LanguageManager.init(this)
        AppLogger.i("ProxySshApplication", "Application.onCreate: crash handler и файловый лог инициализированы")
    }
}
