package com.proxyssh

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.platform.LocalSavedStateRegistryOwner
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.service.vpn.SshVpnService
import com.proxyssh.ui.locale.LanguageManager
import com.proxyssh.ui.screens.MainScreen
import com.proxyssh.ui.screens.MainViewModel
import com.proxyssh.ui.screens.SettingsScreen
import com.proxyssh.ui.screens.SettingsViewModel
import com.proxyssh.ui.theme.ProxySshTheme
import com.proxyssh.util.AppLogger

// Точка входа: связывает Compose-экраны с ViewModel главного экрана и экрана серверов.
class MainActivity : ComponentActivity() {

    private lateinit var viewModel: MainViewModel
    private lateinit var settingsViewModel: SettingsViewModel

    // id профиля, для которого пользователь подтверждает системный запрос VpnService.prepare().
    private var pendingProfileId: Long? = null

    // Разрешение уведомлений Android 13+ нужно для постоянного уведомления VPN-сервиса.
    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    // Согласие пользователя на создание VPN-интерфейса; при успехе запускаем сервис.
    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val profileId = pendingProfileId
        pendingProfileId = null
        if (result.resultCode == Activity.RESULT_OK && profileId != null) {
            AppLogger.i("MainActivity", "Пользователь разрешил VPN, запускаем сервис")
            startVpnService(profileId)
        } else {
            // Пользователь отказал или система вернула отказ — VPN не запустится.
            AppLogger.w("MainActivity", "VPN-разрешение не получено (resultCode=${result.resultCode})")
            // Берём строку из локализованного контекста, чтобы Toast уважал выбранный язык UI.
            val localized = LanguageManager.localizedContext(this)
            android.widget.Toast.makeText(
                localized,
                localized.getString(R.string.vpn_permission_denied),
                android.widget.Toast.LENGTH_SHORT
            ).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Включаем запись логов в Downloads как можно раньше (Task 9.2).
        AppLogger.init(applicationContext)
        // Резервная установка crash handler (основная — в ProxySshApplication, Task 11.2).
        AppLogger.installCrashHandler()
        AppLogger.i("MainActivity", "Activity создана, файловый лог инициализирован")
        // Инициализируем язык до setContent, чтобы первый кадр уже был на нужной локали.
        LanguageManager.init(applicationContext)
        viewModel = ViewModelProvider(
            this,
            MainViewModel.provideFactory(applicationContext)
        )[MainViewModel::class.java]
        settingsViewModel = ViewModelProvider(
            this,
            SettingsViewModel.provideFactory(applicationContext)
        )[SettingsViewModel::class.java]

        requestNotificationPermissionIfNeeded()

        setContent {
            // Наблюдаем выбранный язык: при смене пересоздаём локализованный контекст и
            // провайдим его в Compose — stringResource() мгновенно берёт новые строки без перезапуска.
            val appLanguage by LanguageManager.language.collectAsState()
            val localizedContext = remember(appLanguage) {
                LanguageManager.localizedContext(this@MainActivity, appLanguage)
            }

            // Task 25.1: явно провайдим владельцев ActivityResultRegistry/Lifecycle/SavedState.
            // Почему: мы подменяем LocalContext на локализованный контекст (не Activity), и
            // rememberLauncherForActivityResult внутри SettingsScreen/ServerEditScreen ищет
            // ActivityResultRegistryOwner через CompositionLocal; без явного provide возможен
            // IllegalStateException "No ActivityResultRegistryOwner was provided...".
            // Альтернатива: не заменять LocalContext, а использовать AppCompat per-app locales,
            // но это пересоздаёт Activity и противоречит требованию мгновенного переключения.
            @Suppress("DEPRECATION") // LocalLifecycleOwner/LocalSavedStateRegistryOwner из ui.platform — стабильно для этого стека Compose.
            CompositionLocalProvider(
                LocalContext provides localizedContext,
                LocalActivityResultRegistryOwner provides this@MainActivity,
                LocalLifecycleOwner provides this@MainActivity,
                LocalSavedStateRegistryOwner provides this@MainActivity
            ) {
                ProxySshTheme {
                    // Простая навигация между главным экраном и экраном серверов.
                    var showSettings by rememberSaveable { mutableStateOf(false) }
                    if (showSettings) {
                        val settingsState by settingsViewModel.uiState.collectAsState()
                        SettingsScreen(
                            state = settingsState,
                            currentLanguage = appLanguage,
                            onLanguageSelected = { selected ->
                                LanguageManager.setLanguage(applicationContext, selected)
                            },
                            onBack = { showSettings = false },
                            onSaveProfile = settingsViewModel::saveProfile,
                            onDeleteProfile = settingsViewModel::deleteProfile,
                            onLoadSecret = settingsViewModel::loadSecretForEditing,
                            // Task 20.2: импорт/экспорт JSON-профилей (.proxyssh.json).
                            onImportProfile = settingsViewModel::importProfile,
                            onExportProfile = settingsViewModel::exportProfile,
                            onExportDraft = settingsViewModel::exportDraft
                        )
                    } else {
                        val state by viewModel.uiState.collectAsState()
                        MainScreen(
                            state = state,
                            currentLanguage = appLanguage,
                            onLanguageSelected = { selected ->
                                LanguageManager.setLanguage(applicationContext, selected)
                            },
                            onProfileSelected = viewModel::onProfileSelected,
                            // Подключение требует системного согласия VpnService.prepare(),
                            // отключение отправляет ACTION_DISCONNECT в сервис.
                            onToggleConnection = {
                                if (state.connectionStatus == ConnectionStatus.DISCONNECTED) {
                                    state.selectedProfile?.let { prepareAndConnect(it.id) }
                                } else {
                                    stopVpnService()
                                }
                            },
                            onSettingsClick = { showSettings = true },
                            // Task 9.2: очистка буфера логов и файла ProxySSH_session.log в Downloads.
                            onClearLog = {
                                AppLogger.clear()
                                AppLogger.i("MainActivity", "Лог очищен пользователем")
                            },
                            // Task 18.2: ручной запуск диагностики связи через туннель.
                            onRunDiagnostics = viewModel::runDiagnostics
                        )
                    }
                }
            }
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            // На Android 13+ без этого разрешения ForegroundService-уведомление VPN может быть скрыто
            // или вызвать ошибку при запуске сервиса, поэтому запрашиваем разрешение заранее.
            AppLogger.i("MainActivity", "POST_NOTIFICATIONS не выдано, запрашиваем разрешение")
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            AppLogger.i("MainActivity", "POST_NOTIFICATIONS уже разрешено")
        }
    }

    private fun prepareAndConnect(profileId: Long) {
        // Проверяем POST_NOTIFICATIONS перед стартом foreground VPN-сервиса (Android 13+).
        // Не блокируем подключение жёстко: пользователь мог отклонить, но VPN-согласие важнее.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val notificationsGranted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!notificationsGranted) {
                AppLogger.w(
                    "MainActivity",
                    "POST_NOTIFICATIONS не выдано перед подключением: запрашиваем повторно (foreground-уведомление может быть скрыто)"
                )
                // Повторный запрос на случай, если пользователь не выдал разрешение при старте Activity.
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        // VpnService.prepare() возвращает Intent согласия либо null, если разрешение уже есть.
        // Это обязательный шаг перед Builder.establish()/startForeground VPN-сервиса.
        AppLogger.i("MainActivity", "Проверка VPN-разрешения через VpnService.prepare()")
        val consentIntent = VpnService.prepare(this)
        if (consentIntent != null) {
            AppLogger.i("MainActivity", "Требуется согласие пользователя на VPN (системный диалог)")
            pendingProfileId = profileId
            vpnConsentLauncher.launch(consentIntent)
        } else {
            AppLogger.i("MainActivity", "VPN-разрешение уже выдано, запускаем сервис")
            startVpnService(profileId)
        }
    }

    private fun startVpnService(profileId: Long) {
        AppLogger.i("MainActivity", "Запуск SshVpnService (ACTION_CONNECT)")
        val intent = Intent(this, SshVpnService::class.java).apply {
            action = SshVpnService.ACTION_CONNECT
            putExtra(SshVpnService.EXTRA_PROFILE_ID, profileId)
        }
        // Сервис сразу вызывает startForeground(), поэтому запускаем как foreground service.
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        AppLogger.i("MainActivity", "Остановка VPN: отправка ACTION_DISCONNECT в SshVpnService")
        val intent = Intent(this, SshVpnService::class.java).apply {
            action = SshVpnService.ACTION_DISCONNECT
        }
        startService(intent)
    }
}
