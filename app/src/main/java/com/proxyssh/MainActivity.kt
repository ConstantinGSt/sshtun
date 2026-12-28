package com.proxyssh

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.service.vpn.SshVpnService
import com.proxyssh.ui.screens.MainScreen
import com.proxyssh.ui.screens.MainViewModel
import com.proxyssh.ui.screens.SettingsScreen
import com.proxyssh.ui.screens.SettingsViewModel
import com.proxyssh.ui.theme.ProxySshTheme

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
            startVpnService(profileId)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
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
            ProxySshTheme {
                // Простая навигация между главным экраном и экраном серверов.
                var showSettings by rememberSaveable { mutableStateOf(false) }
                if (showSettings) {
                    val settingsState by settingsViewModel.uiState.collectAsState()
                    SettingsScreen(
                        state = settingsState,
                        onBack = { showSettings = false },
                        onSaveProfile = settingsViewModel::saveProfile,
                        onDeleteProfile = settingsViewModel::deleteProfile,
                        onLoadSecret = settingsViewModel::loadSecretForEditing
                    )
                } else {
                    val state by viewModel.uiState.collectAsState()
                    MainScreen(
                        state = state,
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
                        onSettingsClick = { showSettings = true }
                    )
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
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun prepareAndConnect(profileId: Long) {
        // VpnService.prepare() возвращает Intent согласия либо null, если разрешение уже есть.
        val consentIntent = VpnService.prepare(this)
        if (consentIntent != null) {
            pendingProfileId = profileId
            vpnConsentLauncher.launch(consentIntent)
        } else {
            startVpnService(profileId)
        }
    }

    private fun startVpnService(profileId: Long) {
        val intent = Intent(this, SshVpnService::class.java).apply {
            action = SshVpnService.ACTION_CONNECT
            putExtra(SshVpnService.EXTRA_PROFILE_ID, profileId)
        }
        // Сервис сразу вызывает startForeground(), поэтому запускаем как foreground service.
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, SshVpnService::class.java).apply {
            action = SshVpnService.ACTION_DISCONNECT
        }
        startService(intent)
    }
}
