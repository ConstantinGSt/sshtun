package com.proxyssh

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModelProvider
import com.proxyssh.ui.screens.MainScreen
import com.proxyssh.ui.screens.MainViewModel
import com.proxyssh.ui.screens.SettingsScreen
import com.proxyssh.ui.screens.SettingsViewModel
import com.proxyssh.ui.theme.ProxySshTheme

// Точка входа: связывает Compose-экраны с ViewModel главного экрана и экрана серверов.
class MainActivity : ComponentActivity() {

    private lateinit var viewModel: MainViewModel
    private lateinit var settingsViewModel: SettingsViewModel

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
                        onToggleConnection = viewModel::onToggleConnection,
                        onSettingsClick = { showSettings = true }
                    )
                }
            }
        }
    }
}
