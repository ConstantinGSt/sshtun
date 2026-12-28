package com.proxyssh

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.lifecycle.ViewModelProvider
import com.proxyssh.ui.screens.MainScreen
import com.proxyssh.ui.screens.MainViewModel
import com.proxyssh.ui.theme.ProxySshTheme

// Точка входа: связывает Compose-экран с ViewModel главного экрана.
class MainActivity : ComponentActivity() {

    private lateinit var viewModel: MainViewModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        viewModel = ViewModelProvider(
            this,
            MainViewModel.provideFactory(applicationContext)
        )[MainViewModel::class.java]

        setContent {
            ProxySshTheme {
                val state by viewModel.uiState.collectAsState()
                MainScreen(
                    state = state,
                    onProfileSelected = viewModel::onProfileSelected,
                    onToggleConnection = viewModel::onToggleConnection,
                    // Экран настроек будет реализован в Task 3.2.
                    onSettingsClick = {}
                )
            }
        }
    }
}
