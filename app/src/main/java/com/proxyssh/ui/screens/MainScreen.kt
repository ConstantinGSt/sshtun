package com.proxyssh.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.proxyssh.R
import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.ui.theme.ProxySshTheme
import java.util.Locale

/**
 * Главный экран в стиле Hiddify: выбор профиля и настройки в Top Bar,
 * крупная круглая кнопка подключения и информационный блок статуса.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    state: MainUiState,
    onProfileSelected: (ServerProfile) -> Unit,
    onToggleConnection: () -> Unit,
    onSettingsClick: () -> Unit,
    onClearLog: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    Scaffold(
        modifier = modifier.fillMaxSize(),
        topBar = {
            MainTopBar(
                state = state,
                onProfileSelected = onProfileSelected,
                onSettingsClick = onSettingsClick
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 24.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.SpaceEvenly
        ) {
            ConnectionButton(
                status = state.connectionStatus,
                enabled = state.selectedProfile != null || state.connectionStatus != ConnectionStatus.DISCONNECTED,
                onClick = onToggleConnection
            )
            StatusHeader(
                status = state.connectionStatus,
                elapsedSeconds = state.elapsedSeconds
            )
            InfoCard(state = state)
            // Кнопка очистки лога (Task 9.2): очищает in-memory буфер и файл в Downloads.
            TextButton(onClick = onClearLog) {
                Text(text = stringResource(R.string.main_clear_log))
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MainTopBar(
    state: MainUiState,
    onProfileSelected: (ServerProfile) -> Unit,
    onSettingsClick: () -> Unit
) {
    var expanded by remember { mutableStateOf(false) }

    TopAppBar(
        title = {
            // Выпадающий список профилей вместо заголовка.
            ExposedDropdownMenuBox(
                expanded = expanded,
                onExpandedChange = { expanded = it }
            ) {
                OutlinedTextField(
                    value = state.selectedProfile?.displayName()
                        ?: stringResource(R.string.main_no_servers),
                    onValueChange = {},
                    readOnly = true,
                    singleLine = true,
                    trailingIcon = {
                        Icon(
                            imageVector = Icons.Filled.ArrowDropDown,
                            contentDescription = stringResource(R.string.main_select_profile)
                        )
                    },
                    modifier = Modifier
                        // Поле только для чтения: якорь меню без редактирования текста.
                        .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                        .fillMaxWidth()
                )
                ExposedDropdownMenu(
                    expanded = expanded,
                    onDismissRequest = { expanded = false }
                ) {
                    if (state.profiles.isEmpty()) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.main_no_servers)) },
                            onClick = { expanded = false },
                            enabled = false
                        )
                    } else {
                        state.profiles.forEach { profile ->
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        text = profile.displayName(),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                },
                                onClick = {
                                    onProfileSelected(profile)
                                    expanded = false
                                }
                            )
                        }
                    }
                }
            }
        },
        actions = {
            IconButton(onClick = onSettingsClick) {
                Icon(
                    imageVector = Icons.Filled.Settings,
                    contentDescription = stringResource(R.string.main_settings)
                )
            }
        }
    )
}

@Composable
private fun ConnectionButton(
    status: ConnectionStatus,
    enabled: Boolean,
    onClick: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val buttonColor = when (status) {
        ConnectionStatus.DISCONNECTED -> colors.surfaceVariant
        ConnectionStatus.CONNECTED -> colors.primary
        ConnectionStatus.CONNECTING, ConnectionStatus.RECONNECTING -> colors.secondary
    }
    val contentColor = when (status) {
        ConnectionStatus.CONNECTED -> colors.onPrimary
        else -> colors.onSurface
    }
    val busy = status == ConnectionStatus.CONNECTING || status == ConnectionStatus.RECONNECTING

    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = CircleShape,
        color = buttonColor,
        contentColor = contentColor,
        shadowElevation = 8.dp,
        modifier = Modifier.size(210.dp)
    ) {
        Box(contentAlignment = Alignment.Center) {
            if (busy) {
                // Во время подключения/реконнекта показываем индикатор прогресса.
                CircularProgressIndicator(
                    color = contentColor,
                    modifier = Modifier.size(64.dp)
                )
            } else {
                Icon(
                    imageVector = Icons.Filled.PowerSettingsNew,
                    contentDescription = null,
                    modifier = Modifier.size(88.dp)
                )
            }
        }
    }
}

@Composable
private fun StatusHeader(
    status: ConnectionStatus,
    elapsedSeconds: Long
) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = stringResource(status.labelRes()),
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.SemiBold,
            color = status.displayColor(),
            textAlign = TextAlign.Center
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = formatElapsed(elapsedSeconds),
            // Табличные цифры, чтобы таймер не «дёргался» при смене секунд.
            style = MaterialTheme.typography.titleLarge.copy(fontFeatureSettings = "tnum")
        )
    }
}

@Composable
private fun InfoCard(state: MainUiState) {
    val profile = state.selectedProfile
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            InfoRow(
                label = stringResource(R.string.main_status_label),
                value = stringResource(state.connectionStatus.labelRes())
            )
            InfoRow(
                label = stringResource(R.string.main_host_label),
                value = profile?.let { "${it.host}:${it.port}" }
                    ?: stringResource(R.string.main_no_servers)
            )
            InfoRow(
                label = stringResource(R.string.main_session_label),
                value = formatElapsed(state.elapsedSeconds)
            )
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(start = 16.dp)
        )
    }
}

/** Отображаемое имя профиля: имя или запасной вариант host:port. */
private fun ServerProfile.displayName(): String =
    name.ifBlank { "$host:$port" }

/** Человекочитаемая метка состояния туннеля. */
private fun ConnectionStatus.labelRes(): Int = when (this) {
    ConnectionStatus.DISCONNECTED -> R.string.status_disconnected
    ConnectionStatus.CONNECTING -> R.string.status_connecting
    ConnectionStatus.CONNECTED -> R.string.status_connected
    ConnectionStatus.RECONNECTING -> R.string.status_reconnecting
}

/** Цвет статуса: зелёный при подключении, красный при реконнекте. */
@Composable
private fun ConnectionStatus.displayColor(): Color = when (this) {
    ConnectionStatus.DISCONNECTED -> MaterialTheme.colorScheme.outline
    ConnectionStatus.CONNECTING -> MaterialTheme.colorScheme.secondary
    ConnectionStatus.CONNECTED -> MaterialTheme.colorScheme.primary
    ConnectionStatus.RECONNECTING -> MaterialTheme.colorScheme.error
}

/** Форматирует секунды в HH:MM:SS (UTC-независимо, стабильная ширина цифр). */
private fun formatElapsed(totalSeconds: Long): String {
    val safe = totalSeconds.coerceAtLeast(0L)
    val hours = safe / 3600
    val minutes = (safe % 3600) / 60
    val seconds = safe % 60
    return String.format(Locale.US, "%02d:%02d:%02d", hours, minutes, seconds)
}

@Preview(showBackground = true)
@Composable
private fun MainScreenPreview() {
    // Тестовые данные без реальных адресов/учётных данных.
    val profile = ServerProfile(
        id = 1L,
        name = "Тестовый профиль",
        host = "example.com",
        port = 2222,
        username = "demo",
        authType = AuthType.PASSWORD
    )
    ProxySshTheme {
        MainScreen(
            state = MainUiState(
                profiles = listOf(profile),
                selectedProfile = profile,
                connectionStatus = ConnectionStatus.CONNECTED,
                elapsedSeconds = 3725L
            ),
            onProfileSelected = {},
            onToggleConnection = {},
            onSettingsClick = {}
        )
    }
}
