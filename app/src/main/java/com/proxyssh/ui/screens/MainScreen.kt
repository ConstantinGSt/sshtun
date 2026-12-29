package com.proxyssh.ui.screens

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.proxyssh.R
import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.ui.locale.AppLanguage
import com.proxyssh.ui.theme.ProxySshTheme
import com.proxyssh.util.AppLogger
import java.util.Locale

/**
 * Главный экран в стиле Hiddify: выбор профиля и настройки в Top Bar,
 * крупная круглая кнопка подключения и информационный блок статуса.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    state: MainUiState,
    // Task 25.1: переключатель языка на Top Bar главного экрана.
    currentLanguage: AppLanguage = AppLanguage.ENGLISH,
    onLanguageSelected: (AppLanguage) -> Unit = {},
    onProfileSelected: (ServerProfile) -> Unit,
    onToggleConnection: () -> Unit,
    onSettingsClick: () -> Unit,
    onClearLog: () -> Unit = {},
    onRunDiagnostics: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    // Подписываемся на in-memory буфер логов AppLogger (Task 9.1/9.3).
    // Логи собираются из SSH/VPN/DNS потоков и уже проходят санитайзинг секретов.
    val logLines by AppLogger.lines.collectAsState()

    Scaffold(
        modifier = modifier.fillMaxSize(),
        topBar = {
            MainTopBar(
                state = state,
                currentLanguage = currentLanguage,
                onLanguageSelected = onLanguageSelected,
                onProfileSelected = onProfileSelected,
                onSettingsClick = onSettingsClick
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 24.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Spacer(modifier = Modifier.height(8.dp))
            ConnectionButton(
                status = state.connectionStatus,
                enabled = state.selectedProfile != null || state.connectionStatus != ConnectionStatus.DISCONNECTED,
                onClick = onToggleConnection
            )
            Spacer(modifier = Modifier.height(12.dp))

            // Task 18.2: ручная диагностика связи через туннель (Ping/HTTPS + DNS/сеть).
            Button(
                onClick = onRunDiagnostics,
                enabled = !state.diagnosticsInProgress,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (state.diagnosticsInProgress) {
                    CircularProgressIndicator(
                        color = MaterialTheme.colorScheme.onPrimary,
                        strokeWidth = 2.dp,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(text = stringResource(R.string.main_diagnostics_running))
                } else {
                    Text(text = stringResource(R.string.main_run_diagnostics))
                }
            }
            val diagnosticsSummary = state.diagnosticsSummary
            if (!diagnosticsSummary.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = diagnosticsSummary,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = when (state.diagnosticsSuccess) {
                        true -> MaterialTheme.colorScheme.primary
                        false -> MaterialTheme.colorScheme.error
                        null -> MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            Spacer(modifier = Modifier.height(12.dp))

            // Task 9.3: компактное окно логов прямо под кнопкой Подключить/Отключить.
            // Показывает этапы подключения и причину ошибок в реальном времени.
            LogPanel(
                lines = logLines,
                onCopyLog = { /* копирование выполняется внутри LogPanel через ClipboardManager */ },
                onClearLog = onClearLog,
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
            )

            Spacer(modifier = Modifier.height(12.dp))
            StatusHeader(
                status = state.connectionStatus,
                elapsedSeconds = state.elapsedSeconds
            )
            Spacer(modifier = Modifier.height(12.dp))
            InfoCard(state = state)
            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MainTopBar(
    state: MainUiState,
    currentLanguage: AppLanguage,
    onLanguageSelected: (AppLanguage) -> Unit,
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
            // Task 25.1: компактный переключатель языка EN/RU на главном экране.
            // Размещён слева от шестерёнки настроек; выбор сохраняется через LanguageManager.
            LanguageToggle(
                currentLanguage = currentLanguage,
                onLanguageSelected = onLanguageSelected
            )
            IconButton(onClick = onSettingsClick) {
                Icon(
                    imageVector = Icons.Filled.Settings,
                    contentDescription = stringResource(R.string.main_settings)
                )
            }
        }
    )
}

/**
 * Компактный переключатель языка для Top Bar (Task 25.1).
 *
 * Показывает два варианта EN/RU; активный выделен цветом/жирностью.
 * Почему TextButton, а не SegmentedButton: не требует экспериментального API и занимает минимум места.
 */
@Composable
private fun LanguageToggle(
    currentLanguage: AppLanguage,
    onLanguageSelected: (AppLanguage) -> Unit
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        LanguageToggleItem(
            label = "EN",
            selected = currentLanguage == AppLanguage.ENGLISH,
            onClick = { onLanguageSelected(AppLanguage.ENGLISH) }
        )
        Text(
            text = "/",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        LanguageToggleItem(
            label = "RU",
            selected = currentLanguage == AppLanguage.RUSSIAN,
            onClick = { onLanguageSelected(AppLanguage.RUSSIAN) }
        )
    }
}

@Composable
private fun LanguageToggleItem(
    label: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    TextButton(
        onClick = onClick,
        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
        modifier = Modifier.height(36.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
            color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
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

/**
 * Компактная панель логов подключения (Task 9.3).
 *
 * - Прокручиваемый список строк с моноширинным шрифтом (удобно читать стектрейсы/этапы).
 * - Автопрокрутка вниз при появлении новых строк, чтобы видеть актуальный этап/ошибку.
 * - Кнопки «Скопировать лог» и «Очистить лог» для диагностики и передачи отчёта.
 *
 * Почему LazyColumn + rememberLazyListState:
 * - эффективно рендерит до MAX_LINES строк без ручного ScrollState;
 * - автопрокрутка реализуется простым animateScrollToItem при изменении размера списка.
 * Альтернатива: Text + verticalScroll, но она хуже масштабируется и сложнее с автоскроллом.
 */
@Composable
private fun LogPanel(
    lines: List<String>,
    onCopyLog: () -> Unit,
    onClearLog: () -> Unit,
    modifier: Modifier = Modifier
) {
    val clipboardManager = LocalClipboardManager.current
    val context = LocalContext.current
    val listState = rememberLazyListState()
    val copiedMessage = stringResource(R.string.main_log_copied)

    // Автопрокрутка вниз при добавлении новых строк лога.
    LaunchedEffect(lines.size) {
        if (lines.isNotEmpty()) {
            // Скроллим к последнему элементу; animateScrollToItem даёт плавность без рывков.
            listState.animateScrollToItem(lines.lastIndex)
        }
    }

    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        shape = RoundedCornerShape(12.dp)
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 12.dp, end = 4.dp, top = 4.dp, bottom = 0.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = stringResource(R.string.main_log_title),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = {
                    // Копируем полный снимок из AppLogger (уже санитайзенный).
                    val text = AppLogger.snapshotText()
                    clipboardManager.setText(AnnotatedString(text))
                    // Короткое подтверждение, чтобы пользователь понимал, что копирование сработало.
                    Toast.makeText(context, copiedMessage, Toast.LENGTH_SHORT).show()
                    onCopyLog()
                }) {
                    Text(text = stringResource(R.string.main_copy_log))
                }
                TextButton(onClick = onClearLog) {
                    Text(text = stringResource(R.string.main_clear_log))
                }
            }

            if (lines.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    contentAlignment = Alignment.TopStart
                ) {
                    Text(
                        text = stringResource(R.string.main_log_empty),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .background(MaterialTheme.colorScheme.surface)
                        .padding(horizontal = 8.dp, vertical = 6.dp)
                ) {
                    itemsIndexed(lines) { _, line ->
                        Text(
                            text = line,
                            style = MaterialTheme.typography.bodySmall.copy(
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                lineHeight = 14.sp
                            ),
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(vertical = 1.dp)
                        )
                    }
                }
            }
        }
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
                elapsedSeconds = 3725L,
                diagnosticsSummary = "Задержка: 135 мс • Интернет работает",
                diagnosticsSuccess = true
            ),
            onProfileSelected = {},
            onToggleConnection = {},
            onSettingsClick = {},
            onRunDiagnostics = {}
        )
    }
}
