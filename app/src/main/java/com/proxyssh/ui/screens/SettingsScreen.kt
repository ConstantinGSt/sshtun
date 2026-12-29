package com.proxyssh.ui.screens

import android.content.Context
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.text.KeyboardOptions
import com.proxyssh.R
import com.proxyssh.data.transfer.DownloadsFileStore
import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.domain.validation.HostValidator
import com.proxyssh.ui.locale.AppLanguage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream

// Максимальный размер файла ключа: приватные ключи обычно < 10 КБ.
private const val MAX_KEY_FILE_BYTES = 128 * 1024

/**
 * Экран управления серверами: список профилей, добавление, редактирование и удаление.
 * Залоченные секреты никогда не запрашиваются у репозитория и показываются только маской.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    state: SettingsUiState,
    // Task 23.1: текущий язык и колбэк ручного переключения (мгновенно, без перезапуска).
    currentLanguage: AppLanguage = AppLanguage.ENGLISH,
    onLanguageSelected: (AppLanguage) -> Unit = {},
    onBack: () -> Unit,
    onSaveProfile: (ServerProfile, ServerSecret?, (Boolean, String?) -> Unit) -> Unit,
    onDeleteProfile: (ServerProfile, (String?) -> Unit) -> Unit,
    onLoadSecret: suspend (ServerProfile) -> ServerSecret?,
    // Task 20.2: импорт JSON-профиля в БД/Vault (секрет не возвращается в UI-состояние списка).
    onImportProfile: (String, (Boolean, String?) -> Unit) -> Unit,
    // Task 20.2: экспорт сохранённого незалоченного профиля в Downloads.
    onExportProfile: (ServerProfile, (String?, String?) -> Unit) -> Unit,
    // Task 20.2: экспорт черновика из формы создания/редактирования (до блокировки).
    onExportDraft: (ServerProfile, ServerSecret, (String?, String?) -> Unit) -> Unit,
    modifier: Modifier = Modifier
) {
    var showEditor by remember { mutableStateOf(false) }
    var editingProfile by remember { mutableStateOf<ServerProfile?>(null) }
    var profileToDelete by remember { mutableStateOf<ServerProfile?>(null) }
    var actionError by remember { mutableStateOf<String?>(null) }

    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    // Уведомления о результате импорта/экспорта показываем через Toast с именем файла.
    val showToast: (String) -> Unit = { message ->
        Toast.makeText(context, message, Toast.LENGTH_LONG).show()
    }

    // Task 20.2: выбор файла профиля через системный GetContent (любой .json/.proxyssh).
    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                // Чтение файла идёт на Dispatchers.IO внутри DownloadsFileStore.
                runCatching { DownloadsFileStore.readTextFromUri(context, uri) }
                    .onSuccess { json ->
                        onImportProfile(json) { success, info ->
                            val message = if (success) {
                                context.getString(R.string.settings_import_success, info.orEmpty())
                            } else {
                                // info == null -> generic localized error; иначе показываем деталь.
                                val detail = info ?: context.getString(R.string.error_invalid_profile_file)
                                context.getString(R.string.settings_import_error, detail)
                            }
                            showToast(message)
                        }
                    }
                    .onFailure { error ->
                        showToast(
                            context.getString(
                                R.string.settings_import_error,
                                error.message ?: context.getString(R.string.settings_file_read_error)
                            )
                        )
                    }
            }
        }
    }

    // Task 15.1: форма редактирования — отдельный полноэкранный экран, а не Dialog.
    // Пока форма открыта, список и его BackHandler не композируются.
    if (showEditor) {
        ServerEditScreen(
            profile = editingProfile,
            onDismiss = { showEditor = false },
            onSave = onSaveProfile,
            onLoadSecret = onLoadSecret,
            onExportDraft = onExportDraft,
            onShowToast = showToast
        )
        return
    }

    // Системная кнопка «Назад» возвращает на главный экран (только для списка).
    BackHandler(onBack = onBack)

    Scaffold(
        modifier = modifier.fillMaxSize(),
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.settings_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.settings_back)
                        )
                    }
                },
                actions = {
                    IconButton(
                        onClick = {
                            editingProfile = null
                            showEditor = true
                        }
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Add,
                            contentDescription = stringResource(R.string.settings_add)
                        )
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            // Task 23.1: переключатель языка интерфейса.
            // По умолчанию выбран язык системы (ru -> русский, иначе английский),
            // ручной выбор сохраняется в SharedPreferences и применяется мгновенно.
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp)
            ) {
                Text(
                    text = stringResource(R.string.settings_language_label),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Medium
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = currentLanguage == AppLanguage.RUSSIAN,
                        onClick = { onLanguageSelected(AppLanguage.RUSSIAN) },
                        label = { Text(stringResource(R.string.settings_language_russian)) }
                    )
                    FilterChip(
                        selected = currentLanguage == AppLanguage.ENGLISH,
                        onClick = { onLanguageSelected(AppLanguage.ENGLISH) },
                        label = { Text(stringResource(R.string.settings_language_english)) }
                    )
                }
            }

            actionError?.let { error ->
                Text(
                    text = error,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                )
            }
            // Task 20.2: всегда доступная кнопка импорта профиля из файла.
            OutlinedButton(
                onClick = { importLauncher.launch("*/*") },
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.FolderOpen,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.size(6.dp))
                Text(stringResource(R.string.settings_import_profile))
            }
            when {
                state.isLoading -> {
                    Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.Center
                    ) {
                        CircularProgressIndicator()
                    }
                }
                state.profiles.isEmpty() -> {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(32.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = stringResource(R.string.settings_empty),
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                else -> {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        items(state.profiles, key = { it.id }) { profile ->
                            ProfileCard(
                                profile = profile,
                                onClick = {
                                    editingProfile = profile
                                    showEditor = true
                                },
                                onDelete = { profileToDelete = profile },
                                // Экспорт разрешён только для незалоченных профилей:
                                // иначе кнопка обошла бы маску скрытого секрета.
                                onExport = if (!profile.isLocked) {
                                    {
                                        onExportProfile(profile) { fileName, error ->
                                            val message = if (fileName != null) {
                                                context.getString(R.string.settings_export_success, fileName)
                                            } else {
                                                context.getString(
                                                    R.string.settings_export_error,
                                                    resolveUiError(context, error)
                                                )
                                            }
                                            showToast(message)
                                        }
                                    }
                                } else {
                                    null
                                }
                            )
                        }
                    }
                }
            }
        }
    }

    profileToDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { profileToDelete = null },
            title = { Text(stringResource(R.string.settings_delete_title)) },
            text = {
                Text(
                    stringResource(
                        R.string.settings_delete_message,
                        target.name.ifBlank { "${target.host}:${target.port}" }
                    )
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        profileToDelete = null
                        onDeleteProfile(target) { error ->
                            actionError = error?.let { resolveUiError(context, it) }
                        }
                    }
                ) {
                    Text(
                        text = stringResource(R.string.settings_delete),
                        color = MaterialTheme.colorScheme.error
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { profileToDelete = null }) {
                    Text(stringResource(R.string.settings_cancel))
                }
            }
        )
    }
}

@Composable
private fun ProfileCard(
    profile: ServerProfile,
    onClick: () -> Unit,
    onDelete: () -> Unit,
    onExport: (() -> Unit)? = null
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = profile.name.ifBlank { "${profile.host}:${profile.port}" },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "${profile.host}:${profile.port}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = profile.username,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (profile.isLocked) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Filled.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.size(4.dp))
                        Text(
                            text = stringResource(R.string.settings_locked_badge),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }
            }
            // Task 20.2: кнопка экспорта в Downloads есть только у незалоченных профилей.
            if (onExport != null) {
                IconButton(onClick = onExport) {
                    Icon(
                        imageVector = Icons.Filled.FileDownload,
                        contentDescription = stringResource(R.string.settings_export_profile)
                    )
                }
            }
            IconButton(onClick = onDelete) {
                Icon(
                    imageVector = Icons.Filled.Delete,
                    contentDescription = stringResource(R.string.settings_delete),
                    tint = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}

/**
 * Полноэкранный экран создания/редактирования профиля (Task 15.1).
 *
 * Закрывается ТОЛЬКО явными кнопками «Сохранить» / «Отмена»:
 * - системный «Назад» блокируется через BackHandler(enabled = true) {};
 * - нажатие мимо полей невозможно, т.к. это полноэкранный экран, а не Dialog.
 *
 * @param profile null для нового профиля; существующий профиль для редактирования.
 * @param onSave передаёт профиль, новый секрет (null — сохранить текущий) и колбэк результата.
 * @param onLoadSecret загружает секрет только для незалоченного существующего профиля.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ServerEditScreen(
    profile: ServerProfile?,
    onDismiss: () -> Unit,
    onSave: (ServerProfile, ServerSecret?, (Boolean, String?) -> Unit) -> Unit,
    onLoadSecret: suspend (ServerProfile) -> ServerSecret?,
    // Task 20.2: экспорт черновика профиля из формы (до первого подключения/блокировки).
    onExportDraft: (ServerProfile, ServerSecret, (String?, String?) -> Unit) -> Unit,
    onShowToast: (String) -> Unit
) {
    // Полностью блокируем системную кнопку «Назад»: форма не должна закрываться случайно.
    // Закрытие возможно только по кнопкам «Отмена» или «Сохранить».
    BackHandler(enabled = true) { /* умышленно ничего не делаем */ }

    val isNew = profile == null
    val isLocked = profile?.isLocked == true
    val initialAuthType = profile?.authType ?: AuthType.PASSWORD

    // Ключ remember(profile?.id) сбрасывает поля при открытии другого профиля.
    var name by remember(profile?.id) { mutableStateOf(profile?.name.orEmpty()) }
    var host by remember(profile?.id) { mutableStateOf(profile?.host.orEmpty()) }
    var portText by remember(profile?.id) { mutableStateOf(profile?.port?.toString().orEmpty()) }
    var username by remember(profile?.id) { mutableStateOf(profile?.username.orEmpty()) }
    var authType by remember(profile?.id) { mutableStateOf(initialAuthType) }
    var secret by remember(profile?.id) { mutableStateOf("") }
    var passphrase by remember(profile?.id) { mutableStateOf("") }
    var overwriteLocked by remember(profile?.id) { mutableStateOf(false) }
    var submitted by remember(profile?.id) { mutableStateOf(false) }
    var isSaving by remember(profile?.id) { mutableStateOf(false) }
    var saveError by remember(profile?.id) { mutableStateOf<String?>(null) }
    var secretLoaded by remember(profile?.id) { mutableStateOf(isNew || isLocked) }
    var showPassword by remember(profile?.id) { mutableStateOf(false) }
    var showPassphrase by remember(profile?.id) { mutableStateOf(false) }
    var keyFileMessage by remember(profile?.id) { mutableStateOf<String?>(null) }
    var keyFileError by remember(profile?.id) { mutableStateOf(false) }

    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    val readErrorText = stringResource(R.string.settings_key_read_error)
    val tooLargeText = stringResource(R.string.settings_key_too_large)
    val keyLoadedText = stringResource(R.string.settings_key_loaded)

    // Для незалоченного существующего профиля подгружаем секрет в поля формы.
    // Для залоченного профиля onLoadSecret вернёт null и секрет не попадёт в UI.
    LaunchedEffect(profile?.id) {
        if (profile != null && !profile.isLocked) {
            val loaded = onLoadSecret(profile)
            when (loaded) {
                is ServerSecret.Password -> if (initialAuthType == AuthType.PASSWORD) {
                    secret = loaded.password
                }
                is ServerSecret.PrivateKey -> if (initialAuthType == AuthType.KEY) {
                    secret = loaded.privateKey
                    passphrase = loaded.passphrase.orEmpty()
                }
                null -> Unit
            }
            secretLoaded = true
        }
    }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                // Чтение ключа с диска строго на IO-диспетчере.
                val result = readKeyFile(context, uri)
                result.onSuccess { content ->
                    secret = content
                    keyFileMessage = keyLoadedText
                    keyFileError = false
                }.onFailure { error ->
                    keyFileMessage = if (error is KeyFileTooLargeException) {
                        tooLargeText
                    } else {
                        readErrorText
                    }
                    keyFileError = true
                }
            }
        }
    }

    // Залоченный секрет скрыт маской, пока пользователь явно не нажмёт «Перезаписать секрет».
    // Смена типа аутентификации тоже требует нового секрета.
    val keepExistingSecret = !isNew && isLocked && !overwriteLocked && authType == initialAuthType
    val hostValid = HostValidator.isValidHost(host)
    val portValue = HostValidator.parsePort(portText)
    val usernameValid = username.isNotBlank()
    val secretValid = when {
        keepExistingSecret -> true
        authType == AuthType.PASSWORD -> secret.isNotEmpty()
        else -> secret.isNotBlank()
    }
    val formValid = hostValid && portValue != null && usernameValid && secretValid

    // Task 17.1: imePadding на корневом Scaffold плавно сжимает весь экран над клавиатурой,
    // включая закреплённый bottomBar с кнопками «Сохранить» / «Отмена».
    Scaffold(
        modifier = Modifier
            .fillMaxSize()
            .imePadding(),
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        stringResource(
                            if (isNew) R.string.settings_new_title else R.string.settings_edit_title
                        )
                    )
                }
            )
        },
        // Кнопки управления закреплены внизу и всегда видны над клавиатурой.
        bottomBar = {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(
                    onClick = onDismiss,
                    enabled = !isSaving
                ) {
                    Text(stringResource(R.string.settings_cancel))
                }
                Spacer(modifier = Modifier.size(8.dp))
                Button(
                    enabled = !isSaving && secretLoaded,
                    onClick = {
                        submitted = true
                        saveError = null
                        if (!formValid) return@Button
                        val port = portValue ?: return@Button
                        val profileToSave = ServerProfile(
                            id = profile?.id ?: 0L,
                            name = name.trim(),
                            host = host.trim(),
                            port = port,
                            username = username.trim(),
                            authType = authType,
                            isLocked = profile?.isLocked ?: false,
                            createdAt = profile?.createdAt ?: System.currentTimeMillis()
                        )
                        val newSecret: ServerSecret? = if (keepExistingSecret) {
                            null
                        } else {
                            when (authType) {
                                AuthType.PASSWORD -> ServerSecret.Password(secret)
                                AuthType.KEY -> ServerSecret.PrivateKey(
                                    privateKey = secret,
                                    passphrase = passphrase.ifEmpty { null }
                                )
                            }
                        }
                        isSaving = true
                        onSave(profileToSave, newSecret) { success, error ->
                            isSaving = false
                            if (success) {
                                onDismiss()
                            } else {
                                // ViewModel отдаёт null/сентинел — локализуем в UI по текущему языку.
                                saveError = error?.let { resolveUiError(context, it) }
                                    ?: context.getString(R.string.error_save_profile)
                            }
                        }
                    }
                ) {
                    if (isSaving) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp
                        )
                    } else {
                        Text(stringResource(R.string.settings_save))
                    }
                }
            }
        }
    ) { innerPadding ->
        // Прокручиваемая форма: verticalScroll позволяет дотянуться до любых полей
        // при открытой клавиатуре, не перекрывая закреплённые нижние кнопки.
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(stringResource(R.string.settings_name_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it; saveError = null },
                    label = { Text(stringResource(R.string.settings_host_label)) },
                    singleLine = true,
                    isError = (submitted || host.isNotBlank()) && !hostValid,
                    supportingText = {
                        if ((submitted || host.isNotBlank()) && !hostValid) {
                            Text(
                                if (host.isBlank()) {
                                    stringResource(R.string.settings_required)
                                } else {
                                    stringResource(R.string.settings_validation_host)
                                }
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = portText,
                    onValueChange = { value ->
                        // Разрешаем только цифры и ограничиваем длину 5 символами.
                        portText = value.filter { it in '0'..'9' }.take(5)
                        saveError = null
                    },
                    label = { Text(stringResource(R.string.settings_port_label)) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    isError = (submitted || portText.isNotBlank()) && portValue == null,
                    supportingText = {
                        if ((submitted || portText.isNotBlank()) && portValue == null) {
                            Text(
                                if (portText.isBlank()) {
                                    stringResource(R.string.settings_required)
                                } else {
                                    stringResource(R.string.settings_validation_port)
                                }
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it; saveError = null },
                    label = { Text(stringResource(R.string.settings_username_label)) },
                    singleLine = true,
                    isError = submitted && !usernameValid,
                    supportingText = {
                        if (submitted && !usernameValid) {
                            Text(stringResource(R.string.settings_validation_username))
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )

                Text(
                    text = stringResource(R.string.settings_auth_type_label),
                    style = MaterialTheme.typography.titleSmall
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = authType == AuthType.PASSWORD,
                        onClick = {
                            authType = AuthType.PASSWORD
                            saveError = null
                        },
                        label = { Text(stringResource(R.string.settings_auth_password)) }
                    )
                    FilterChip(
                        selected = authType == AuthType.KEY,
                        onClick = {
                            authType = AuthType.KEY
                            saveError = null
                        },
                        label = { Text(stringResource(R.string.settings_auth_key)) }
                    )
                }

                if (!secretLoaded) {
                    CircularProgressIndicator(modifier = Modifier.size(24.dp))
                }

                if (keepExistingSecret) {
                    // Заглушка без кнопки просмотра: залоченный секрет нельзя раскрыть.
                    OutlinedTextField(
                        value = stringResource(R.string.settings_locked_mask),
                        onValueChange = {},
                        readOnly = true,
                        singleLine = true,
                        label = {
                            Text(
                                stringResource(
                                    if (authType == AuthType.PASSWORD) {
                                        R.string.settings_password_label
                                    } else {
                                        R.string.settings_key_label
                                    }
                                )
                            )
                        },
                        supportingText = {
                            Text(stringResource(R.string.settings_locked_hint))
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedButton(
                        onClick = {
                            overwriteLocked = true
                            secret = ""
                            passphrase = ""
                            keyFileMessage = null
                            keyFileError = false
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.settings_overwrite_secret))
                    }
                } else if (authType == AuthType.PASSWORD) {
                    OutlinedTextField(
                        value = secret,
                        onValueChange = { secret = it; saveError = null },
                        label = {
                            Text(
                                stringResource(
                                    if (isLocked) R.string.settings_new_password_label
                                    else R.string.settings_password_label
                                )
                            )
                        },
                        singleLine = true,
                        visualTransformation = if (showPassword) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            // Кнопка показа есть только у редактируемого незалоченного пароля.
                            IconButton(onClick = { showPassword = !showPassword }) {
                                Icon(
                                    imageVector = if (showPassword) {
                                        Icons.Filled.VisibilityOff
                                    } else {
                                        Icons.Filled.Visibility
                                    },
                                    contentDescription = stringResource(
                                        if (showPassword) R.string.settings_hide_password
                                        else R.string.settings_show_password
                                    )
                                )
                            }
                        },
                        isError = submitted && !secretValid,
                        supportingText = {
                            when {
                                submitted && !secretValid -> Text(
                                    stringResource(R.string.settings_validation_secret)
                                )
                                isLocked -> Text(
                                    stringResource(R.string.settings_new_secret_replaces_hint)
                                )
                                !isNew -> Text(
                                    stringResource(R.string.settings_keep_secret_hint)
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                } else {
                    // Task 17.1: кнопки вставки/загрузки ключа размещены НАД полем ввода,
                    // чтобы ими можно было воспользоваться в один клик при открытой клавиатуре.
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                clipboard.getText()?.text?.let { pasted ->
                                    if (pasted.isNotEmpty()) {
                                        secret = pasted
                                        keyFileMessage = null
                                        keyFileError = false
                                    }
                                }
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.ContentPaste,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.size(6.dp))
                            Text(
                                text = stringResource(R.string.settings_paste_clipboard),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        OutlinedButton(
                            onClick = { filePicker.launch("*/*") },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.FolderOpen,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.size(6.dp))
                            Text(
                                text = stringResource(R.string.settings_load_file),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    OutlinedTextField(
                        value = secret,
                        onValueChange = {
                            secret = it
                            keyFileMessage = null
                            keyFileError = false
                            saveError = null
                        },
                        label = {
                            Text(
                                stringResource(
                                    if (isLocked) R.string.settings_new_key_label
                                    else R.string.settings_key_label
                                )
                            )
                        },
                        // Task 17.1: фиксированная прокручиваемая высота поля SSH-ключа.
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 110.dp, max = 180.dp),
                        isError = (submitted && !secretValid) || keyFileError,
                        supportingText = {
                            when {
                                keyFileMessage != null -> Text(
                                    text = keyFileMessage.orEmpty(),
                                    color = if (keyFileError) {
                                        MaterialTheme.colorScheme.error
                                    } else {
                                        MaterialTheme.colorScheme.primary
                                    }
                                )
                                submitted && !secretValid -> Text(
                                    stringResource(R.string.settings_validation_secret)
                                )
                                isLocked -> Text(
                                    stringResource(R.string.settings_new_secret_replaces_hint)
                                )
                                !isNew -> Text(
                                    stringResource(R.string.settings_keep_secret_hint)
                                )
                            }
                        }
                    )

                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = { passphrase = it; saveError = null },
                        label = { Text(stringResource(R.string.settings_passphrase_label)) },
                        singleLine = true,
                        visualTransformation = if (showPassphrase) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            IconButton(onClick = { showPassphrase = !showPassphrase }) {
                                Icon(
                                    imageVector = if (showPassphrase) {
                                        Icons.Filled.VisibilityOff
                                    } else {
                                        Icons.Filled.Visibility
                                    },
                                    contentDescription = stringResource(
                                        if (showPassphrase) R.string.settings_hide_password
                                        else R.string.settings_show_password
                                    )
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                // Task 20.2: экспорт текущего профиля в Downloads.
                // Недоступен, пока залоченный секрет скрыт маской (keepExistingSecret),
                // чтобы не раскрывать и не выгружать его в обход защиты.
                OutlinedButton(
                    onClick = {
                        val port = portValue ?: return@OutlinedButton
                        val draftProfile = ServerProfile(
                            id = profile?.id ?: 0L,
                            name = name.trim(),
                            host = host.trim(),
                            port = port,
                            username = username.trim(),
                            authType = authType,
                            isLocked = false,
                            createdAt = profile?.createdAt ?: System.currentTimeMillis()
                        )
                        val draftSecret: ServerSecret = when (authType) {
                            AuthType.PASSWORD -> ServerSecret.Password(secret)
                            AuthType.KEY -> ServerSecret.PrivateKey(
                                privateKey = secret,
                                passphrase = passphrase.ifEmpty { null }
                            )
                        }
                        onExportDraft(draftProfile, draftSecret) { fileName, error ->
                            val message = if (fileName != null) {
                                context.getString(R.string.settings_export_success, fileName)
                            } else {
                                context.getString(
                                    R.string.settings_export_error,
                                    resolveUiError(context, error)
                                )
                            }
                            onShowToast(message)
                        }
                    },
                    enabled = !isSaving && !keepExistingSecret && secretLoaded && formValid && secretValid,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector = Icons.Filled.FileDownload,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.size(6.dp))
                    Text(stringResource(R.string.settings_export_profile))
                }

                saveError?.let { error ->
                    Text(
                        text = error,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium
                    )
                }

            }
        }
}

/**
 * Преобразует сентинел/сообщение об ошибке в локализованный текст для UI.
 *
 * Почему сентинелы, а не строки из ViewModel: ViewModel не знает о текущей локали Compose,
 * поэтому UI маппит коды ошибок на stringResource/getString() текущего языка.
 */
private fun resolveUiError(context: Context, error: String?): String = when (error) {
    null -> context.getString(R.string.settings_file_write_error)
    SettingsViewModel.ERROR_DELETE_PROFILE -> context.getString(R.string.error_delete_profile)
    SettingsViewModel.ERROR_EXPORT_LOCKED -> context.getString(R.string.error_export_locked)
    SettingsViewModel.ERROR_SECRET_NOT_FOUND -> context.getString(R.string.error_secret_not_found)
    else -> error.ifBlank { context.getString(R.string.settings_file_write_error) }
}

/** Исключение для превышения лимита размера файла ключа (без раскрытия содержимого). */
private class KeyFileTooLargeException : Exception()

/** Читает выбранный пользователем файл ключа строго на Dispatchers.IO с лимитом размера. */
private suspend fun readKeyFile(context: Context, uri: Uri): Result<String> =
    withContext(Dispatchers.IO) {
        runCatching {
            val input = context.contentResolver.openInputStream(uri)
                ?: throw IllegalStateException("Поток файла недоступен")
            input.use { stream -> readTextLimited(stream, MAX_KEY_FILE_BYTES) }
        }
    }

private fun readTextLimited(input: InputStream, maxBytes: Int): String {
    val output = ByteArrayOutputStream()
    val buffer = ByteArray(8 * 1024)
    while (true) {
        val read = input.read(buffer)
        if (read < 0) break
        if (output.size() + read > maxBytes) throw KeyFileTooLargeException()
        output.write(buffer, 0, read)
    }
    return output.toString(Charsets.UTF_8.name())
}
