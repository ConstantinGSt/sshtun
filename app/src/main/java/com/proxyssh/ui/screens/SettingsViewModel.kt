package com.proxyssh.ui.screens

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.proxyssh.data.crypto.AndroidKeystoreSecretVaultManager
import com.proxyssh.data.db.ProxySshDatabase
import com.proxyssh.data.repository.RoomServerRepository
import com.proxyssh.data.transfer.DownloadsFileStore
import com.proxyssh.data.transfer.ProfileJsonCodec
import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.domain.repository.ServerRepository
import com.proxyssh.util.AppLogger
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Состояние экрана управления серверами. */
data class SettingsUiState(
    val profiles: List<ServerProfile> = emptyList(),
    val isLoading: Boolean = true
)

/**
 * ViewModel экрана серверов: наблюдает профили, сохраняет и удаляет их через репозиторий.
 * Секреты передаются только в репозиторий/vault и не хранятся в UI-состоянии списка.
 */
class SettingsViewModel(
    private val repository: ServerRepository,
    // Application context нужен для экспорта/импорта файлов профиля в Downloads (Task 20.2).
    private val appContext: Context
) : ViewModel() {

    private val loading = MutableStateFlow(true)

    val uiState: StateFlow<SettingsUiState> = repository.observeProfiles()
        .map { profiles -> SettingsUiState(profiles = profiles, isLoading = false) }
        // Ошибку БД не роняем в UI: показываем пустой список.
        .catch { emit(SettingsUiState(profiles = emptyList(), isLoading = false)) }
        .stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5_000),
            initialValue = SettingsUiState(isLoading = loading.value)
        )

    /**
     * Сохраняет профиль. [secret] == null означает «оставить текущий секрет»
     * (допустимо только для существующего залоченного профиля без перезаписи).
     * Результат сообщается в колбэк на главном потоке: (успех, текст ошибки).
     */
    fun saveProfile(
        profile: ServerProfile,
        secret: ServerSecret?,
        onResult: (Boolean, String?) -> Unit
    ) {
        viewModelScope.launch {
            val result = runCatching {
                repository.saveProfile(profile, secret?.encode())
            }
            // Текст ошибки для UI не хардкодим на русском: UI подставит локализованный fallback.
            // Деталь ошибки остаётся в исключении/логе, но не показывается пользователю напрямую.
            val error = result.exceptionOrNull()?.let { /* generic */ null }
            if (result.isFailure) {
                AppLogger.w("SettingsViewModel", "Ошибка сохранения профиля: ${result.exceptionOrNull()?.message}")
            }
            onResult(result.isSuccess, error)
        }
    }

    /** Удаляет профиль вместе с секретом. */
    fun deleteProfile(profile: ServerProfile, onResult: (String?) -> Unit) {
        viewModelScope.launch {
            val result = runCatching { repository.deleteProfile(profile.id) }
            if (result.isFailure) {
                AppLogger.w("SettingsViewModel", "Ошибка удаления профиля: ${result.exceptionOrNull()?.message}")
                // null зарезервирован под "успех" в этом колбэке, поэтому отдаём сентинел.
                onResult(ERROR_DELETE_PROFILE)
            } else {
                onResult(null)
            }
        }
    }

    /**
     * Task 20.2: импорт профиля из JSON-файла (`.proxyssh.json`).
     * Декодирует и валидирует данные, создаёт НОВЫЙ незалоченный профиль в БД и Vault.
     * Секрет не логируется и не возвращается в UI.
     *
     * @param onResult (успех, отображаемое имя профиля или текст ошибки).
     */
    fun importProfile(json: String, onResult: (Boolean, String?) -> Unit) {
        viewModelScope.launch {
            val result = runCatching {
                val data = ProfileJsonCodec.decode(json)
                val secret: ServerSecret = when (data.authType) {
                    AuthType.PASSWORD -> ServerSecret.Password(data.secret)
                    AuthType.KEY -> ServerSecret.PrivateKey(data.secret, data.passphrase)
                }
                val profile = ServerProfile(
                    // id = 0 — всегда создаём новую запись, даже если профиль с таким именем уже есть.
                    id = 0L,
                    name = data.name,
                    host = data.host,
                    port = data.port,
                    username = data.username,
                    authType = data.authType,
                    // Импортированный профиль не считается проверенным: секрет можно отредактировать.
                    isLocked = false
                )
                repository.saveProfile(profile, secret.encode())
                data.name.ifBlank { data.host }
            }
            result.fold(
                onSuccess = { label ->
                    AppLogger.i("SettingsViewModel", "Профиль импортирован из файла (секрет скрыт)")
                    onResult(true, label)
                },
                onFailure = { error ->
                    // В лог не попадут ни секрет, ни адрес: сообщение содержит только причину.
                    AppLogger.w("SettingsViewModel", "Ошибка импорта профиля: ${error.message}")
                    // null -> UI подставит локализованное "Некорректный файл профиля/Invalid profile file".
                    onResult(false, null)
                }
            )
        }
    }

    /**
     * Task 20.2: экспорт сохранённого профиля в Downloads.
     * Залоченные профили экспортировать нельзя — это защита секрета от обхода маски.
     *
     * @param onResult (имя файла или null, текст ошибки или null).
     */
    fun exportProfile(profile: ServerProfile, onResult: (String?, String?) -> Unit) {
        viewModelScope.launch {
            val result = runCatching {
                // Сентинелы (не UI-текст): UI маппит их на локализованные строки.
                check(!profile.isLocked) { ERROR_EXPORT_LOCKED }
                val rawSecret = repository.getSecret(profile.id)
                    ?: throw IllegalStateException(ERROR_SECRET_NOT_FOUND)
                val secret = ServerSecret.decode(rawSecret)
                exportInternal(profile, secret)
            }
            result.fold(
                onSuccess = { fileName ->
                    AppLogger.i("SettingsViewModel", "Профиль экспортирован в Downloads (секрет не логируется)")
                    onResult(fileName, null)
                },
                onFailure = { error ->
                    AppLogger.w("SettingsViewModel", "Ошибка экспорта профиля: ${error.message}")
                    onResult(null, error.message)
                }
            )
        }
    }

    /**
     * Task 20.2: экспорт черновика из формы создания/редактирования.
     * Позволяет выгрузить профиль до его первого подключения, пока секрет ещё не заблокирован.
     */
    fun exportDraft(
        profile: ServerProfile,
        secret: ServerSecret,
        onResult: (String?, String?) -> Unit
    ) {
        viewModelScope.launch {
            val result = runCatching { exportInternal(profile, secret) }
            result.fold(
                onSuccess = { fileName ->
                    AppLogger.i("SettingsViewModel", "Черновик профиля экспортирован в Downloads (секрет не логируется)")
                    onResult(fileName, null)
                },
                onFailure = { error ->
                    AppLogger.w("SettingsViewModel", "Ошибка экспорта черновика профиля: ${error.message}")
                    onResult(null, error.message)
                }
            )
        }
    }

    /** Общая часть экспорта: JSON-кодек + запись в Downloads на IO-диспетчере. */
    private suspend fun exportInternal(profile: ServerProfile, secret: ServerSecret): String {
        val json = ProfileJsonCodec.encode(profile, secret)
        val fileName = DownloadsFileStore.exportFileName(profile)
        return DownloadsFileStore.exportJsonToDownloads(appContext, fileName, json)
    }

    /**
     * Возвращает расшифрованный секрет для редактирования ТОЛЬКО у незалоченного профиля.
     * Для залоченного профиля всегда null: UI обязан показывать маску без просмотра.
     */
    suspend fun loadSecretForEditing(profile: ServerProfile): ServerSecret? {
        if (profile.isLocked || profile.id <= 0L) return null
        val raw = repository.getSecret(profile.id) ?: return null
        val decoded = ServerSecret.decode(raw)
        // Защита от смены типа аутентификации в старой записи: приводим к ожидаемому типу.
        return when (profile.authType) {
            AuthType.PASSWORD -> when (decoded) {
                is ServerSecret.Password -> decoded
                is ServerSecret.PrivateKey -> ServerSecret.Password(raw)
            }
            AuthType.KEY -> when (decoded) {
                is ServerSecret.PrivateKey -> decoded
                is ServerSecret.Password -> ServerSecret.PrivateKey(raw)
            }
        }
    }

    companion object {
        // Сентинелы ошибок (не показываются напрямую): UI сопоставляет их с локализованными строками.
        const val ERROR_DELETE_PROFILE = "ERR_DELETE_PROFILE"
        const val ERROR_EXPORT_LOCKED = "ERR_EXPORT_LOCKED"
        const val ERROR_SECRET_NOT_FOUND = "ERR_SECRET_NOT_FOUND"

        /** Создаёт фабрику ViewModel с реальным репозиторием Room + Keystore. */
        fun provideFactory(context: Context): ViewModelProvider.Factory {
            val appContext = context.applicationContext
            return object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    require(modelClass.isAssignableFrom(SettingsViewModel::class.java)) {
                        "Неизвестный ViewModel: ${modelClass.name}"
                    }
                    val dao = ProxySshDatabase.getInstance(appContext).serverProfileDao()
                    val vault = AndroidKeystoreSecretVaultManager(appContext)
                    val repository = RoomServerRepository(dao, vault)
                    return SettingsViewModel(repository, appContext) as T
                }
            }
        }
    }
}
