package com.proxyssh.ui.screens

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.proxyssh.data.crypto.AndroidKeystoreSecretVaultManager
import com.proxyssh.data.db.ProxySshDatabase
import com.proxyssh.data.repository.RoomServerRepository
import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.domain.repository.ServerRepository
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
    private val repository: ServerRepository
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
            onResult(result.isSuccess, result.exceptionOrNull()?.let { "Не удалось сохранить профиль" })
        }
    }

    /** Удаляет профиль вместе с секретом. */
    fun deleteProfile(profile: ServerProfile, onResult: (String?) -> Unit) {
        viewModelScope.launch {
            val result = runCatching { repository.deleteProfile(profile.id) }
            onResult(result.exceptionOrNull()?.let { "Не удалось удалить профиль" })
        }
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
                    return SettingsViewModel(repository) as T
                }
            }
        }
    }
}
