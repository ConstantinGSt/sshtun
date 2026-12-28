package com.proxyssh.ui.screens

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.proxyssh.data.crypto.AndroidKeystoreSecretVaultManager
import com.proxyssh.data.db.ProxySshDatabase
import com.proxyssh.data.repository.RoomServerRepository
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.repository.ServerRepository
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Иммутабельное состояние главного экрана.
 *
 * @property profiles список сохранённых профилей для выпадающего списка.
 * @property selectedProfile выбранный профиль (или первый доступный).
 * @property connectionStatus состояние VPN-туннеля.
 * @property elapsedSeconds длительность активной сессии в секундах.
 */
data class MainUiState(
    val profiles: List<ServerProfile> = emptyList(),
    val selectedProfile: ServerProfile? = null,
    val connectionStatus: ConnectionStatus = ConnectionStatus.DISCONNECTED,
    val elapsedSeconds: Long = 0L
)

/**
 * ViewModel главного экрана: загружает профили, хранит выбор и таймер сессии.
 * Сетевые/дисковые операции репозитория уже выполняются на Dispatchers.IO.
 */
class MainViewModel(
    private val repository: ServerRepository
) : ViewModel() {

    private val selectedProfileId = MutableStateFlow<Long?>(null)
    private val connectionStatus = MutableStateFlow(ConnectionStatus.DISCONNECTED)
    private val elapsedSeconds = MutableStateFlow(0L)

    // Задача тика таймера; пересоздаётся при переходе в CONNECTED.
    private var timerJob: Job? = null

    // Наблюдаем профили; ошибку БД не роняем в UI, показываем пустой список.
    private val profilesFlow = repository.observeProfiles()
        .catch { emit(emptyList()) }

    val uiState: StateFlow<MainUiState> = combine(
        profilesFlow,
        selectedProfileId,
        connectionStatus,
        elapsedSeconds
    ) { profiles, selectedId, status, elapsed ->
        // Если выбранный профиль удалён, откатываемся на первый доступный.
        val selected = profiles.firstOrNull { it.id == selectedId } ?: profiles.firstOrNull()
        MainUiState(
            profiles = profiles,
            selectedProfile = selected,
            connectionStatus = status,
            elapsedSeconds = elapsed
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = MainUiState()
    )

    /** Выбирает профиль из выпадающего списка; смена сервера на активном туннеле не выполняется. */
    fun onProfileSelected(profile: ServerProfile) {
        selectedProfileId.value = profile.id
    }

    /**
     * Переключает кнопку «Подключить/Отключить».
     * До интеграции сетевого сервиса (Фазы 4–5) переключает только UI-индикацию,
     * чтобы экран можно было визуально проверить.
     */
    fun onToggleConnection() {
        if (selectedProfileId.value == null && uiState.value.selectedProfile == null) return
        when (connectionStatus.value) {
            ConnectionStatus.DISCONNECTED -> setConnectionStatus(ConnectionStatus.CONNECTED)
            ConnectionStatus.CONNECTED,
            ConnectionStatus.CONNECTING,
            ConnectionStatus.RECONNECTING -> setConnectionStatus(ConnectionStatus.DISCONNECTED)
        }
    }

    /**
     * Обновляет состояние туннеля (точка интеграции с будущим VpnService).
     * Запускает/останавливает таймер сессии при соответствующих переходах.
     */
    fun setConnectionStatus(status: ConnectionStatus) {
        val previous = connectionStatus.value
        if (previous == status) return
        connectionStatus.value = status
        when (status) {
            ConnectionStatus.CONNECTED -> {
                // При выходе из реконнекта сессия продолжается — таймер не сбрасываем.
                if (previous == ConnectionStatus.DISCONNECTED || previous == ConnectionStatus.CONNECTING) {
                    elapsedSeconds.value = 0L
                }
                startTimer()
            }
            ConnectionStatus.DISCONNECTED -> {
                stopTimer()
                elapsedSeconds.value = 0L
            }
            // В CONNECTING/RECONNECTING таймер не идёт, но при реконнекте не сбрасывается.
            ConnectionStatus.CONNECTING,
            ConnectionStatus.RECONNECTING -> stopTimer()
        }
    }

    private fun startTimer() {
        stopTimer()
        timerJob = viewModelScope.launch {
            while (isActive) {
                delay(1_000L)
                elapsedSeconds.value += 1L
            }
        }
    }

    private fun stopTimer() {
        timerJob?.cancel()
        timerJob = null
    }

    override fun onCleared() {
        super.onCleared()
        stopTimer()
    }

    companion object {
        /** Создаёт фабрику ViewModel с реальным репозиторием Room + Keystore. */
        fun provideFactory(context: Context): ViewModelProvider.Factory {
            val appContext = context.applicationContext
            return object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    require(modelClass.isAssignableFrom(MainViewModel::class.java)) {
                        "Неизвестный ViewModel: ${modelClass.name}"
                    }
                    val dao = ProxySshDatabase.getInstance(appContext).serverProfileDao()
                    val vault = AndroidKeystoreSecretVaultManager(appContext)
                    val repository = RoomServerRepository(dao, vault)
                    return MainViewModel(repository) as T
                }
            }
        }
    }
}
