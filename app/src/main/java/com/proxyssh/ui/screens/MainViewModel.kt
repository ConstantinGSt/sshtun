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
import com.proxyssh.service.network.TunnelDiagnostics
import com.proxyssh.service.network.TunnelDiagnosticsState
import com.proxyssh.service.vpn.SshVpnService
import com.proxyssh.util.AppLogger
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collect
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
 * @property diagnosticsInProgress идёт ли сейчас проверка связи.
 * @property diagnosticsSummary строка результата диагностики для экрана.
 * @property diagnosticsSuccess итог диагностики (null — ещё не проверялось).
 */
data class MainUiState(
    val profiles: List<ServerProfile> = emptyList(),
    val selectedProfile: ServerProfile? = null,
    val connectionStatus: ConnectionStatus = ConnectionStatus.DISCONNECTED,
    val elapsedSeconds: Long = 0L,
    val diagnosticsInProgress: Boolean = false,
    val diagnosticsSummary: String? = null,
    val diagnosticsSuccess: Boolean? = null
)

/**
 * ViewModel главного экрана: загружает профили, хранит выбор и таймер сессии.
 * Сетевые/дисковые операции репозитория уже выполняются на Dispatchers.IO.
 */
class MainViewModel(
    private val repository: ServerRepository,
    // Application context нужен для ручного запуска TunnelDiagnostics (системный DNS/сеть).
    private val appContext: Context
) : ViewModel() {

    private val selectedProfileId = MutableStateFlow<Long?>(null)
    private val connectionStatus = MutableStateFlow(ConnectionStatus.DISCONNECTED)
    private val elapsedSeconds = MutableStateFlow(0L)

    // Задача тика таймера; пересоздаётся при переходе в CONNECTED.
    private var timerJob: Job? = null
    // Task 18.2: задача ручной диагностики связи (кнопка «Тест связи (Ping)»).
    private var diagnosticsJob: Job? = null

    // Наблюдаем профили; ошибку БД не роняем в UI, показываем пустой список.
    private val profilesFlow = repository.observeProfiles()
        .catch { emit(emptyList()) }

    // Пара (идёт ли проверка, результат) из общего состояния диагностики.
    private val diagnosticsFlow = combine(
        TunnelDiagnosticsState.result,
        TunnelDiagnosticsState.isRunning
    ) { result, running ->
        Triple(running, result?.summary, result?.internetWorking)
    }

    val uiState: StateFlow<MainUiState> = combine(
        profilesFlow,
        selectedProfileId,
        connectionStatus,
        elapsedSeconds,
        diagnosticsFlow
    ) { profiles, selectedId, status, elapsed, diagnostics ->
        // Если выбранный профиль удалён, откатываемся на первый доступный.
        val selected = profiles.firstOrNull { it.id == selectedId } ?: profiles.firstOrNull()
        MainUiState(
            profiles = profiles,
            selectedProfile = selected,
            connectionStatus = status,
            elapsedSeconds = elapsed,
            diagnosticsInProgress = diagnostics.first,
            diagnosticsSummary = diagnostics.second,
            diagnosticsSuccess = diagnostics.third
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = MainUiState()
    )

    init {
        // UI отражает реальный статус SshVpnService (CONNECTING/CONNECTED/RECONNECTING/DISCONNECTED).
        viewModelScope.launch {
            SshVpnService.connectionStatus.collect { status ->
                setConnectionStatus(status)
            }
        }
    }

    /** Выбирает профиль из выпадающего списка; смена сервера на активном туннеле не выполняется. */
    fun onProfileSelected(profile: ServerProfile) {
        selectedProfileId.value = profile.id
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

    /** Task 18.2: ручной запуск проверки связи через туннель (кнопка на главном экране). */
    fun runDiagnostics() {
        // Не запускаем повторно, если проверка уже идёт (авто или ручная).
        if (TunnelDiagnosticsState.isRunning.value || diagnosticsJob?.isActive == true) return
        diagnosticsJob = viewModelScope.launch {
            AppLogger.i("MainViewModel", "Ручной запуск диагностики связи")
            TunnelDiagnosticsState.run(TunnelDiagnostics.forAndroid(appContext))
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
                    return MainViewModel(repository, appContext) as T
                }
            }
        }
    }
}
