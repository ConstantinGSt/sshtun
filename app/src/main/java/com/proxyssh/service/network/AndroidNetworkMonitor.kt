package com.proxyssh.service.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Реализация [NetworkMonitor] на базе [ConnectivityManager.NetworkCallback].
 *
 * Отслеживает сеть по умолчанию (Wi-Fi, LTE/5G и т.д.) через [registerDefaultNetworkCallback],
 * поэтому получает уведомления как о полной потере связи, так и о переключении транспорта.
 * Для работы требуется разрешение ACCESS_NETWORK_STATE в манифесте.
 */
class AndroidNetworkMonitor(context: Context) : NetworkMonitor {

    private val connectivityManager: ConnectivityManager =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)
            ?: error("ConnectivityManager недоступен на устройстве")

    private val _isNetworkAvailable = MutableStateFlow(false)
    override val isNetworkAvailable: StateFlow<Boolean> = _isNetworkAvailable.asStateFlow()

    // Буфер на случай кратковременной недоступности подписчика; события дальше не обязаны храниться.
    private val _events = MutableSharedFlow<NetworkEvent>(extraBufferCapacity = EVENT_BUFFER_CAPACITY)
    override val events: Flow<NetworkEvent> = _events.asSharedFlow()

    // Защищает регистрацию/снятие callback от гонок при повторных start()/stop().
    private val registrationLock = Any()
    private var registered = false

    // Текущая сеть по умолчанию: по ней фильтруем запоздалый onLost от старой сети после переключения.
    @Volatile
    private var currentNetwork: Network? = null

    // Явный тип нужен, чтобы overload unregisterNetworkCallback(NetworkCallback/PendingIntent) не путался.
    private val callback: ConnectivityManager.NetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            currentNetwork = network
            _isNetworkAvailable.value = true
            // networkHandle уникален в рамках процесса и меняется при смене сети (Wi-Fi <-> Mobile).
            _events.tryEmit(NetworkEvent.Available(network.networkHandle.toInt()))
        }

        override fun onLost(network: Network) {
            // При переключении сети onLost старой сети может прийти после onAvailable новой — игнорируем.
            if (currentNetwork == network) {
                currentNetwork = null
                _isNetworkAvailable.value = false
                _events.tryEmit(NetworkEvent.Unavailable)
            }
        }

        override fun onUnavailable() {
            currentNetwork = null
            _isNetworkAvailable.value = false
            _events.tryEmit(NetworkEvent.Unavailable)
        }
    }

    override fun start() {
        synchronized(registrationLock) {
            if (registered) return

            // Фиксируем исходное состояние до регистрации callback, чтобы не пропустить момент старта.
            val activeNetwork = runCatching { connectivityManager.activeNetwork }.getOrNull()
            if (activeNetwork != null) {
                currentNetwork = activeNetwork
                _isNetworkAvailable.value = true
            }

            // registerDefaultNetworkCallback может бросить SecurityException при отсутствии разрешения.
            // Не роняем сервис: считаем сеть недоступной, supervisor будет ждать восстановления.
            val result = runCatching {
                connectivityManager.registerDefaultNetworkCallback(callback)
            }
            if (result.isFailure) {
                currentNetwork = null
                _isNetworkAvailable.value = false
                _events.tryEmit(NetworkEvent.Unavailable)
                return
            }
            registered = true
        }
    }

    override fun stop() {
        val callbackToUnregister = synchronized(registrationLock) {
            if (!registered) return
            registered = false
            callback
        }
        runCatching {
            connectivityManager.unregisterNetworkCallback(callbackToUnregister)
        }
        currentNetwork = null
        _isNetworkAvailable.value = false
    }

    private companion object {
        const val EVENT_BUFFER_CAPACITY = 16
    }
}
