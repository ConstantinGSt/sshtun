package com.proxyssh.service.network

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow

/**
 * События изменения активной сети устройства.
 * Нужны для немедленного перезапуска SSH-сессии при обрыве или смене Wi-Fi <-> LTE/5G.
 */
sealed interface NetworkEvent {
    /** Активная сеть доступна; [networkId] меняется при переключении между сетями. */
    data class Available(val networkId: Int) : NetworkEvent

    /** Активная сеть потеряна или отсутствует. */
    data object Unavailable : NetworkEvent
}

/**
 * Абстракция мониторинга сети, чтобы сетевой слой не зависел напрямую от Android ConnectivityManager
 * и мог тестироваться на JVM с фейковой реализацией.
 */
interface NetworkMonitor {
    /** Текущее наличие активной сети; StateFlow позволяет ждать восстановления без busy-loop. */
    val isNetworkAvailable: StateFlow<Boolean>

    /** Поток событий появления/потери/смены активной сети. */
    val events: Flow<NetworkEvent>

    /** Регистрирует системный callback мониторинга сети. Повторный вызов безопасен. */
    fun start()

    /** Снимает регистрацию callback. Повторный вызов безопасен. */
    fun stop()
}
