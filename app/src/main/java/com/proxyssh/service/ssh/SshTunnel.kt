package com.proxyssh.service.ssh

import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.models.ServerSecret
import kotlinx.coroutines.flow.StateFlow

/**
 * Низкоуровневый контракт SSH-туннеля для супервизора переподключений.
 * Выделен в интерфейс, чтобы [SshConnectionSupervisor] можно было тестировать
 * без реального SSH-сервера и JSch.
 */
interface SshTunnel {
    /** SSH-сессия активна и локальный SOCKS5-прокси принимает подключения. */
    val isConnected: Boolean

    /** Наблюдаемое состояние самого туннеля. */
    val connectionStatus: StateFlow<ConnectionStatus>

    /** Устанавливает SSH-сессию и поднимает локальный SOCKS5-прокси. */
    suspend fun connect(profile: ServerProfile, secret: ServerSecret)

    /** Закрывает локальный SOCKS5-прокси и SSH-сессию. */
    suspend fun disconnect()
}
