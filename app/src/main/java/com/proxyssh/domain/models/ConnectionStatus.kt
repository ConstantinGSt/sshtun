package com.proxyssh.domain.models

/**
 * Состояние туннеля для отображения на главном экране.
 * Значения не зависят от Android-UI и могут переиспользоваться сетевым слоем.
 */
enum class ConnectionStatus {
    /** Туннель выключен. */
    DISCONNECTED,

    /** Устанавливается SSH-сессия и поднимается TUN. */
    CONNECTING,

    /** Туннель активен. */
    CONNECTED,

    /** Потеря связи/смена сети: Kill-Switch держит VPN, SSH переподключается. */
    RECONNECTING
}
