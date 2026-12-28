package com.proxyssh.domain.models

/**
 * Доменная модель SSH-профиля сервера.
 * Секреты (пароль/приватный ключ/passphrase) здесь намеренно отсутствуют —
 * они хранятся отдельно в SecretVaultManager и никогда не попадают в БД метаданных.
 *
 * @property id первичный ключ Room (0 — профиль ещё не сохранён).
 * @property name отображаемое имя профиля (может быть пустым).
 * @property host адрес сервера: IPv4, IPv6 или доменное имя.
 * @property port TCP-порт SSH (1..65535), без дефолтной привязки к 22.
 * @property username имя пользователя SSH.
 * @property authType способ аутентификации (пароль или ключ).
 * @property isLocked флаг блокировки секрета: выставляется после первого успешного подключения.
 * @property createdAt метка создания профиля в epoch millis (UTC).
 */
data class ServerProfile(
    val id: Long = 0L,
    val name: String = "",
    val host: String,
    val port: Int,
    val username: String,
    val authType: AuthType,
    val isLocked: Boolean = false,
    val createdAt: Long = System.currentTimeMillis()
) {
    /**
     * Синоним [isLocked] для кода с терминологией "verified".
     * Единый источник истины — [isLocked], чтобы флаги не могли разойтись.
     */
    val isVerified: Boolean
        get() = isLocked

    init {
        // Инвариант модели: корректный TCP-порт; защищает от битых данных до записи в БД.
        require(port in 1..65535) { "Порт должен быть в диапазоне 1..65535" }
    }
}
