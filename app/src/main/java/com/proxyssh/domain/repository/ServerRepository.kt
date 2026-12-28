package com.proxyssh.domain.repository

import com.proxyssh.domain.models.ServerProfile
import kotlinx.coroutines.flow.Flow

/**
 * Репозиторий SSH-профилей: связывает метаданные из Room
 * с зашифрованными секретами из SecretVaultManager.
 */
interface ServerRepository {

    /**
     * Наблюдает за списком профилей (без секретов).
     * Секреты намеренно не отдаются в списке, чтобы не разносить их по UI-состоянию.
     */
    fun observeProfiles(): Flow<List<ServerProfile>>

    /** Возвращает метаданные профиля по id или null, если запись отсутствует. */
    suspend fun getProfile(id: Long): ServerProfile?

    /**
     * Создаёт или обновляет профиль вместе с (опциональным) секретом.
     *
     * - Для нового профиля (id = 0) секрет обязателен: профиль без пароля/ключа неработоспособен.
     * - Для существующего профиля (id > 0) при `secret == null` текущий секрет сохраняется;
     *   при передаче непустого `secret` — перезаписывается (это разрешено и для залоченных профилей).
     *
     * @return id сохранённого профиля (сгенерированный Room id для нового).
     */
    suspend fun saveProfile(profile: ServerProfile, secret: String? = null): Long

    /**
     * Полностью удаляет профиль вместе с его секретом.
     * Секрет удаляется первым: при ошибке vault метаданные не остаются «осиротевшими».
     */
    suspend fun deleteProfile(id: Long)

    /** Возвращает расшифрованный секрет профиля или null, если он отсутствует. */
    suspend fun getSecret(id: Long): String?

    /** Заменяет секрет существующего профиля (перезапись разрешена даже при isLocked = true). */
    suspend fun replaceSecret(id: Long, secret: String)

    /**
     * Помечает профиль как проверенный после первой успешной SSH-авторизации.
     * После этого флаг isLocked = true запрещает открыто отображать секрет в UI.
     */
    suspend fun markServerAsVerified(id: Long)
}
