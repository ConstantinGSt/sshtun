package com.proxyssh.data.repository

import com.proxyssh.data.crypto.SecretVaultManager
import com.proxyssh.data.db.dao.ServerProfileDao
import com.proxyssh.data.db.entity.ServerProfileEntity
import com.proxyssh.data.db.entity.toDomain
import com.proxyssh.data.db.entity.toEntity
import com.proxyssh.domain.models.ServerProfile
import com.proxyssh.domain.repository.ServerRepository
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

/**
 * Реализация [ServerRepository] на Room + зашифрованном хранилище секретов.
 *
 * @param dao DAO метаданных профилей (Room).
 * @param vault изолированное хранилище секретов (Android Keystore / AES-GCM).
 * @param ioDispatcher диспетчер для блокирующих операций; подменяем в тестах.
 */
class RoomServerRepository(
    private val dao: ServerProfileDao,
    private val vault: SecretVaultManager,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) : ServerRepository {

    override fun observeProfiles(): Flow<List<ServerProfile>> =
        dao.observeAll()
            // Маппинг Room-сущностей в доменные модели без секретов.
            .map { entities -> entities.map(ServerProfileEntity::toDomain) }
            .flowOn(ioDispatcher)

    override suspend fun getProfile(id: Long): ServerProfile? = withContext(ioDispatcher) {
        require(id > 0L) { "id профиля должен быть > 0" }
        dao.getById(id)?.toDomain()
    }

    override suspend fun saveProfile(profile: ServerProfile, secret: String?): Long =
        withContext(ioDispatcher) {
            // Пустая строка как секрет бессмысленна: не даём перезаписать пароль/ключ пустотой.
            if (secret != null) {
                require(secret.isNotEmpty()) { "Секрет не должен быть пустым" }
            }

            if (profile.id == 0L) {
                // Новый профиль нельзя сохранить без секрета.
                val requiredSecret = secret
                    ?: throw IllegalArgumentException("Для нового профиля требуется секрет")
                val newId = dao.insert(profile.toEntity())
                try {
                    vault.saveSecret(newId, requiredSecret)
                } catch (e: Exception) {
                    // Компенсируем вставку, чтобы не оставить профиль без секрета.
                    // NonCancellable гарантирует очистку даже при отмене корутины.
                    withContext(NonCancellable) {
                        runCatching { dao.deleteById(newId) }
                    }
                    throw e
                }
                newId
            } else {
                val updated = dao.update(profile.toEntity())
                if (updated == 0) {
                    throw IllegalArgumentException("Профиль ${profile.id} не найден")
                }
                if (secret != null) {
                    vault.saveSecret(profile.id, secret)
                }
                profile.id
            }
        }

    override suspend fun deleteProfile(id: Long) = withContext(ioDispatcher) {
        require(id > 0L) { "id профиля должен быть > 0" }
        // Сначала удаляем секрет: если vault недоступен, метаданные останутся согласованными.
        vault.deleteSecret(id)
        dao.deleteById(id)
        Unit
    }

    override suspend fun getSecret(id: Long): String? = withContext(ioDispatcher) {
        require(id > 0L) { "id профиля должен быть > 0" }
        vault.getSecret(id)
    }

    override suspend fun replaceSecret(id: Long, secret: String) = withContext(ioDispatcher) {
        require(id > 0L) { "id профиля должен быть > 0" }
        require(secret.isNotEmpty()) { "Секрет не должен быть пустым" }
        // Не позволяем сохранить секрет для несуществующего профиля.
        if (dao.getById(id) == null) {
            throw IllegalArgumentException("Профиль $id не найден")
        }
        vault.saveSecret(id, secret)
        Unit
    }

    override suspend fun markServerAsVerified(id: Long) = withContext(ioDispatcher) {
        require(id > 0L) { "id профиля должен быть > 0" }
        val updated = dao.markLocked(id)
        if (updated == 0) {
            throw IllegalArgumentException("Профиль $id не найден")
        }
        Unit
    }
}
