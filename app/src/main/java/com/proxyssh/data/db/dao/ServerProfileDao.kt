package com.proxyssh.data.db.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import com.proxyssh.data.db.entity.ServerProfileEntity
import kotlinx.coroutines.flow.Flow

/**
 * DAO для таблицы метаданных SSH-профилей.
 * Секреты здесь не хранятся: они находятся в SecretVaultManager.
 */
@Dao
interface ServerProfileDao {

    /**
     * Наблюдает за всеми профилями, упорядоченными по времени создания.
     * Flow автоматически обновляется Room при изменении таблицы.
     */
    @Query("SELECT * FROM server_profiles ORDER BY created_at ASC, id ASC")
    fun observeAll(): Flow<List<ServerProfileEntity>>

    /** Возвращает профиль по id или null, если запись не найдена. */
    @Query("SELECT * FROM server_profiles WHERE id = :id")
    suspend fun getById(id: Long): ServerProfileEntity?

    /**
     * Вставляет новый профиль и возвращает сгенерированный id.
     * ABORT защищает от случайного перезаписывания существующей записи.
     */
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insert(entity: ServerProfileEntity): Long

    /**
     * Обновляет метаданные существующего профиля.
     * Возвращает количество изменённых строк (0 — профиль не найден).
     */
    @Update
    suspend fun update(entity: ServerProfileEntity): Int

    /**
     * Помечает профиль как проверенный (is_locked = 1) после первого успешного SSH-коннекта.
     * Возвращает количество изменённых строк (0 — профиль не найден).
     */
    @Query("UPDATE server_profiles SET is_locked = 1 WHERE id = :id")
    suspend fun markLocked(id: Long): Int

    /** Удаляет профиль по id; возвращает количество удалённых строк. */
    @Query("DELETE FROM server_profiles WHERE id = :id")
    suspend fun deleteById(id: Long): Int
}
