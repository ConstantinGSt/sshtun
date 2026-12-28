package com.proxyssh.data.db.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey
import androidx.room.TypeConverter
import androidx.room.TypeConverters
import com.proxyssh.domain.models.AuthType
import com.proxyssh.domain.models.ServerProfile

/**
 * Room-сущность серверного профиля.
 * Хранит только метаданные: секреты (пароль/ключ) живут в SecretVaultManager.
 */
@Entity(tableName = "server_profiles")
// Конвертер привязан прямо к сущности, чтобы не зависеть от регистрации в будущем @Database.
@TypeConverters(ServerProfileEntity.AuthTypeConverter::class)
data class ServerProfileEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,

    val name: String,

    val host: String,

    val port: Int,

    val username: String,

    @ColumnInfo(name = "auth_type")
    val authType: AuthType,

    @ColumnInfo(name = "is_locked")
    val isLocked: Boolean = false,

    @ColumnInfo(name = "created_at")
    val createdAt: Long
) {
    /** Двусторонний конвертер enum <-> String для Room. */
    class AuthTypeConverter {
        @TypeConverter
        fun fromAuthType(value: AuthType): String = value.name

        @TypeConverter
        fun toAuthType(value: String): AuthType = AuthType.valueOf(value)
    }
}

/** Маппинг Room-сущности в доменную модель. */
fun ServerProfileEntity.toDomain(): ServerProfile = ServerProfile(
    id = id,
    name = name,
    host = host,
    port = port,
    username = username,
    authType = authType,
    isLocked = isLocked,
    createdAt = createdAt
)

/** Маппинг доменной модели в Room-сущность (id = 0 означает новую запись). */
fun ServerProfile.toEntity(): ServerProfileEntity = ServerProfileEntity(
    id = id,
    name = name,
    host = host,
    port = port,
    username = username,
    authType = authType,
    isLocked = isLocked,
    createdAt = createdAt
)
