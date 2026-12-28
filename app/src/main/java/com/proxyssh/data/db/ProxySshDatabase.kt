package com.proxyssh.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import com.proxyssh.data.db.dao.ServerProfileDao
import com.proxyssh.data.db.entity.ServerProfileEntity

/**
 * Локальная Room-база приложения.
 * Хранит только метаданные профилей; секреты шифруются отдельно в SecretVaultManager.
 */
@Database(
    entities = [ServerProfileEntity::class],
    version = 1,
    // Схемы на этапе MVP не экспортируем; при появлении миграций включим schemaLocation.
    exportSchema = false
)
abstract class ProxySshDatabase : RoomDatabase() {

    /** DAO метаданных серверных профилей. */
    abstract fun serverProfileDao(): ServerProfileDao

    companion object {
        private const val DATABASE_NAME = "proxyssh.db"

        // Двойная проверка (Double-Checked Locking) для потокобезопасного singleton.
        @Volatile
        private var instance: ProxySshDatabase? = null

        /**
         * Возвращает единый экземпляр базы данных на процесс.
         * Использует applicationContext, чтобы не удерживать Activity.
         */
        fun getInstance(context: Context): ProxySshDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    ProxySshDatabase::class.java,
                    DATABASE_NAME
                ).build().also { instance = it }
            }
        }
    }
}
