package com.proxyssh.data.crypto

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.security.KeyStore
import java.security.KeyStoreException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Базовая реализация [SecretVaultManager] на Android Keystore + AES-256-GCM.
 *
 * Ключ шифрования создаётся в Android Keystore и не покидает его пределы.
 * В приватные SharedPreferences сохраняется только Base64-конверт
 * (версия + случайный IV + шифртекст с тегом GCM).
 *
 * @param context любой Context приложения; используется applicationContext.
 */
class AndroidKeystoreSecretVaultManager(
    context: Context
) : SecretVaultManager {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val cipher = AesGcmVaultCipher()
    // Сериализует операции доступа к предпочтениям и Keystore внутри процесса.
    private val mutex = Mutex()

    override suspend fun saveSecret(serverId: Long, secret: String) = withContext(Dispatchers.IO) {
        require(serverId > 0L) { "serverId должен быть > 0" }
        require(secret.isNotEmpty()) { "Секрет не должен быть пустым" }
        mutex.withLock {
            val key = getOrCreateKey()
            val encrypted = cipher.encrypt(
                plaintext = secret,
                key = key,
                aad = associatedData(serverId)
            )
            val encoded = Base64.encodeToString(encrypted, Base64.NO_WRAP)
            // commit() синхронно фиксирует запись на диск, в отличие от apply().
            val saved = prefs.edit().putString(prefKey(serverId), encoded).commit()
            if (!saved) {
                throw SecretVaultException("Не удалось сохранить секрет")
            }
        }
    }

    override suspend fun getSecret(serverId: Long): String? = withContext(Dispatchers.IO) {
        require(serverId > 0L) { "serverId должен быть > 0" }
        mutex.withLock {
            val encoded = prefs.getString(prefKey(serverId), null) ?: return@withLock null
            val encrypted = try {
                Base64.decode(encoded, Base64.NO_WRAP)
            } catch (e: IllegalArgumentException) {
                // Повреждённая Base64-строка — удаляем запись, чтобы не блокировать профиль.
                prefs.edit().remove(prefKey(serverId)).commit()
                return@withLock null
            }
            // Ключ получаем до расшифровки: если Keystore временно недоступен,
            // запись нельзя удалять, иначе секрет будет потерян безвозвратно.
            val key = getOrCreateKey()
            try {
                cipher.decrypt(
                    envelope = encrypted,
                    key = key,
                    aad = associatedData(serverId)
                )
            } catch (e: SecretVaultException) {
                // Ключ инвалидирован или запись повреждена: очищаем, но не логируем секрет.
                prefs.edit().remove(prefKey(serverId)).commit()
                null
            }
        }
    }

    override suspend fun deleteSecret(serverId: Long) = withContext(Dispatchers.IO) {
        require(serverId > 0L) { "serverId должен быть > 0" }
        mutex.withLock {
            val removed = prefs.edit().remove(prefKey(serverId)).commit()
            if (!removed) {
                throw SecretVaultException("Не удалось удалить секрет")
            }
        }
    }

    /** Загружает существующий AES-ключ из Keystore или создаёт новый 256-битный ключ. */
    private fun getOrCreateKey(): SecretKey {
        try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
            if (existing != null) return existing.secretKey

            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(KEY_SIZE_BITS)
                // Не требуем разблокировку экрана/биометрию: ключ нужен фоновому VpnService.
                .setUserAuthenticationRequired(false)
                // Разрешаем случайный IV, генерируемый Cipher на каждое шифрование.
                .setRandomizedEncryptionRequired(true)
                .build()
            generator.init(spec)
            return generator.generateKey()
        } catch (e: KeyStoreException) {
            throw SecretVaultException("Ошибка доступа к Android Keystore", e)
        } catch (e: java.security.GeneralSecurityException) {
            throw SecretVaultException("Не удалось создать ключ шифрования", e)
        } catch (e: java.io.IOException) {
            // load(null) для AndroidKeyStore может формально бросить IOException.
            throw SecretVaultException("Не удалось загрузить Android Keystore", e)
        }
    }

    /** AAD привязывает шифртекст к конкретному серверу: его нельзя переставить между профилями. */
    private fun associatedData(serverId: Long): ByteArray =
        "$AAD_PREFIX$serverId".toByteArray(Charsets.UTF_8)

    private fun prefKey(serverId: Long): String = "${KEY_PREFIX}${serverId}"

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "proxyssh_secret_vault_aes256"
        const val KEY_SIZE_BITS = 256
        const val PREFS_NAME = "proxyssh_secret_vault"
        const val KEY_PREFIX = "secret_"
        const val AAD_PREFIX = "proxyssh:vault:v1:server:"
    }
}
