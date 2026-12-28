package com.proxyssh.data.crypto

import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Чистый слой шифрования AES-256-GCM с версионированным бинарным конвертом.
 *
 * Формат конверта: [version: 1 байт][ivLength: 1 байт][IV][ciphertext + GCM tag].
 * Версия в начале позволяет в будущем добавить другие алгоритмы/форматы
 * без потери совместимости. Ключ передаётся извне (в Android — из Keystore),
 * что делает класс тестируемым на обычной JVM и независимым от платформы.
 */
internal class AesGcmVaultCipher {

    /** Шифрует [plaintext] и возвращает бинарный конверт. [aad] привязывает шифртекст к контексту. */
    fun encrypt(plaintext: String, key: SecretKey, aad: ByteArray): ByteArray {
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            // При ENCRYPT_MODE JCA сам генерирует случайный IV заданной длины.
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(aad)
            val iv = cipher.iv
            // Длина IV пишется в один байт, поэтому проверяем ограничение формата.
            if (iv.isEmpty() || iv.size > MAX_IV_LENGTH) {
                throw SecretVaultException("Недопустимая длина IV")
            }
            val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
            ByteArray(2 + iv.size + ciphertext.size).apply {
                this[0] = ENVELOPE_VERSION
                this[1] = iv.size.toByte()
                System.arraycopy(iv, 0, this, 2, iv.size)
                System.arraycopy(ciphertext, 0, this, 2 + iv.size, ciphertext.size)
            }
        } catch (e: GeneralSecurityException) {
            // Не включаем исходный текст/секрет в сообщение об ошибке.
            throw SecretVaultException("Не удалось зашифровать секрет", e)
        }
    }

    /** Расшифровывает конверт и возвращает исходную строку. */
    fun decrypt(envelope: ByteArray, key: SecretKey, aad: ByteArray): String {
        // Минимум: версия + длина IV + IV + GCM tag (16 байт).
        if (envelope.size < 2 + MIN_IV_LENGTH + GCM_TAG_BYTES) {
            throw SecretVaultException("Повреждённый формат секрета")
        }
        val version = envelope[0].toInt() and 0xFF
        if (version != ENVELOPE_VERSION.toInt() and 0xFF) {
            throw SecretVaultException("Неподдерживаемая версия формата секрета: $version")
        }
        val ivLength = envelope[1].toInt() and 0xFF
        if (ivLength < MIN_IV_LENGTH || ivLength > MAX_IV_LENGTH ||
            envelope.size < 2 + ivLength + GCM_TAG_BYTES
        ) {
            throw SecretVaultException("Повреждённый формат секрета")
        }
        val iv = envelope.copyOfRange(2, 2 + ivLength)
        val ciphertext = envelope.copyOfRange(2 + ivLength, envelope.size)
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad)
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        } catch (e: GeneralSecurityException) {
            // Сюда попадают неверный ключ, подмена AAD/шифртекста или повреждение данных.
            throw SecretVaultException("Не удалось расшифровать секрет", e)
        }
    }

    companion object {
        // Версия формата конверта: инкрементируется при смене схемы шифрования.
        private const val ENVELOPE_VERSION: Byte = 1
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        // 128-битный тег аутентификации GCM.
        private const val GCM_TAG_BITS = 128
        private const val GCM_TAG_BYTES = GCM_TAG_BITS / 8
        private const val MIN_IV_LENGTH = 12
        private const val MAX_IV_LENGTH = 16
    }
}
