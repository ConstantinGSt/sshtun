package com.proxyssh.data.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Test
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * JVM-тесты чистого AES-GCM-слоя (без Android Keystore):
 * проверяют шифрование/расшифровку, случайность IV и защиту от подмены данных.
 */
class AesGcmVaultCipherTest {

    private val cipher = AesGcmVaultCipher()

    private fun testKey(): SecretKey =
        KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test
    fun encryptAndDecryptRoundTrip() {
        val key = testKey()
        val aad = "aad:1".toByteArray()
        val secret = "test-password-\u043f\u0440\u0438\u043c\u0435\u0440"

        val envelope = cipher.encrypt(secret, key, aad)
        val decrypted = cipher.decrypt(envelope, key, aad)

        assertEquals(secret, decrypted)
        // Открытый текст не должен присутствовать в конверте как есть.
        assertFalse(String(envelope, Charsets.ISO_8859_1).contains(secret))
    }

    @Test
    fun encryptionUsesFreshRandomIv() {
        val key = testKey()
        val aad = "aad:2".toByteArray()

        val first = cipher.encrypt("same-secret", key, aad)
        val second = cipher.encrypt("same-secret", key, aad)

        // Из-за случайного IV шифртексты одинаковых данных различаются.
        assertNotEquals(first.toList(), second.toList())
    }

    @Test(expected = SecretVaultException::class)
    fun decryptFailsWithWrongAad() {
        val key = testKey()
        val envelope = cipher.encrypt("secret", key, "aad:1".toByteArray())
        // Подмена AAD (например, перенос секрета на другой serverId) должна ломать расшифровку.
        cipher.decrypt(envelope, key, "aad:2".toByteArray())
    }

    @Test(expected = SecretVaultException::class)
    fun decryptFailsWithTamperedCiphertext() {
        val key = testKey()
        val aad = "aad:3".toByteArray()
        val envelope = cipher.encrypt("secret", key, aad)
        // Портим последний байт тега GCM.
        envelope[envelope.lastIndex] = (envelope[envelope.lastIndex].toInt() xor 0x01).toByte()
        cipher.decrypt(envelope, key, aad)
    }

    @Test(expected = SecretVaultException::class)
    fun decryptFailsWithUnknownVersion() {
        val key = testKey()
        val envelope = cipher.encrypt("secret", key, ByteArray(0))
        envelope[0] = 99
        cipher.decrypt(envelope, key, ByteArray(0))
    }
}
