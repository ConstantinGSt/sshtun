package com.proxyssh.service.ssh

import com.jcraft.jsch.JSch
import com.jcraft.jsch.KeyPair
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * Task 13.3: проверяем загрузку реального ключа формата
 * `-----BEGIN OPENSSH PRIVATE KEY-----` (ED25519) через KeyPair.load
 * и вычисляем/выводим его SHA256 fingerprint.
 *
 * Приватный ключ генерируется случайно прямо в тесте (без хардкода секретов).
 */
class Ed25519KeyLoadingTest {

    @Test
    fun loadsOpenSshEd25519KeyAndPrintsSha256Fingerprint() {
        // Генерируем эфемерную пару Ed25519 через BouncyCastle: ключ не хранится в репозитории.
        val privateParams = Ed25519PrivateKeyParameters(SecureRandom())
        val publicParams = privateParams.generatePublicKey()
        val seed = privateParams.encoded          // 32-байтный приватный seed
        val publicKey = publicParams.encoded      // 32-байтный публичный ключ
        // Публичный blob в формате SSH: string "ssh-ed25519" + string <32 байта ключа>.
        val expectedPublicBlob = sshString("ssh-ed25519".toByteArray(Charsets.US_ASCII)) +
            sshString(publicKey)

        val pem = buildOpenSshPrivateKeyPem(expectedPublicBlob, publicKey, seed)
        assertTrue(
            "Ключ должен иметь заголовок OPENSSH PRIVATE KEY",
            pem.startsWith("-----BEGIN OPENSSH PRIVATE KEY-----")
        )

        // Регистрируем BouncyCastle как в продакшн-коде (Android < 13 не имеет EdDSA в JCA).
        SshTunnelManager.ensureBouncyCastleProviderRegistered()

        val keyPair = SshTunnelManager().loadPrivateKey(
            jsch = JSch(),
            keyBytes = pem.toByteArray(Charsets.UTF_8),
            passphraseBytes = null
        )
        try {
            // Проверяем, что JSch корректно распознал ED25519 и публичный ключ.
            assertEquals(KeyPair.ED25519, keyPair.keyType)
            assertEquals("ssh-ed25519", keyPair.keyTypeString)
            assertFalse(keyPair.isEncrypted)
            assertArrayEquals(expectedPublicBlob, keyPair.publicKeyBlob)

            // SHA256 fingerprint в стиле OpenSSH: base64(SHA-256(publicKeyBlob)) без padding.
            val digest = MessageDigest.getInstance("SHA-256").digest(keyPair.publicKeyBlob)
            val fingerprint = "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest)
            println("ED25519 SHA256 fingerprint: $fingerprint")

            assertTrue(
                "Отпечаток должен быть непустым SHA256 в base64 (43 символа без padding)",
                Regex("^SHA256:[A-Za-z0-9+/]{43}$").matches(fingerprint)
            )
        } finally {
            keyPair.dispose()
            // Очищаем сгенерированный приватный seed в памяти после проверки.
            seed.fill(0)
            publicKey.fill(0)
        }
    }

    /**
     * Собирает незашифрованный приватный ключ в формате OpenSSH (`openssh-key-v1`)
     * из seed и публичного ключа Ed25519 — тот же формат, что генерирует `ssh-keygen`.
     */
    private fun buildOpenSshPrivateKeyPem(
        publicKeyBlob: ByteArray,
        publicKey: ByteArray,
        seed: ByteArray
    ): String {
        // Внутренняя секция: два одинаковых checkint, затем поля ключа и padding до 8 байт.
        val privateSection = ByteArrayOutputStream().also { bytes ->
            DataOutputStream(bytes).use { out ->
                val checkInt = 0x6f70656e
                out.writeInt(checkInt)
                out.writeInt(checkInt)
                writeSshString(out, "ssh-ed25519".toByteArray(Charsets.US_ASCII))
                writeSshString(out, publicKey)
                // Приватная часть Ed25519 = seed (32) || public key (32).
                writeSshString(out, seed + publicKey)
                writeSshString(out, "proxyssh-test-key".toByteArray(Charsets.US_ASCII))
                var pad = 1
                while (bytes.size() % 8 != 0) {
                    bytes.write(pad++)
                }
            }
        }.toByteArray()

        val body = ByteArrayOutputStream().also { bytes ->
            DataOutputStream(bytes).use { out ->
                // Магический заголовок формата openssh-key-v1 (с нулем на конце).
                out.write("openssh-key-v1\u0000".toByteArray(Charsets.US_ASCII))
                writeSshString(out, "none".toByteArray(Charsets.US_ASCII)) // ciphername
                writeSshString(out, "none".toByteArray(Charsets.US_ASCII)) // kdfname
                writeSshString(out, ByteArray(0))                           // kdfoptions
                out.writeInt(1)                                            // число ключей
                writeSshString(out, publicKeyBlob)
                writeSshString(out, privateSection)
            }
        }.toByteArray()

        // Кодируем в PEM с переносами строк по 70 символов, как ssh-keygen.
        val base64 = Base64.getMimeEncoder(70, "\n".toByteArray(Charsets.US_ASCII))
            .encodeToString(body)
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n$base64\n-----END OPENSSH PRIVATE KEY-----\n"
    }

    /** Кодирует байты как SSH string: uint32 длина (big-endian) + данные. */
    private fun sshString(data: ByteArray): ByteArray =
        ByteArrayOutputStream().also { bytes ->
            DataOutputStream(bytes).use { out -> writeSshString(out, data) }
        }.toByteArray()

    private fun writeSshString(out: DataOutputStream, data: ByteArray) {
        out.writeInt(data.size)
        out.write(data)
    }
}
