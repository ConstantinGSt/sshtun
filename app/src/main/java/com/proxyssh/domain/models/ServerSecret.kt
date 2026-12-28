package com.proxyssh.domain.models

import java.util.Base64

/**
 * Структурированный секрет сервера, сериализуемый в одну строку для SecretVaultManager.
 *
 * Формат версионирован префиксом "v1":
 *  - пароль:       v1.p.<base64url(password)>
 *  - приватный ключ: v1.k.<base64url(key)>.<base64url(passphrase)>
 *
 * Base64url без выравнивания выбран, чтобы passphrase с любыми символами
 * (включая переводы строк и разделители) не ломала разбор.
 */
sealed interface ServerSecret {
    /** Сериализует секрет в строку для шифрованного хранилища. */
    fun encode(): String

    /** Пароль SSH. */
    data class Password(val password: String) : ServerSecret {
        override fun encode(): String = "$PREFIX.p.${b64Encode(password)}"
    }

    /** Приватный SSH-ключ с опциональной passphrase. */
    data class PrivateKey(
        val privateKey: String,
        val passphrase: String? = null
    ) : ServerSecret {
        override fun encode(): String {
            val key = b64Encode(privateKey)
            val pass = b64Encode(passphrase.orEmpty())
            return "$PREFIX.k.$key.$pass"
        }
    }

    companion object {
        private const val PREFIX = "v1"

        /**
         * Разбирает сохранённую строку.
         * Строка без известного префикса считается «сырым» паролем
         * для обратной совместимости с простым форматом хранения.
         */
        fun decode(raw: String): ServerSecret {
            if (!raw.startsWith("$PREFIX.")) return Password(raw)
            val parts = raw.split('.', limit = 4)
            return when {
                parts.size == 3 && parts[1] == "p" -> {
                    val password = b64Decode(parts[2]) ?: return Password(raw)
                    Password(password)
                }
                parts.size == 4 && parts[1] == "k" -> {
                    val key = b64Decode(parts[2])
                    val pass = b64Decode(parts[3])
                    if (key == null || pass == null) {
                        Password(raw)
                    } else {
                        PrivateKey(privateKey = key, passphrase = pass.ifEmpty { null })
                    }
                }
                else -> Password(raw)
            }
        }

        private fun b64Encode(value: String): String =
            Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.toByteArray(Charsets.UTF_8))

        private fun b64Decode(value: String): String? = try {
            String(Base64.getUrlDecoder().decode(value), Charsets.UTF_8)
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}
