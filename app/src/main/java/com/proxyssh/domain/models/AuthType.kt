package com.proxyssh.domain.models

/**
 * Тип аутентификации SSH-профиля.
 * В БД сохраняется именем константы, чтобы порядок значений enum не влиял на данные.
 */
enum class AuthType {
    /** Авторизация по паролю. */
    PASSWORD,

    /** Авторизация по приватному SSH-ключу (опционально с passphrase). */
    KEY
}
