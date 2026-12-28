package com.proxyssh.service.ssh

/**
 * Экспоненциальная задержка переподключения: 1с, 2с, 4с, 8с... с потолком [maxDelayMs].
 * Потокобезопасен: используется из корутин reconnect/health-check на IO-диспетчере.
 *
 * @param initialDelayMs первая задержка после неудачной попытки.
 * @param maxDelayMs максимальная задержка (потолок backoff).
 * @param multiplier множитель роста задержки (по умолчанию 2).
 */
class ReconnectBackoff(
    private val initialDelayMs: Long = DEFAULT_INITIAL_DELAY_MS,
    private val maxDelayMs: Long = DEFAULT_MAX_DELAY_MS,
    private val multiplier: Int = DEFAULT_MULTIPLIER
) {
    init {
        require(initialDelayMs > 0L) { "Начальная задержка должна быть положительной" }
        require(maxDelayMs >= initialDelayMs) { "Максимальная задержка не меньше начальной" }
        require(multiplier >= 2) { "Множитель backoff должен быть не меньше 2" }
    }

    private val lock = Any()
    private var currentDelayMs = initialDelayMs

    /** Возвращает текущую задержку и увеличивает её для следующей неудачной попытки. */
    fun nextDelayMillis(): Long = synchronized(lock) {
        val delay = currentDelayMs
        // Защита от переполнения Long при больших значениях maxDelayMs.
        currentDelayMs = if (currentDelayMs > maxDelayMs / multiplier) {
            maxDelayMs
        } else {
            (currentDelayMs * multiplier).coerceAtMost(maxDelayMs)
        }
        delay
    }

    /** Сбрасывает backoff к начальному значению (после успешного подключения или смены сети). */
    fun reset() {
        synchronized(lock) {
            currentDelayMs = initialDelayMs
        }
    }

    companion object {
        const val DEFAULT_INITIAL_DELAY_MS = 1_000L
        const val DEFAULT_MAX_DELAY_MS = 30_000L
        const val DEFAULT_MULTIPLIER = 2
    }
}
