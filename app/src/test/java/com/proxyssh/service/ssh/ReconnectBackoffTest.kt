package com.proxyssh.service.ssh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ReconnectBackoffTest {

    @Test
    fun growsExponentiallyAndCapsAtMax() {
        val backoff = ReconnectBackoff(initialDelayMs = 1_000L, maxDelayMs = 10_000L)

        assertEquals(1_000L, backoff.nextDelayMillis())
        assertEquals(2_000L, backoff.nextDelayMillis())
        assertEquals(4_000L, backoff.nextDelayMillis())
        assertEquals(8_000L, backoff.nextDelayMillis())
        // Потолок не превышается.
        assertEquals(10_000L, backoff.nextDelayMillis())
        assertEquals(10_000L, backoff.nextDelayMillis())
    }

    @Test
    fun resetReturnsToInitialDelay() {
        val backoff = ReconnectBackoff(initialDelayMs = 1_000L, maxDelayMs = 30_000L)
        backoff.nextDelayMillis()
        backoff.nextDelayMillis()
        backoff.nextDelayMillis()

        backoff.reset()

        assertEquals(1_000L, backoff.nextDelayMillis())
    }

    @Test
    fun defaultSequenceStartsWithOneTwoFourSeconds() {
        val backoff = ReconnectBackoff()

        assertEquals(1_000L, backoff.nextDelayMillis())
        assertEquals(2_000L, backoff.nextDelayMillis())
        assertEquals(4_000L, backoff.nextDelayMillis())
    }

    @Test
    fun rejectsInvalidConstructorArguments() {
        assertThrows(IllegalArgumentException::class.java) {
            ReconnectBackoff(initialDelayMs = 0L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ReconnectBackoff(initialDelayMs = 2_000L, maxDelayMs = 1_000L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ReconnectBackoff(multiplier = 1)
        }
    }
}
