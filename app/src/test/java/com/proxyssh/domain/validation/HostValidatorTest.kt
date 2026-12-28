package com.proxyssh.domain.validation

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HostValidatorTest {

    @Test
    fun acceptsValidIpv4AndDomainAndIpv6() {
        assertTrue(HostValidator.isValidHost("192.168.1.1"))
        assertTrue(HostValidator.isValidHost("0.0.0.0"))
        assertTrue(HostValidator.isValidHost("example.com"))
        assertTrue(HostValidator.isValidHost("sub.example-1.org"))
        assertTrue(HostValidator.isValidHost("2001:db8::1"))
        assertTrue(HostValidator.isValidHost("::1"))
        assertTrue(HostValidator.isValidHost("::ffff:192.168.1.1"))
    }

    @Test
    fun rejectsInvalidHosts() {
        assertFalse(HostValidator.isValidHost(""))
        assertFalse(HostValidator.isValidHost("256.1.1.1"))
        assertFalse(HostValidator.isValidHost("01.2.3.4"))
        assertFalse(HostValidator.isValidHost("1.2.3"))
        assertFalse(HostValidator.isValidHost("999.999.999.999"))
        assertFalse(HostValidator.isValidHost("bad_host.com"))
        assertFalse(HostValidator.isValidHost("-bad.example.com"))
        assertFalse(HostValidator.isValidHost("example..com"))
        assertFalse(HostValidator.isValidHost("1:2:3:4:5:6:7:8:9"))
        assertFalse(HostValidator.isValidHost("2001::db8::1"))
        assertFalse(HostValidator.isValidHost("fe80::1%eth0"))
    }

    @Test
    fun parsesPortInValidRange() {
        assertEquals(1, HostValidator.parsePort("1"))
        assertEquals(65535, HostValidator.parsePort("65535"))
        assertNull(HostValidator.parsePort("0"))
        assertNull(HostValidator.parsePort("65536"))
        assertNull(HostValidator.parsePort("22a"))
        assertNull(HostValidator.parsePort(""))
    }

    // Task 6.1: отдельные тесты валидатора IPv4 (строгий 4-значный десятичный формат).
    @Test
    fun isValidIpv4AcceptsOnlyStrictFourOctetDecimal() {
        assertTrue(HostValidator.isValidIpv4("192.168.1.1"))
        assertTrue(HostValidator.isValidIpv4("0.0.0.0"))
        assertTrue(HostValidator.isValidIpv4("255.255.255.255"))
        assertFalse(HostValidator.isValidIpv4(""))
        assertFalse(HostValidator.isValidIpv4("1.2.3"))
        assertFalse(HostValidator.isValidIpv4("1.2.3.4.5"))
        assertFalse(HostValidator.isValidIpv4("256.1.1.1"))
        assertFalse(HostValidator.isValidIpv4("1.2.3.256"))
        assertFalse(HostValidator.isValidIpv4("01.2.3.4"))
        assertFalse(HostValidator.isValidIpv4("1.2.3.-4"))
        assertFalse(HostValidator.isValidIpv4("a.b.c.d"))
        assertFalse(HostValidator.isValidIpv4("1..2.3"))
        assertFalse(HostValidator.isValidIpv4("1.2.3.4."))
    }

    // Task 6.1: IPv6 — либо строго 8 групп, либо однообразное сокращение "::".
    @Test
    fun isValidIpv6AcceptsStrictOrCompressedForms() {
        assertTrue(HostValidator.isValidIpv6("::"))
        assertTrue(HostValidator.isValidIpv6("::1"))
        assertTrue(HostValidator.isValidIpv6("1::"))
        assertTrue(HostValidator.isValidIpv6("2001:db8::1"))
        assertTrue(HostValidator.isValidIpv6("1:2:3:4:5:6:7:8"))
        assertTrue(HostValidator.isValidIpv6("1:2:3:4:5:6:1.2.3.4"))
        assertTrue(HostValidator.isValidIpv6("::ffff:192.168.1.1"))
        assertFalse(HostValidator.isValidIpv6(""))
        assertFalse(HostValidator.isValidIpv6("1:2:3:4:5:6:7"))
        assertFalse(HostValidator.isValidIpv6("1:2:3:4:5:6:7:8:9"))
        assertFalse(HostValidator.isValidIpv6("1:2:3:4:5:6:7:1.2.3.4"))
        assertFalse(HostValidator.isValidIpv6("1::2::3"))
        assertFalse(HostValidator.isValidIpv6("12345::"))
        assertFalse(HostValidator.isValidIpv6(":::"))
        assertFalse(HostValidator.isValidIpv6("fe80::1%eth0"))
    }

    // Task 6.1: домен — ASCII, минимум два label, TLD содержит буквы.
    @Test
    fun isValidDomainAcceptsAsciiTwoOrMoreLabels() {
        assertTrue(HostValidator.isValidDomain("example.com"))
        assertTrue(HostValidator.isValidDomain("sub.example-1.org"))
        assertFalse(HostValidator.isValidDomain(""))
        assertFalse(HostValidator.isValidDomain("example"))
        assertFalse(HostValidator.isValidDomain("a.b.c"))
        assertFalse(HostValidator.isValidDomain("example."))
        assertFalse(HostValidator.isValidDomain(".example"))
        assertFalse(HostValidator.isValidDomain("example..com"))
        assertFalse(HostValidator.isValidDomain("-a.com"))
        assertFalse(HostValidator.isValidDomain("a-.com"))
        assertFalse(HostValidator.isValidDomain("exa_mple.com"))
        assertFalse(HostValidator.isValidDomain("999.999.999.999"))
        assertFalse(HostValidator.isValidDomain("example.c"))
        assertFalse(HostValidator.isValidDomain("example.123"))
    }
}
