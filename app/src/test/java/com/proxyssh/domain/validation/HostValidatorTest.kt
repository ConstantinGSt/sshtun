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
}
