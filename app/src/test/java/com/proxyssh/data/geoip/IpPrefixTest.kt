package com.proxyssh.data.geoip

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class IpPrefixTest {

    @Test
    fun parsesAndNormalizesIpv4Cidr() {
        val prefix = IpPrefix.parse(" 10.1.2.3/8 ")!!

        assertFalse(prefix.isIpv6)
        assertEquals(32, prefix.bitCount)
        assertEquals(8, prefix.prefixLength)
        assertEquals("10.0.0.0", prefix.addressString)
        assertEquals("10.0.0.0/8", prefix.toCidrString())
        assertEquals(IpPrefix.parse("10.0.0.0/8"), prefix)
        assertEquals(IpPrefix.parse("10.0.0.0/8")!!.hashCode(), prefix.hashCode())
    }

    @Test
    fun parsesAndFormatsIpv6Cidr() {
        val prefix = IpPrefix.parse("2001:0DB8:0000:0000:0000:0000:0000:0000/32")!!

        assertTrue(prefix.isIpv6)
        assertEquals(128, prefix.bitCount)
        assertEquals("2001:db8::/32", prefix.toCidrString())

        assertEquals("::/0", IpPrefix.parse("::/0")!!.toCidrString())
        assertEquals("::1/128", IpPrefix.parse("0:0:0:0:0:0:0:1/128")!!.toCidrString())
        assertEquals("2001:db8::1/128", IpPrefix.parse("2001:db8::1/128")!!.toCidrString())
        assertEquals("::ffff:c000:280/128", IpPrefix.parse("::ffff:192.0.2.128/128")!!.toCidrString())
        // При равной длине серий нулей сжимается первая (RFC 5952).
        assertEquals(
            "2001:db8::1:0:0:1/128",
            IpPrefix.parse("2001:db8:0:0:1:0:0:1/128")!!.toCidrString()
        )
    }

    @Test
    fun rejectsMalformedCidrStrings() {
        val invalid = listOf(
            "",
            "10.0.0.0",
            "10.0.0.0/",
            "/8",
            "10.0.0.0/33",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0.0/8/8",
            "256.0.0.0/8",
            "01.2.3.4/8",
            "example.com/24",
            "2001:db8::/129",
            "2001::db8::/32",
            "fe80::1%eth0/64",
            "::ffff:192.0.2.128/129"
        )
        invalid.forEach { value ->
            assertNull("Должен быть отклонён CIDR: $value", IpPrefix.parse(value))
        }
    }

    @Test
    fun ofValidatesAddressLengthAndPrefixLength() {
        assertThrows(IllegalArgumentException::class.java) {
            IpPrefix.of(ByteArray(5), 8)
        }
        assertThrows(IllegalArgumentException::class.java) {
            IpPrefix.of(ByteArray(4), 33)
        }
        val zeroPrefix = IpPrefix.of(byteArrayOf(1, 2, 3, 4), 0)
        assertEquals("0.0.0.0/0", zeroPrefix.toCidrString())
    }
}
