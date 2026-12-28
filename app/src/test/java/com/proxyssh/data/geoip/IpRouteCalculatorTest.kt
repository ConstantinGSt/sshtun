package com.proxyssh.data.geoip

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

/**
 * Unit-тесты для алгоритма вычитания CIDR-подсетей (IpRouteCalculator).
 * Task 6.1: российские/иранские IP не должны попадать в список разрешённых маршрутов (TUN-роуты).
 */
class IpRouteCalculatorTest {

    // RU-подстрока и её сэмпл; IR-подстрока и её сэмпл; контрольный IPv4 (RFC 5737).
    private val ruCidr = "10.0.0.0/8"
    private val irCidr = "192.168.0.0/16"
    private val ruSample = "10.0.0.1"
    private val irSample = "192.168.1.1"
    private val controlIp = "192.0.2.1"

    @Test
    fun subtractsRuAndIrIpv4Subnets() {
        val excluded = listOf(parse(ruCidr), parse(irCidr))
        val routes = IpRouteCalculator.subtractFromUniverse(32, excluded)

        // Сэмплы RU/IR не попадают ни в один разрешённый маршрут.
        assertFalse(routes.any { prefixContainsIp(it, ruSample) })
        assertFalse(routes.any { prefixContainsIp(it, irSample) })
        // Контрольный адрес покрыт ровно одним разрешённым маршрутом.
        assertEquals(1, routes.count { prefixContainsIp(it, controlIp) })
        // Совокупность "исключено + разрешено" покрывает всю вселенную 0.0.0.0/0.
        val total = totalSize(routes) + totalSize(excluded)
        assertEquals(BigInteger.ONE.shiftLeft(32), total)
    }

    @Test
    fun subtractsIpv6Exclusion() {
        val excluded = listOf(parse("2001:db8::/32"))
        val routes = IpRouteCalculator.subtractFromUniverse(128, excluded)

        val ruSample = "2001:db8::1"
        val control = "2001:db9::1"
        assertFalse(routes.any { prefixContainsIp(it, ruSample) })
        assertTrue(routes.any { prefixContainsIp(it, control) })
        val total = totalSize(routes) + totalSize(excluded)
        assertEquals(BigInteger.ONE.shiftLeft(128), total)
    }

    @Test
    fun resultHasNoMergeableAdjacentPrefixes() {
        val excluded = listOf(parse(ruCidr))
        val routes = IpRouteCalculator.subtractFromUniverse(32, excluded)
        for (index in 0 until routes.size - 1) {
            val previous = routes[index]
            val next = routes[index + 1]
            // Маршруты отсортированы по возрастанию и не пересекаются.
            assertTrue(
                "Маршруты должны идти по возрастанию без пересечений",
                next.addressAsBigInteger() > rangeOf(previous).second
            )
            // Соседние маршруты не должны слиться в один CIDR.
            assertFalse(
                "Соседние маршруты ${previous.toCidrString()} и ${next.toCidrString()} можно объединить в один CIDR",
                canMergeIntoSingleCidr(previous, next)
            )
        }
    }

    @Test
    fun emptyExclusionsKeepSingleUniversePrefix() {
        val routes = IpRouteCalculator.subtractFromUniverse(32, emptyList())
        assertEquals(listOf("0.0.0.0/0"), routes.map { it.toCidrString() })
    }

    // --- Вспомогательные функции ---

    private fun parse(cidr: String): IpPrefix = IpPrefix.parse(cidr)!!

    private fun prefixSize(prefix: IpPrefix): BigInteger =
        BigInteger.ONE.shiftLeft(prefix.bitCount - prefix.prefixLength)

    private fun rangeOf(prefix: IpPrefix): Pair<BigInteger, BigInteger> {
        val start = prefix.addressAsBigInteger()
        val end = start.add(prefixSize(prefix)).subtract(BigInteger.ONE)
        return Pair(start, end)
    }

    private fun prefixContainsIp(prefix: IpPrefix, ip: String): Boolean {
        val bytes = IpAddressCodec.parse(ip) ?: return false
        val address = BigInteger(1, bytes)
        val (start, end) = rangeOf(prefix)
        return address >= start && address <= end
    }

    private fun totalSize(prefixes: List<IpPrefix>): BigInteger =
        prefixes.fold(BigInteger.ZERO) { acc, prefix -> acc.add(prefixSize(prefix)) }

    // Два соседних блока можно объединить в один CIDR, только если они образуют
    // непрерывный интервал, суммарный размер которого — степень двойки,
    // а начало первого блока выровнено относительно этой суммы.
    private fun canMergeIntoSingleCidr(first: IpPrefix, second: IpPrefix): Boolean {
        val sizeFirst = prefixSize(first)
        val startFirst = first.addressAsBigInteger()
        val startSecond = second.addressAsBigInteger()
        if (startSecond != startFirst.add(sizeFirst)) return false
        val totalSize = sizeFirst.add(prefixSize(second))
        if ((totalSize and (totalSize - BigInteger.ONE)) != BigInteger.ZERO) return false
        return startFirst.mod(totalSize) == BigInteger.ZERO
    }
}
