package com.proxyssh.data.geoip

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.math.BigInteger

class GeoIpRouterTest {

    @Test
    fun emptyExclusionsKeepFullIpv4AndIpv6Universe() {
        val router = GeoIpRouter.fromExclusions(emptyList())

        assertEquals(
            listOf("0.0.0.0/0"),
            router.allowedRoutes.ipv4Routes.map { it.toCidrString() }
        )
        assertEquals(
            listOf("::/0"),
            router.allowedRoutes.ipv6Routes.map { it.toCidrString() }
        )
        assertEquals(2, router.allowedRoutes.totalRouteCount)
        assertFalse(router.isExcluded("10.0.0.1"))
        assertFalse(router.isExcluded("2001:db8::1"))
    }

    @Test
    fun subtractsIpv4SubnetAndMergesOverlappingAndAdjacentExclusions() {
        val exclusions = listOf(
            "10.0.0.0/9",
            "10.128.0.0/9",
            "10.0.0.0/8",
            "11.0.0.0/8"
        ).map { IpPrefix.parse(it)!! }

        val router = GeoIpRouter.fromExclusions(exclusions)

        // Из 0.0.0.0/0 вырезаны 10.0.0.0/8 и 11.0.0.0/8 подряд.
        assertEquals(
            listOf(
                "0.0.0.0/5",
                "8.0.0.0/7",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/2",
                "128.0.0.0/1"
            ),
            router.allowedRoutes.ipv4Routes.map { it.toCidrString() }
        )
        // IPv6-список не затронут IPv4-исключениями.
        assertEquals(
            listOf("::/0"),
            router.allowedRoutes.ipv6Routes.map { it.toCidrString() }
        )

        assertTrue(router.isExcluded("10.0.0.1"))
        assertTrue(router.isExcluded("10.255.255.255"))
        assertTrue(router.isExcluded("11.0.0.1"))
        assertFalse(router.isExcluded("9.255.255.255"))
        assertFalse(router.isExcluded("12.0.0.1"))

        assertCoverage(
            bitCount = 32,
            excluded = exclusions,
            allowed = router.allowedRoutes.ipv4Routes
        )
        router.allowedRoutes.ipv4Routes.forEach { prefix ->
            assertFalse(prefix.toCidrString(), router.isExcluded(prefix.addressString))
        }
    }

    @Test
    fun subtractsIpv6SubnetAndKeepsCoverageExact() {
        val exclusions = listOf(
            "2001:db8::/32",
            "2001:db8::/48"
        ).map { IpPrefix.parse(it)!! }

        val router = GeoIpRouter.fromExclusions(exclusions)
        val v6Routes = router.allowedRoutes.ipv6Routes

        assertTrue(v6Routes.isNotEmpty())
        assertTrue(v6Routes.none { it.prefixLength == 0 })
        assertTrue(router.isExcluded("2001:db8::1"))
        assertTrue(router.isExcluded("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"))
        assertFalse(router.isExcluded("2001:db9::1"))
        assertTrue(v6Routes.none { it.toCidrString() == "2001:db8::/32" })

        assertCoverage(128, exclusions, v6Routes)
        v6Routes.forEach { prefix ->
            assertFalse(prefix.toCidrString(), router.isExcluded(prefix.addressString))
        }
    }

    @Test
    fun rejectsMalformedCidrListAndInvalidIpLookup() {
        val error = assertThrows(GeoIpException::class.java) {
            GeoIpRouter.parseCidrList("# comment\n10.0.0.0/8\nnot-a-cidr")
        }
        assertTrue(error.message!!.contains("строке 3"))

        val router = GeoIpRouter.fromCidrTexts(emptyList())
        assertThrows(IllegalArgumentException::class.java) {
            router.isExcluded("example.com")
        }
    }

    @Test
    fun bundledRuAndIrAssetsAreValidAndNeverRoutedIntoExcludedZones() {
        val assetsDir = findAssetsDir()
        val ruText = File(assetsDir, "ru.cidr").readText()
        val irText = File(assetsDir, "ir.cidr").readText()
        val ruExclusions = GeoIpRouter.parseCidrList(ruText)
        val irExclusions = GeoIpRouter.parseCidrList(irText)

        assertTrue(ruExclusions.any { !it.isIpv6 })
        assertTrue(ruExclusions.any { it.isIpv6 })
        assertTrue(irExclusions.any { !it.isIpv6 })
        assertTrue(irExclusions.any { it.isIpv6 })

        val allExclusions = ruExclusions + irExclusions
        val router = GeoIpRouter.fromCidrTexts(listOf(ruText, irText))

        // Каждый префикс из списков RU/IR обязан определяться как исключённый.
        allExclusions.forEach { prefix ->
            assertTrue("Не исключён префикс: $prefix", router.isExcluded(prefix.addressString))
        }
        // Контрольные публичные адреса вне RU/IR должны оставаться в туннеле.
        assertFalse(router.isExcluded("1.1.1.1"))
        assertFalse(router.isExcluded("8.8.8.8"))
        assertFalse(router.isExcluded("2606:4700:4700::1111"))

        val v4Routes = router.allowedRoutes.ipv4Routes
        val v6Routes = router.allowedRoutes.ipv6Routes
        assertTrue(v4Routes.isNotEmpty())
        assertTrue(v6Routes.isNotEmpty())
        assertTrue(v4Routes.none { it.prefixLength == 0 })
        assertTrue(v6Routes.none { it.prefixLength == 0 })

        // Ни один разрешённый маршрут не начинается в исключённой зоне.
        v4Routes.forEach { prefix ->
            assertFalse(prefix.toCidrString(), router.isExcluded(prefix.addressString))
        }
        v6Routes.forEach { prefix ->
            assertFalse(prefix.toCidrString(), router.isExcluded(prefix.addressString))
        }

        assertCoverage(32, allExclusions, v4Routes)
        assertCoverage(128, allExclusions, v6Routes)
    }

    @Test
    fun parsesCommentAndBlankLines() {
        val prefixes = GeoIpRouter.parseCidrList(
            """
            # комментарий
            192.0.2.0/24 # inline comment

            2001:db8::/32
            """.trimIndent()
        )
        assertEquals(
            listOf("192.0.2.0/24", "2001:db8::/32"),
            prefixes.map { it.toCidrString() }
        )
    }

    // Task 6.1: сэмплы RU/IR из базовых списков должны быть исключены
    // и не попадать ни в один маршрут TUN.
    @Test
    fun bundledRuAndIrSampleIpsAreExcludedAndAbsentFromTunnelRoutes() {
        val assetsDir = findAssetsDir()
        val ruText = File(assetsDir, "ru.cidr").readText()
        val irText = File(assetsDir, "ir.cidr").readText()
        val router = GeoIpRouter.fromCidrTexts(listOf(ruText, irText))
        val exclusions = GeoIpRouter.parseCidrList(ruText) + GeoIpRouter.parseCidrList(irText)

        val tunnelRoutes = router.allowedRoutes.ipv4Routes + router.allowedRoutes.ipv6Routes
        exclusions.forEach { prefix ->
            val sample = prefix.addressString
            assertTrue("RU/IR IP $sample должен быть исключён", router.isExcluded(sample))
            assertFalse("RU/IR IP $sample не должен попадать в маршрут TUN", isCoveredByAnyRoute(tunnelRoutes, sample))
        }
    }

    // Task 10.2: итоговое количество маршрутов для любой версии Android не должно превышать 3000,
    // иначе VpnService.Builder.establish() падает с TransactionTooLargeException (лимит Binder ~1 МБ).
    @Test
    fun routeCountStaysUnderBinderLimitForAnyAndroidVersion() {
        val assetsDir = findAssetsDir()
        val ruText = File(assetsDir, "ru.cidr").readText()
        val irText = File(assetsDir, "ir.cidr").readText()
        val router = GeoIpRouter.fromCidrTexts(listOf(ruText, irText))

        val allowed = router.coarsenedAllowedRoutes
        val excluded = router.coarsenedExcludedRoutes

        // API 26-32: excludeRoute недоступен, в Builder передаются инвертированные разрешённые маршруты.
        val api26RouteCount = allowed.totalRouteCount
        // API 33+: addRoute(0.0.0.0/0) + addRoute(::/0) + excludeRoute() для каждого RU/IR CIDR.
        val api33RouteCount = 2 + excluded.totalRouteCount

        // Лимит Binder-транзакции для VpnService.Builder.establish() ~1 МБ;
        // 3000 маршрутов дают запас по размеру Parcel.
        val maxRoutes = 3000
        assertTrue(
            "API 26-32: слишком много маршрутов ($api26RouteCount > $maxRoutes), риск TransactionTooLargeException",
            api26RouteCount <= maxRoutes
        )
        assertTrue(
            "API 33+: слишком много маршрутов/исключений ($api33RouteCount > $maxRoutes), риск TransactionTooLargeException",
            api33RouteCount <= maxRoutes
        )

        // Санити-проверка: планы не пустые и содержат оба семейства адресов.
        assertTrue("IPv4 разрешённые маршруты (API 26-32) не должны быть пустыми", allowed.ipv4Routes.isNotEmpty())
        assertTrue("IPv6 разрешённые маршруты (API 26-32) не должны быть пустыми", allowed.ipv6Routes.isNotEmpty())
        assertTrue("IPv4 исключения RU/IR (API 33+) не должны быть пустыми", excluded.ipv4Routes.isNotEmpty())
        assertTrue("IPv6 исключения RU/IR (API 33+) не должны быть пустыми", excluded.ipv6Routes.isNotEmpty())
    }

    private fun isCoveredByAnyRoute(routes: List<IpPrefix>, ip: String): Boolean {
        val bytes = IpAddressCodec.parse(ip) ?: return false
        val address = BigInteger(1, bytes)
        // Покрытие проверяем только среди маршрутов той же семейства:
        // маршруты IPv6 (например, ::/3) численно перекрывают все IPv4-адреса,
        // поэтому сравнение интервалов разных семейств даёт ложное покрытие.
        val familyRoutes = routes.filter { prefix ->
            prefix.isIpv6 == (bytes.size == IpPrefix.IPV6_BYTES)
        }
        return familyRoutes.any { prefix ->
            val start = prefix.addressAsBigInteger()
            val size = BigInteger.ONE.shiftLeft(prefix.bitCount - prefix.prefixLength)
            address >= start && address < start.add(size)
        }
    }

    private fun assertCoverage(
        bitCount: Int,
        excluded: List<IpPrefix>,
        allowed: List<IpPrefix>
    ) {
        val merged = IpRouteCalculator.mergeIntervals(bitCount, excluded)
        val excludedSize = merged.fold(BigInteger.ZERO) { total, interval ->
            total + interval.endInclusive - interval.start + BigInteger.ONE
        }
        val allowedSize = allowed.fold(BigInteger.ZERO) { total, prefix ->
            total + BigInteger.ONE.shiftLeft(bitCount - prefix.prefixLength)
        }
        assertEquals(
            BigInteger.ONE.shiftLeft(bitCount),
            excludedSize + allowedSize
        )
    }

    private fun findAssetsDir(): File {
        // Gradle запускает unit-тесты из каталога модуля app, но допускаем и корень проекта.
        val candidates = listOf(
            File("src/main/assets/geoip"),
            File("app/src/main/assets/geoip")
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("Каталог assets/geoip не найден ни по одному пути: $candidates")
    }
}
