package com.proxyssh.data.geoip

import android.content.Context
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.math.BigInteger

/** Ошибка загрузки или разбора офлайн-списков GeoIP. */
class GeoIpException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * План маршрутов для VpnService.Builder:
 * IPv4 и IPv6 разделены, так как Builder.addRoute принимает адрес и длину префикса.
 */
data class GeoIpRoutePlan(
    val ipv4Routes: List<IpPrefix>,
    val ipv6Routes: List<IpPrefix>
) {
    val totalRouteCount: Int get() = ipv4Routes.size + ipv6Routes.size
}

/**
 * Офлайн GeoIP-роутер (Task 5.2).
 *
 * Загружает компактные CIDR-списки RU и IR из assets и вычисляет разрешённые маршруты:
 * весь мир (0.0.0.0/0 и ::/0) минус подсети России и Ирана. Трафик на эти подсети
 * не попадает в TUN/SSH-туннель, а идёт через физический интерфейс устройства.
 *
 * Объект неизменяемый и потокобезопасный: вычисления выполняются один раз при создании.
 */
class GeoIpRouter private constructor(
    private val ipv4ExcludedIntervals: List<IpInterval>,
    private val ipv6ExcludedIntervals: List<IpInterval>,
    private val routePlan: GeoIpRoutePlan
) {
    /** Готовый список разрешённых маршрутов для передачи в VpnService.Builder. */
    val allowedRoutes: GeoIpRoutePlan get() = routePlan

    /**
     * Проверяет, относится ли IP-адрес (IPv4/IPv6 без маски) к исключённым зонам RU/IR.
     * @throws IllegalArgumentException если строка не является корректным IP-адресом.
     */
    fun isExcluded(ip: String): Boolean {
        val bytes = IpAddressCodec.parse(ip)
            ?: throw IllegalArgumentException("Некорректный IP-адрес")
        val address = BigInteger(1, bytes)
        val intervals = if (bytes.size == IpPrefix.IPV6_BYTES) {
            ipv6ExcludedIntervals
        } else {
            ipv4ExcludedIntervals
        }
        return IpRouteCalculator.isInIntervals(address, intervals)
    }

    companion object {
        private const val GEOIP_ASSET_DIR = "geoip"
        // Имена файлов в assets/geoip; оба содержат IPv4 и IPv6 подсети.
        private val DEFAULT_ASSET_FILES = listOf("ru.cidr", "ir.cidr")

        /**
         * Разбирает текстовый список CIDR (по одному в строке).
         * Пустые строки и всё после символа '#' игнорируются.
         * @throws GeoIpException при некорректной строке.
         */
        fun parseCidrList(text: String): List<IpPrefix> {
            val result = ArrayList<IpPrefix>()
            text.lineSequence().forEachIndexed { index, rawLine ->
                val line = rawLine.substringBefore('#').trim()
                if (line.isEmpty()) return@forEachIndexed
                val prefix = IpPrefix.parse(line)
                    ?: throw GeoIpException("Некорректный CIDR в строке ${index + 1}: $line")
                result.add(prefix)
            }
            return result
        }

        /** Создаёт роутер из нескольких текстов CIDR-списков (например, RU и IR). */
        fun fromCidrTexts(texts: List<String>): GeoIpRouter {
            val exclusions = texts.flatMap { parseCidrList(it) }
            return fromExclusions(exclusions)
        }

        /** Создаёт роутер из уже разобранных исключённых префиксов (удобно для тестов). */
        fun fromExclusions(exclusions: List<IpPrefix>): GeoIpRouter {
            val ipv4Exclusions = exclusions.filter { !it.isIpv6 }
            val ipv6Exclusions = exclusions.filter { it.isIpv6 }

            val ipv4Intervals = IpRouteCalculator.mergeIntervals(IPV4_BIT_COUNT, ipv4Exclusions)
            val ipv6Intervals = IpRouteCalculator.mergeIntervals(IPV6_BIT_COUNT, ipv6Exclusions)
            val plan = GeoIpRoutePlan(
                ipv4Routes = IpRouteCalculator.subtractFromUniverse(IPV4_BIT_COUNT, ipv4Exclusions),
                ipv6Routes = IpRouteCalculator.subtractFromUniverse(IPV6_BIT_COUNT, ipv6Exclusions)
            )
            return GeoIpRouter(ipv4Intervals, ipv6Intervals, plan)
        }

        /**
         * Загружает встроенные списки RU/IR из assets/geoip на Dispatchers.IO.
         * @throws GeoIpException если файл отсутствует или содержит некорректный CIDR.
         */
        suspend fun load(
            context: Context,
            dispatcher: CoroutineDispatcher = Dispatchers.IO
        ): GeoIpRouter = withContext(dispatcher) {
            val assets = context.assets
            val texts = DEFAULT_ASSET_FILES.map { fileName ->
                val assetPath = "$GEOIP_ASSET_DIR/$fileName"
                try {
                    assets.open(assetPath).bufferedReader(Charsets.UTF_8).use { it.readText() }
                } catch (e: IOException) {
                    throw GeoIpException("Не удалось прочитать офлайн-базу GeoIP: $assetPath", e)
                }
            }
            fromCidrTexts(texts)
        }

        private const val IPV4_BIT_COUNT = 32
        private const val IPV6_BIT_COUNT = 128
    }
}
