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
    private val routePlan: GeoIpRoutePlan,
    private val coarsenedAllowedPlan: GeoIpRoutePlan,
    private val coarsenedExcludedPlan: GeoIpRoutePlan
) {
    /** Готовый список ТОЧНЫХ разрешённых маршрутов (мир минус RU/IR) для VpnService.Builder. */
    val allowedRoutes: GeoIpRoutePlan get() = routePlan

    /**
     * Агрегированные разрешённые маршруты для Android 8–12 (API 26–32).
     * Исключения RU/IR предварительно укрупнены до /16 (IPv4) и /32 (IPv6),
     * поэтому итоговый набор маршрутов компактный (<< 3000) и укладывается в Binder-лимит.
     * Побочный эффект: небольшие соседние не-RU/IR диапазоны внутри укрупнённого /16 могут
     * пойти в обход туннеля — это безопаснее, чем падение TransactionTooLargeException.
     */
    val coarsenedAllowedRoutes: GeoIpRoutePlan get() = coarsenedAllowedPlan

    /**
     * Агрегированные CIDR-блоки RU/IR для Android 13+ (API 33+), где используется
     * Builder.addRoute("0.0.0.0/0") + Builder.excludeRoute(...).
     * Укрупнение до /16 (IPv4) и /32 (IPv6) гарантирует < 2500 исключений.
     */
    val coarsenedExcludedRoutes: GeoIpRoutePlan get() = coarsenedExcludedPlan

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

            // Адаптивное укрупнение исключений (Task 10.1/10.2):
            // стартуем с /16 (IPv4) и /32 (IPv6), при необходимости укрупняем сильнее,
            // чтобы суммарное число маршрутов укладывалось в Binder-лимит (~1 МБ) на любой версии Android.
            // Укрупнение только расширяет исключения: RU/IR никогда не попадёт в туннель.
            val (coarsenedIpv4Exclusions, coarsenedIpv4Allowed) = IpRouteCalculator.coarsenForVpn(
                bitCount = IPV4_BIT_COUNT,
                exclusions = ipv4Exclusions,
                maxPrefixLength = MAX_IPV4_EXCLUSION_PREFIX,
                maxExcludedRoutes = MAX_TOTAL_ROUTES - 2 - IPV6_ROUTE_BUDGET_RESERVE,
                maxAllowedRoutes = MAX_TOTAL_ROUTES - IPV6_ROUTE_BUDGET_RESERVE
            )
            val (coarsenedIpv6Exclusions, coarsenedIpv6Allowed) = IpRouteCalculator.coarsenForVpn(
                bitCount = IPV6_BIT_COUNT,
                exclusions = ipv6Exclusions,
                maxPrefixLength = MAX_IPV6_EXCLUSION_PREFIX,
                maxExcludedRoutes = MAX_TOTAL_ROUTES - 2 - coarsenedIpv4Exclusions.size,
                maxAllowedRoutes = MAX_TOTAL_ROUTES - coarsenedIpv4Allowed.size
            )

            val coarsenedExcludedPlan = GeoIpRoutePlan(
                ipv4Routes = coarsenedIpv4Exclusions,
                ipv6Routes = coarsenedIpv6Exclusions
            )
            // Компактные разрешённые маршруты (для API 26-32, где excludeRoute недоступен).
            val coarsenedAllowedPlan = GeoIpRoutePlan(
                ipv4Routes = coarsenedIpv4Allowed,
                ipv6Routes = coarsenedIpv6Allowed
            )

            return GeoIpRouter(ipv4Intervals, ipv6Intervals, plan, coarsenedAllowedPlan, coarsenedExcludedPlan)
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

        /**
         * Максимальная детализация (длина префикса) для исключений RU/IR.
         * Это верхняя граница (старт адаптивного укрупнения): при необходимости алгоритм
         * автоматически уменьшит детализацию, чтобы уложиться в [MAX_TOTAL_ROUTES].
         */
        const val MAX_IPV4_EXCLUSION_PREFIX: Int = 16
        const val MAX_IPV6_EXCLUSION_PREFIX: Int = 32

        /**
         * Максимальное суммарное число маршрутов, передаваемых в VpnService.Builder.establish().
         * Лимит Binder-транзакции ~1 МБ; 3000 маршрутов дают безопасный запас по размеру Parcel.
         */
        const val MAX_TOTAL_ROUTES: Int = 3000

        // Резерв бюджета под IPv6 при распределении лимита маршрутов между семействами адресов.
        private const val IPV6_ROUTE_BUDGET_RESERVE: Int = 200
    }
}
