package com.proxyssh.data.geoip

import java.math.BigInteger

/** Замкнутый интервал IP-адресов [start, endInclusive] в беззнаковом представлении. */
internal data class IpInterval(
    val start: BigInteger,
    val endInclusive: BigInteger
)

/**
 * Алгоритм вычитания исключённых CIDR-подсетей из полного пространства семейства (0.0.0.0/0, ::/0).
 * Использует интервалы BigInteger, чтобы одинаково корректно работать как для 32, так и для 128 бит.
 */
internal object IpRouteCalculator {

    /**
     * Ограничивает максимальную специфичность префиксов (максимальную длину).
     * Префиксы более специфичные, чем [maxPrefixLength] (например /24 при лимите /16),
     * округляются "наружу" до содержащего их префикса [maxPrefixLength].
     *
     * Это безопасно для исключений: мы исключаем чуть больше адресов, чем исходный список,
     * но никогда не пропускаем исключаемый адрес. Для RU/IR это означает, что небольшой
     * соседний диапазон может пойти в обход туннеля — приемлемый компромисс, чтобы уложиться
     * в лимит Android Binder (1 МБ) на размер Parcel у VpnService.Builder.
     */
    fun coarsenPrefixes(prefixes: List<IpPrefix>, maxPrefixLength: Int): List<IpPrefix> {
        if (prefixes.isEmpty()) return emptyList()
        require(maxPrefixLength >= 0) { "maxPrefixLength не может быть отрицательным" }

        val coarsened = ArrayList<IpPrefix>(prefixes.size)
        for (prefix in prefixes) {
            val targetLength = minOf(prefix.prefixLength, maxPrefixLength)
            // IpPrefix.of() нормализует адрес (обнуляет хостовые биты) — получаем канонический блок.
            coarsened.add(IpPrefix.of(prefix.rawAddressBytes(), targetLength))
        }
        // После укрупнения возможны дубликаты и вложенные префиксы — объединяем через интервалы.
        return mergeToCanonicalCidrs(prefixes.first().bitCount, coarsened)
    }

    /**
     * Подбирает уровень укрупнения исключений так, чтобы одновременно:
     * - число укрупнённых исключений (для API 33+ excludeRoute) <= [maxExcludedRoutes]
     * - число инвертированных разрешённых маршрутов (для API 26-32 addRoute) <= [maxAllowedRoutes]
     *
     * Начинаем с [maxPrefixLength] (максимальная детализация) и при необходимости укрупняем дальше
     * (уменьшаем длину префикса). Укрупнение только РАСШИРЯЕТ исключения — RU/IR никогда не попадёт
     * в туннель; ценой может стать обход туннеля для части соседних не-RU/IR адресов.
     *
     * @return Pair(укрупнённые исключения, инвертированные разрешённые маршруты).
     */
    fun coarsenForVpn(
        bitCount: Int,
        exclusions: List<IpPrefix>,
        maxPrefixLength: Int,
        maxExcludedRoutes: Int,
        maxAllowedRoutes: Int
    ): Pair<List<IpPrefix>, List<IpPrefix>> {
        if (exclusions.isEmpty()) {
            // Нет исключений — весь трафик в туннель (один маршрут /0 на семейство).
            val universe = listOf(IpPrefix.of(ByteArray(bitCount / BITS_PER_BYTE), 0))
            return emptyList<IpPrefix>() to universe
        }
        var limit = maxPrefixLength.coerceAtMost(bitCount)
        while (limit >= 0) {
            val coarsened = coarsenPrefixes(exclusions, limit)
            val allowed = subtractFromUniverse(bitCount, coarsened)
            // Оба ограничения должны выполняться одновременно для выбранного уровня.
            if (coarsened.size <= maxExcludedRoutes && allowed.size <= maxAllowedRoutes) {
                return coarsened to allowed
            }
            limit--
        }
        // Теоретически недостижимо: limit==0 даёт не более одного исключения /0 и пустой complement.
        val allExcluded = listOf(IpPrefix.of(ByteArray(bitCount / BITS_PER_BYTE), 0))
        return allExcluded to emptyList()
    }

    /**
     * Объединяет произвольный набор префиксов в минимальный канонический набор CIDR
     * (без пересечений, соседних блоков и дубликатов).
     */
    fun mergeToCanonicalCidrs(bitCount: Int, prefixes: List<IpPrefix>): List<IpPrefix> {
        val merged = mergeIntervals(bitCount, prefixes)
        if (merged.isEmpty()) return emptyList()
        val result = ArrayList<IpPrefix>(merged.size)
        for (interval in merged) {
            result += intervalToCidrs(interval.start, interval.endInclusive, bitCount)
        }
        return result
    }

    /**
     * Возвращает минимальный по числу префиксов набор CIDR, покрывающий всё пространство
     * [bitCount] бит за вычетом [excluded]. Результат отсортирован по возрастанию адресов
     * и не содержит перекрывающихся или соседних префиксов, которые можно объединить.
     */
    fun subtractFromUniverse(bitCount: Int, excluded: List<IpPrefix>): List<IpPrefix> {
        val universeSize = BigInteger.ONE.shiftLeft(bitCount)
        val maxAddress = universeSize.subtract(BigInteger.ONE)
        val merged = mergeIntervals(bitCount, excluded)

        val allowed = ArrayList<IpPrefix>()
        var cursor = BigInteger.ZERO
        for (interval in merged) {
            if (cursor < interval.start) {
                allowed += intervalToCidrs(cursor, interval.start.subtract(BigInteger.ONE), bitCount)
            }
            val afterInterval = interval.endInclusive.add(BigInteger.ONE)
            if (afterInterval > cursor) cursor = afterInterval
            if (cursor > maxAddress) break
        }
        if (cursor <= maxAddress) {
            allowed += intervalToCidrs(cursor, maxAddress, bitCount)
        }
        return allowed
    }

    /** Объединяет CIDR в отсортированные непересекающиеся интервалы (включая соседние). */
    fun mergeIntervals(bitCount: Int, prefixes: List<IpPrefix>): List<IpInterval> {
        val matching = prefixes.filter { it.bitCount == bitCount }
        if (matching.isEmpty()) return emptyList()

        val intervals = matching.map { prefix ->
            val start = prefix.addressAsBigInteger()
            val size = BigInteger.ONE.shiftLeft(bitCount - prefix.prefixLength)
            IpInterval(start, start.add(size).subtract(BigInteger.ONE))
        }.sortedBy { it.start }

        val merged = ArrayList<IpInterval>(intervals.size)
        var current = intervals.first()
        for (index in 1 until intervals.size) {
            val next = intervals[index]
            // Соседние интервалы (next.start == current.end + 1) тоже склеиваем.
            if (next.start <= current.endInclusive.add(BigInteger.ONE)) {
                if (next.endInclusive > current.endInclusive) {
                    current = IpInterval(current.start, next.endInclusive)
                }
            } else {
                merged.add(current)
                current = next
            }
        }
        merged.add(current)
        return merged
    }

    /**
     * Раскладывает включительный интервал [startInclusive, endInclusive] в минимальный
     * набор выровненных CIDR-блоков (жадно берём максимальный блок по выравниванию и остатку).
     */
    fun intervalToCidrs(
        startInclusive: BigInteger,
        endInclusive: BigInteger,
        bitCount: Int
    ): List<IpPrefix> {
        val maxAddress = BigInteger.ONE.shiftLeft(bitCount).subtract(BigInteger.ONE)
        require(startInclusive.signum() >= 0 && endInclusive <= maxAddress) {
            "Интервал выходит за пределы разрядности IP-адреса"
        }
        require(startInclusive <= endInclusive) { "Начало интервала больше его конца" }

        val result = ArrayList<IpPrefix>()
        var start = startInclusive
        while (start <= endInclusive) {
            // Выравнивание: ноль выровнен на весь диапазон, иначе — по младшей значащей единице.
            val alignmentBits = if (start.signum() == 0) {
                bitCount
            } else {
                start.lowestSetBit.coerceAtMost(bitCount)
            }
            val remaining = endInclusive.subtract(start).add(BigInteger.ONE)
            // Максимальная степень двойки, помещающаяся в остаток интервала.
            val remainingBits = remaining.bitLength() - 1
            val blockBits = minOf(alignmentBits, remainingBits)
            val prefixLength = bitCount - blockBits

            result.add(IpPrefix.of(toFixedBytes(start, bitCount / BITS_PER_BYTE), prefixLength))
            start = start.add(BigInteger.ONE.shiftLeft(blockBits))
        }
        return result
    }

    /** Бинарный поиск по отсортированным непересекающимся интервалам. */
    fun isInIntervals(address: BigInteger, intervals: List<IpInterval>): Boolean {
        var low = 0
        var high = intervals.lastIndex
        while (low <= high) {
            val middle = (low + high) ushr 1
            val interval = intervals[middle]
            when {
                address < interval.start -> high = middle - 1
                address > interval.endInclusive -> low = middle + 1
                else -> return true
            }
        }
        return false
    }

    /** Преобразует неотрицательное BigInteger в массив фиксированной длины big-endian. */
    private fun toFixedBytes(value: BigInteger, byteCount: Int): ByteArray {
        val raw = value.toByteArray()
        val result = ByteArray(byteCount)
        val copyLength = minOf(raw.size, byteCount)
        System.arraycopy(raw, raw.size - copyLength, result, byteCount - copyLength, copyLength)
        return result
    }

    private const val BITS_PER_BYTE = 8
}
