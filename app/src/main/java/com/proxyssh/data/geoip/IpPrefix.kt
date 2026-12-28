package com.proxyssh.data.geoip

import java.math.BigInteger
import java.net.InetAddress

/**
 * Неизменяемый нормализованный IP-префикс CIDR (IPv4 или IPv6).
 * Биты адреса за пределами маски всегда обнуляются, чтобы один и тот же префикс
 * имел единственное каноническое представление.
 */
class IpPrefix private constructor(
    addressBytes: ByteArray,
    val prefixLength: Int
) {
    private val address: ByteArray = addressBytes.copyOf()

    /** true для IPv6-префикса (16 байт), false для IPv4 (4 байта). */
    val isIpv6: Boolean get() = address.size == IPV6_BYTES

    /** Полная разрядность семейства: 32 для IPv4, 128 для IPv6. */
    val bitCount: Int get() = address.size * BITS_PER_BYTE

    /** Адрес сети в текстовом виде без длины префикса (для VpnService.Builder.addRoute). */
    val addressString: String get() = IpAddressCodec.format(address)

    /** Каноническая CIDR-запись, например "10.0.0.0/8" или "2001:db8::/32". */
    fun toCidrString(): String = "$addressString/$prefixLength"

    /** Копия байтов сети: защищает внутренний массив от изменений извне. */
    internal fun rawAddressBytes(): ByteArray = address.copyOf()

    /** InetAddress для API VpnService.Builder.excludeRoute(android.net.IpPrefix) на API 33+. */
    fun toInetAddress(): InetAddress = InetAddress.getByAddress(address)

    /** Беззнаковое целое для интервальных вычислений маршрутов. */
    internal fun addressAsBigInteger(): BigInteger = BigInteger(1, address)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is IpPrefix) return false
        return prefixLength == other.prefixLength && address.contentEquals(other.address)
    }

    override fun hashCode(): Int = 31 * address.contentHashCode() + prefixLength

    override fun toString(): String = toCidrString()

    companion object {
        const val IPV4_BYTES = 4
        const val IPV6_BYTES = 16
        private const val BITS_PER_BYTE = 8

        /** Создаёт префикс из байтов адреса, обнуляя хостовые биты за маской. */
        fun of(addressBytes: ByteArray, prefixLength: Int): IpPrefix {
            require(addressBytes.size == IPV4_BYTES || addressBytes.size == IPV6_BYTES) {
                "IP-адрес должен состоять из 4 или 16 байт"
            }
            val maxPrefixLength = addressBytes.size * BITS_PER_BYTE
            require(prefixLength in 0..maxPrefixLength) {
                "Длина префикса должна быть в диапазоне 0..$maxPrefixLength"
            }
            return IpPrefix(normalize(addressBytes, prefixLength), prefixLength)
        }

        /** Разбирает CIDR-строку; возвращает null при любой синтаксической ошибке. */
        fun parse(cidr: String): IpPrefix? {
            val value = cidr.trim()
            val slashIndex = value.lastIndexOf('/')
            if (slashIndex <= 0 || slashIndex == value.lastIndex) return null

            val addressText = value.substring(0, slashIndex).trim()
            val prefixText = value.substring(slashIndex + 1).trim()
            if (prefixText.isEmpty() || prefixText.length > 3) return null
            if (!prefixText.all { it in '0'..'9' }) return null
            val prefixLength = prefixText.toIntOrNull() ?: return null

            val addressBytes = IpAddressCodec.parse(addressText) ?: return null
            val maxPrefixLength = addressBytes.size * BITS_PER_BYTE
            if (prefixLength !in 0..maxPrefixLength) return null
            return IpPrefix(normalize(addressBytes, prefixLength), prefixLength)
        }

        private fun normalize(bytes: ByteArray, prefixLength: Int): ByteArray {
            val result = bytes.copyOf()
            val fullBytes = prefixLength / BITS_PER_BYTE
            val remainingBits = prefixLength % BITS_PER_BYTE
            if (fullBytes < result.size) {
                if (remainingBits > 0) {
                    // Оставляем только старшие remainingBits текущего байта.
                    val mask = (0xFF shl (BITS_PER_BYTE - remainingBits)) and 0xFF
                    result[fullBytes] = (result[fullBytes].toInt() and mask).toByte()
                    for (index in fullBytes + 1 until result.size) result[index] = 0
                } else {
                    for (index in fullBytes until result.size) result[index] = 0
                }
            }
            return result
        }
    }
}
