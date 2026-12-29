package com.proxyssh.service.vpn

import org.junit.Assert.assertTrue
import org.junit.Test

class HevSocks5TunnelEngineTest {

    @Test
    fun configUsesUdpOverTcpForTcpOnlySshSocks5() {
        val yaml = HevSocks5TunnelEngine.buildConfigYaml(
            mtu = 1500,
            socksHost = "127.0.0.1",
            socksPort = 10808,
            logLevel = "warn"
        )

        // SSH SOCKS5 (JSch) умеет только TCP — режим 'udp' терял DNS-пакеты.
        assertTrue(yaml.contains("socks5:"))
        assertTrue(yaml.contains("  address: 127.0.0.1"))
        assertTrue(yaml.contains("  port: 10808"))
        assertTrue(yaml.contains("  udp: 'tcp'"))
        assertTrue(yaml.contains("tunnel:"))
        assertTrue(yaml.contains("  mtu: 1500"))
        assertTrue(yaml.contains("  log-level: warn"))
    }
}
