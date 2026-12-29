package com.proxyssh.service.ssh

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class ProtectingSocketFactoryTest {

    @Test
    fun protectsSocketBeforeConnectAndConnectsToServer() {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        server.soTimeout = 3_000
        val protectorCalled = AtomicBoolean(false)
        val wasConnectedWhenProtected = AtomicReference<Boolean?>(null)
        val protectedSocketRef = AtomicReference<java.net.Socket?>(null)
        try {
            val factory = ProtectingSocketFactory(
                connectTimeoutMs = 3_000,
                socketProtector = SocketProtector { socket ->
                    protectorCalled.set(true)
                    wasConnectedWhenProtected.set(socket.isConnected)
                    protectedSocketRef.set(socket)
                    true
                }
            )

            val client = factory.createSocket("127.0.0.1", server.localPort)
            try {
                server.accept().use { accepted ->
                    assertTrue(protectorCalled.get())
                    // Критично: protect() должен вызываться ДО connect(), иначе сокет может попасть в TUN.
                    assertFalse(wasConnectedWhenProtected.get() ?: true)
                    // Должен быть защищён именно тот сокет, который затем подключился.
                    assertTrue(protectedSocketRef.get() === client)

                    client.getOutputStream().write(byteArrayOf(0x42))
                    client.getOutputStream().flush()
                    client.soTimeout = 3_000
                    assertTrue(accepted.getInputStream().read() == 0x42)
                }
            } finally {
                runCatching { client.close() }
            }
        } finally {
            runCatching { server.close() }
        }
    }

    @Test
    fun createsSocketWithoutProtector() {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        server.soTimeout = 3_000
        try {
            val factory = ProtectingSocketFactory(connectTimeoutMs = 3_000, socketProtector = null)
            factory.createSocket("127.0.0.1", server.localPort).use { client ->
                server.accept().use { accepted ->
                    assertTrue(client.isConnected)
                    assertTrue(accepted.isConnected)
                }
            }
        } finally {
            runCatching { server.close() }
        }
    }
}
