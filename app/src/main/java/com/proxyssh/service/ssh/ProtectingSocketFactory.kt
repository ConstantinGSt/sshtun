package com.proxyssh.service.ssh

import com.proxyssh.util.AppLogger
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Контракт защиты исходящего сокета от заворота в собственный VPN.
 * В продакшене реализуется через `VpnService.protect(socket)`.
 */
fun interface SocketProtector {
    /** Возвращает true, если сокет успешно исключён из VPN-маршрутизации. */
    fun protect(socket: Socket): Boolean
}

/**
 * Кастомная SocketFactory для JSch (Task 18.1).
 *
 * Создаёт ещё НЕ подключённый сокет, вызывает [socketProtector] (vpnService.protect)
 * и только затем выполняет connect. Это двойная защита от петли маршрутизации
 * в дополнение к `VpnService.Builder.addDisallowedApplication(packageName)`.
 */
internal class ProtectingSocketFactory(
    private val connectTimeoutMs: Int,
    private val socketProtector: SocketProtector?
) : com.jcraft.jsch.SocketFactory {

    override fun createSocket(host: String, port: Int): Socket =
        createAndConnect(host, port, localHost = null, localPort = 0)

    /** Внутренний вариант с локальным bind (на случай расширения/тестов). */
    internal fun createSocket(
        host: String,
        port: Int,
        localHost: InetAddress?,
        localPort: Int
    ): Socket = createAndConnect(host, port, localHost, localPort)

    private fun createAndConnect(
        host: String,
        port: Int,
        localHost: InetAddress?,
        localPort: Int
    ): Socket {
        val socket = Socket()
        try {
            // Локальный bind нужен только если JSch явно передал локальный адрес/порт.
            if (localHost != null && localPort > 0) {
                socket.bind(InetSocketAddress(localHost, localPort))
            }
            // Защищаем сокет ДО connect(), пока он ещё не подключён к SSH-серверу.
            socketProtector?.let { protector ->
                val protected = runCatching { protector.protect(socket) }
                    .getOrElse { error ->
                        AppLogger.w(
                            TAG,
                            "protect(socket) завершился исключением: ${error.javaClass.simpleName}",
                            error
                        )
                        false
                    }
                if (!protected) {
                    // Не рвём соединение (protect может быть недоступен до establish),
                    // но фиксируем проблему для диагностики.
                    AppLogger.w(TAG, "protect(socket) вернул false для исходящего SSH-сокета")
                }
            }
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(host, port), connectTimeoutMs)
            return socket
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw e
        }
    }

    override fun getInputStream(socket: Socket): InputStream = socket.getInputStream()

    override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()

    private companion object {
        const val TAG = "SshSocketFactory"
    }
}
