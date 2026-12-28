package com.proxyssh.service.ssh

import com.jcraft.jsch.Channel
import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.Session
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/**
 * Локальный SOCKS5-прокси, обслуживающий только loopback-подключения.
 *
 * JSch не реализует серверную часть SOCKS5 через setPortForwardingL:
 * его локальный форвард статически привязан к одному host:port.
 * Поэтому прокси принимает SOCKS5 CONNECT от tun2socks и для каждого
 * подключения открывает SSH-канал direct-tcpip через активную [session],
 * после чего прозрачно пересылает байты в обе стороны.
 */
internal class LocalSocks5Proxy(
    private val session: Session,
    private val bindHost: String,
    private val bindPort: Int,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val connectTimeoutMs: Int
) {
    @Volatile
    private var serverSocket: ServerSocket? = null

    @Volatile
    private var proxyScope: CoroutineScope? = null

    // Активные клиенты и каналы нужны для немедленного закрытия при disconnect().
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val activeChannels = ConcurrentHashMap.newKeySet<Channel>()

    /** Прокси запущен и его accept-loop активен. */
    val isRunning: Boolean
        get() {
            val socket = serverSocket ?: return false
            return !socket.isClosed && proxyScope?.isActive == true
        }

    /**
     * Биндит loopback-сокет и запускает обработку подключений.
     * Вызывается из IO-контекста SshTunnelManager.
     */
    fun start() {
        check(serverSocket == null) { "Локальный SOCKS5-прокси уже запущен" }
        val socket = ServerSocket()
        try {
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(InetAddress.getByName(bindHost), bindPort), BACKLOG)
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw SshTunnelException("Не удалось запустить локальный SOCKS5-прокси", e)
        }
        serverSocket = socket

        val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
        proxyScope = scope
        scope.launch {
            while (isActive) {
                val client = try {
                    socket.accept()
                } catch (e: Exception) {
                    if (!isActive || socket.isClosed) break
                    continue
                }
                activeSockets.add(client)
                launch {
                    try {
                        handleClient(client)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        // Ошибка одного клиента не должна ронять локальный прокси.
                    } finally {
                        activeSockets.remove(client)
                        runCatching { client.close() }
                    }
                }
            }
        }
    }

    /** Останавливает приём подключений и принудительно закрывает активные соединения. */
    fun stop() {
        val socket = serverSocket
        serverSocket = null
        val scope = proxyScope
        proxyScope = null
        scope?.cancel()
        runCatching { socket?.close() }
        activeSockets.forEach { runCatching { it.close() } }
        activeSockets.clear()
        activeChannels.forEach { runCatching { it.disconnect() } }
        activeChannels.clear()
    }

    private suspend fun handleClient(client: Socket) {
        client.tcpNoDelay = true
        // Ограничиваем время на handshake, чтобы «зависшие» клиенты не держали потоки.
        client.soTimeout = HANDSHAKE_TIMEOUT_MS
        val input = DataInputStream(client.getInputStream())
        val output = client.getOutputStream()

        val selectedMethod = try {
            Socks5Protocol.readClientMethods(input)
        } catch (_: Exception) {
            return
        } ?: return
        Socks5Protocol.writeMethodSelection(output, selectedMethod)
        if (selectedMethod != Socks5Protocol.METHOD_NO_AUTH) return

        val target = try {
            Socks5Protocol.readConnectTarget(input)
        } catch (e: Socks5ProtocolException) {
            runCatching { Socks5Protocol.writeReply(output, e.replyCode) }
            return
        } catch (_: Exception) {
            return
        }

        val channel = openChannel(client, target)
        if (channel == null) {
            runCatching { Socks5Protocol.writeReply(output, Socks5Protocol.REP_CONNECTION_REFUSED) }
            return
        }

        try {
            Socks5Protocol.writeReply(output, Socks5Protocol.REP_SUCCEEDED)
            // После ответа таймаут сокета должен определяться только приложением/сетью.
            client.soTimeout = 0
            relay(client, input, output, channel)
        } finally {
            activeChannels.remove(channel)
            runCatching { channel.disconnect() }
        }
    }

    private fun openChannel(client: Socket, target: Socks5ConnectTarget): ChannelDirectTCPIP? {
        var channel: ChannelDirectTCPIP? = null
        return try {
            val opened = session.openChannel("direct-tcpip") as ChannelDirectTCPIP
            channel = opened
            opened.setHost(target.host)
            opened.setPort(target.port)
            opened.setOrgIPAddress(client.inetAddress?.hostAddress ?: bindHost)
            opened.setOrgPort(client.port)
            opened.connect(connectTimeoutMs)
            if (!opened.isConnected) {
                runCatching { opened.disconnect() }
                null
            } else {
                activeChannels.add(opened)
                opened
            }
        } catch (_: Exception) {
            runCatching { channel?.disconnect() }
            null
        }
    }

    private suspend fun relay(
        client: Socket,
        input: InputStream,
        output: OutputStream,
        channel: ChannelDirectTCPIP
    ) {
        coroutineScope {
            val channelInput = channel.inputStream
            val channelOutput = channel.outputStream
            val finished = CompletableDeferred<Unit>()

            // Направление client -> SSH: байты из локального сокета в канал direct-tcpip.
            val clientToSsh = launch {
                try {
                    input.copyTo(channelOutput, RELAY_BUFFER_SIZE)
                    channelOutput.flush()
                } catch (_: Exception) {
                    // Обрыв любой из сторон завершает relay и закрывает соединение.
                } finally {
                    finished.complete(Unit)
                }
            }
            // Направление SSH -> client: ответ удалённого хоста обратно в локальный сокет.
            val sshToClient = launch {
                try {
                    channelInput.copyTo(output, RELAY_BUFFER_SIZE)
                    output.flush()
                } catch (_: Exception) {
                    // Обрыв любой из сторон завершает relay и закрывает соединение.
                } finally {
                    finished.complete(Unit)
                }
            }

            try {
                finished.await()
            } finally {
                // Закрытие сокета и канала разблокирует оба блокирующих copyTo.
                withContext(NonCancellable) {
                    clientToSsh.cancel()
                    sshToClient.cancel()
                    runCatching { client.close() }
                    runCatching { channel.disconnect() }
                }
            }
        }
    }

    private companion object {
        const val BACKLOG = 50
        const val HANDSHAKE_TIMEOUT_MS = 10_000
        const val RELAY_BUFFER_SIZE = 16 * 1024
    }
}
