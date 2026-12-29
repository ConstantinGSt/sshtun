package com.proxyssh.service.ssh

import com.jcraft.jsch.Channel
import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.Session
import com.proxyssh.service.dns.DnsTcpFraming
import com.proxyssh.util.AppLogger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.io.EOFException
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

        val request = try {
            Socks5Protocol.readRequest(input)
        } catch (e: Socks5ProtocolException) {
            runCatching { Socks5Protocol.writeReply(output, e.replyCode) }
            return
        } catch (_: Exception) {
            return
        }

        when (request.command) {
            Socks5Protocol.CMD_FWD_UDP -> {
                // Расширенная команда hev-socks5-core (UDP-in-TCP): проксируем DNS-датаграммы
                // через SSH direct-tcpip, чтобы DNS не терялся при TCP-only SOCKS5.
                Socks5Protocol.writeReply(output, Socks5Protocol.REP_SUCCEEDED)
                client.soTimeout = 0
                relayUdpInTcp(client, input, output)
                return
            }
            Socks5Protocol.CMD_CONNECT -> Unit
            else -> {
                runCatching {
                    Socks5Protocol.writeReply(output, Socks5Protocol.REP_COMMAND_NOT_SUPPORTED)
                }
                return
            }
        }

        val target = request.target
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

    /**
     * Обслуживает одно TCP-соединение UDP-in-TCP: читает кадры с UDP-датаграммами
     * и отправляет DNS-запросы (порт 53) через SSH direct-tcpip в формате DNS-over-TCP.
     * Остальные UDP-пакеты отбрасываются, т.к. SSH SOCKS5 туннелирует только TCP.
     */
    private suspend fun relayUdpInTcp(
        client: Socket,
        input: DataInputStream,
        output: OutputStream
    ) {
        AppLogger.i(TAG, "SOCKS5 UDP-in-TCP: подключение принято, DNS будут идти через SSH как DNS-over-TCP")
        while (currentCoroutineContext().isActive) {
            val datagram = try {
                UdpInTcpFraming.readDatagram(input)
            } catch (_: EOFException) {
                break
            } catch (_: Exception) {
                // Повреждённый кадр или разрыв: закрываем сессию UDP-in-TCP.
                break
            }
            // Проксируем только DNS (UDP/53): остальные UDP-направления через SSH TCP невозможны.
            if (datagram.target.port != DNS_PORT) continue
            val response = forwardDnsOverSsh(client, datagram.target, datagram.payload) ?: continue
            try {
                UdpInTcpFraming.writeDatagram(output, datagram.addressHeader, response)
            } catch (_: Exception) {
                break
            }
        }
    }

    /** Отправляет один DNS-запрос через SSH direct-tcpip как DNS-over-TCP и возвращает ответ. */
    private fun forwardDnsOverSsh(
        client: Socket,
        target: Socks5ConnectTarget,
        query: ByteArray
    ): ByteArray? {
        if (query.size < DnsTcpFraming.MIN_DNS_MESSAGE_SIZE) return null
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
                null
            } else {
                activeChannels.add(opened)
                val out = opened.outputStream
                val dnsIn = DataInputStream(opened.inputStream)
                // Удалённый DNS по TCP ожидает 2-байтовый префикс длины (RFC 1035).
                DnsTcpFraming.writeFrame(out, query)
                DnsTcpFraming.readFrame(dnsIn)
            }
        } catch (_: Exception) {
            null
        } finally {
            channel?.let { opened ->
                activeChannels.remove(opened)
                runCatching { opened.disconnect() }
            }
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
        const val TAG = "LocalSocks5Proxy"
        const val BACKLOG = 50
        const val HANDSHAKE_TIMEOUT_MS = 10_000
        const val RELAY_BUFFER_SIZE = 16 * 1024
        // Порт DNS: UDP-датаграммы на него переводим в DNS-over-TCP через SSH.
        const val DNS_PORT = 53
    }
}
