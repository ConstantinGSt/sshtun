package com.proxyssh.service.ssh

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
 *
 * Task 20.1: открытие канала вынесено в [Socks5Upstream], а перекачка данных
 * выполняет независимые coroutine-направления с немедленным flush() каждого блока,
 * чтобы TLS handshake не зависал на таймауте чтения.
 *
 * Task 21.1: UDP ASSOCIATE поддерживает только DNS (порт 53) — прочие целевые
 * порты (включая QUIC 443) немедленно закрывают сессию UDP-in-TCP, чтобы клиент
 * мгновенно переключался на HTTPS/TCP. Буфер перекачки TCP-данных — 64 КБ.
 */
internal class LocalSocks5Proxy(
    private val session: Session,
    private val bindHost: String,
    private val bindPort: Int,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val connectTimeoutMs: Int,
    // Подменяемая фабрика каналов: в продакшене JSch direct-tcpip, в тестах — эхо-сокет.
    private val upstream: Socks5Upstream = JschSocks5Upstream(session, connectTimeoutMs, bindHost)
) {
    @Volatile
    private var serverSocket: ServerSocket? = null

    @Volatile
    private var proxyScope: CoroutineScope? = null

    // Активные клиенты и каналы нужны для немедленного закрытия при disconnect().
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val activeChannels = ConcurrentHashMap.newKeySet<Socks5UpstreamChannel>()

    /** Прокси запущен и его accept-loop активен. */
    val isRunning: Boolean
        get() {
            val socket = serverSocket ?: return false
            return !socket.isClosed && proxyScope?.isActive == true
        }

    /** Фактический порт прослушивания после [start] (актуально при bindPort=0 в тестах). */
    val boundPort: Int
        get() = serverSocket?.localPort ?: bindPort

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
        activeChannels.forEach { runCatching { it.close() } }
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
                // Task 21.1: UDP ASSOCIATE поддерживает только DNS (порт 53).
                // Если целевой порт уже известен и не 53, соединение закрывается сразу,
                // без ответа REP_SUCCEEDED и без ожидания таймаута.
                if (request.target.port != 0 && request.target.port != DNS_PORT) {
                    AppLogger.i(
                        TAG,
                        "SOCKS5 UDP-in-TCP: отклонённый целевой порт ${request.target.port}, закрытие сессии"
                    )
                    return
                }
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
        // ВАЖНО (Task 20.1): сначала реально открываем SSH-канал (JSch ждёт подтверждения),
        // и только при успехе отправляем клиенту SOCKS5 REP_SUCCEEDED. Иначе TLS-клиент
        // начинает handshake в никуда и ловит Read timed out.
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
            runCatching { channel.close() }
        }
    }

    /**
     * Обслуживает одно TCP-соединение UDP-in-TCP: читает кадры с UDP-датаграммами
     * и отправляет DNS-запросы (порт 53) через SSH direct-tcpip в формате DNS-over-TCP.
     *
     * Task 21.1: поддерживается только целевой порт 53. Любой другой порт
     * (включая QUIC 443) немедленно закрывает сессию UDP-in-TCP.
     */
    private suspend fun relayUdpInTcp(
        client: Socket,
        input: DataInputStream,
        output: OutputStream
    ) {
        // Task 21.2: AppLogger логирует сообщения с маркером "SOCKS5 UDP-in-TCP"
        // не чаще одного раза за сессию (флаг udpLoggedOnce в AppLogger),
        // поэтому повторные такие сообщения (другие "отклонённый порт" и т.п.)
        // не попадают ни в UI-терминал, ни в файл.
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
            // Task 21.1: прокси туннелирует только DNS (UDP/53) через DNS-over-TCP
            // через SSH. Любой другой целевой порт (включая QUIC 443) немедленно
            // закрывает сессию UDP-in-TCP: клиент (hev-socks5-tunnel) мгновенно
            // переключается на HTTPS/TCP (как Firefox через ssh -D 1080).
            if (datagram.target.port != DNS_PORT) {
                AppLogger.i(
                    TAG,
                    "SOCKS5 UDP-in-TCP: отклонённый целевой порт ${datagram.target.port}, закрытие сессии"
                )
                break
            }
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
        val opened = openChannel(client, target) ?: return null
        return try {
            val out = opened.output
            val dnsIn = DataInputStream(opened.input)
            // Удалённый DNS по TCP ожидает 2-байтовый префикс длины (RFC 1035).
            DnsTcpFraming.writeFrame(out, query)
            DnsTcpFraming.readFrame(dnsIn)
        } catch (_: Exception) {
            null
        } finally {
            activeChannels.remove(opened)
            runCatching { opened.close() }
        }
    }

    /** Открывает канал через [upstream] и регистрирует его для принудительного закрытия в stop(). */
    private fun openChannel(client: Socket, target: Socks5ConnectTarget): Socks5UpstreamChannel? {
        val opened = try {
            upstream.open(target, client)
        } catch (_: Exception) {
            null
        } ?: return null
        activeChannels.add(opened)
        return opened
    }

    /**
     * Двунаправленная перекачка байтов между локальным клиентом и upstream-каналом.
     *
     * Два направления работают в независимых корутинах: блокирующее чтение в одну сторону
     * не мешает записи в другую. Каждый прочитанный блок сразу пишется и сбрасывается
     * через [OutputStream.flush], поэтому TLS ClientHello/ServerHello не застревают в буферах.
     */
    private suspend fun relay(
        client: Socket,
        input: InputStream,
        output: OutputStream,
        channel: Socks5UpstreamChannel
    ) {
        coroutineScope {
            val finished = CompletableDeferred<Unit>()

            // Направление client -> SSH: байты из локального сокета в канал direct-tcpip.
            val clientToSsh = launch {
                try {
                    pump(input, channel.output)
                } catch (_: Exception) {
                    // Обрыв любой из сторон завершает relay и закрывает соединение.
                } finally {
                    finished.complete(Unit)
                }
            }
            // Направление SSH -> client: ответ удалённого хоста обратно в локальный сокет.
            val sshToClient = launch {
                try {
                    pump(channel.input, output)
                } catch (_: Exception) {
                    // Обрыв любой из сторон завершает relay и закрывает соединение.
                } finally {
                    finished.complete(Unit)
                }
            }

            try {
                // Ждём завершения любого направления, после чего закрываем оба.
                finished.await()
            } finally {
                // Закрытие сокета и канала разблокирует оба блокирующих read().
                withContext(NonCancellable) {
                    clientToSsh.cancel()
                    sshToClient.cancel()
                    runCatching { client.close() }
                    runCatching { channel.close() }
                }
            }
        }
    }

    /**
     * Перекачивает поток блоками фиксированного размера.
     * После каждого блока вызывается flush(): это критично для интерактивных протоколов (TLS).
     */
    private suspend fun pump(source: InputStream, sink: OutputStream) {
        val buffer = ByteArray(RELAY_BUFFER_SIZE)
        while (currentCoroutineContext().isActive) {
            val read = source.read(buffer)
            if (read < 0) return
            if (read == 0) continue
            sink.write(buffer, 0, read)
            sink.flush()
        }
    }

    private companion object {
        const val TAG = "LocalSocks5Proxy"
        const val BACKLOG = 50
        const val HANDSHAKE_TIMEOUT_MS = 10_000
        const val RELAY_BUFFER_SIZE = 64 * 1024
        // Task 21.1: буфер перекачки TCP-данных увеличен до 64 КБ (65536 байт),
        // чтобы HD-видео (YouTube/QUIC) передавалось без задержек.
        // Порт DNS: UDP-датаграммы на него переводим в DNS-over-TCP через SSH.
        const val DNS_PORT = 53
    }
}
