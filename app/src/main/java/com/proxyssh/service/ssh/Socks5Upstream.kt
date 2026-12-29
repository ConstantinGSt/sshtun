package com.proxyssh.service.ssh

import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.Session
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket

/**
 * Двунаправленный канал к удалённой цели SOCKS5-запроса.
 * В продакшене оборачивает JSch [ChannelDirectTCPIP], в тестах — локальный эхо-сокет.
 */
internal interface Socks5UpstreamChannel {
    val input: InputStream
    val output: OutputStream

    /** Закрывает канал и освобождает все связанные ресурсы. */
    fun close()
}

/**
 * Фабрика каналов к целевому хосту/порту.
 *
 * Возвращает null при любой ошибке открытия: локальный прокси обязан отправить
 * клиенту SOCKS5-ответ с ошибкой и никогда не присылать REP_SUCCEEDED до открытия канала.
 */
internal interface Socks5Upstream {
    fun open(target: Socks5ConnectTarget, client: Socket): Socks5UpstreamChannel?
}

/**
 * Продакшен-реализация: открывает SSH-канал `direct-tcpip` в активной JSch-сессии.
 *
 * ВАЖНО (Task 20.1): `connect(connectTimeoutMs)` синхронно дожидается подтверждения
 * открытия канала удалённой стороной, поэтому успешный ответ SOCKS5 клиенту уходит
 * только после реального установления двунаправленного канала.
 */
internal class JschSocks5Upstream(
    private val session: Session,
    private val connectTimeoutMs: Int,
    private val bindHost: String
) : Socks5Upstream {

    override fun open(target: Socks5ConnectTarget, client: Socket): Socks5UpstreamChannel? {
        var opened: ChannelDirectTCPIP? = null
        return try {
            val channel = session.openChannel("direct-tcpip") as ChannelDirectTCPIP
            opened = channel
            // Адрес/порт цели: для домена JSch передаст его на SSH-сервер для резолвинга.
            channel.setHost(target.host)
            channel.setPort(target.port)
            // Исходный адрес/порт клиента (для логов SSH-сервера), только loopback.
            channel.setOrgIPAddress(client.inetAddress?.hostAddress ?: bindHost)
            channel.setOrgPort(client.port)
            channel.connect(connectTimeoutMs)
            if (!channel.isConnected) {
                runCatching { channel.disconnect() }
                null
            } else {
                JschUpstreamChannel(channel)
            }
        } catch (_: Exception) {
            // Не логируем host/port/исключение целиком: адрес сервера может быть чувствительным.
            runCatching { opened?.disconnect() }
            null
        }
    }

    private class JschUpstreamChannel(
        private val channel: ChannelDirectTCPIP
    ) : Socks5UpstreamChannel {
        override val input: InputStream
            get() = channel.inputStream
        override val output: OutputStream
            get() = channel.outputStream

        override fun close() {
            runCatching { channel.disconnect() }
        }
    }
}
