package com.proxyssh.service.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.proxyssh.MainActivity
import com.proxyssh.R
import com.proxyssh.data.crypto.AndroidKeystoreSecretVaultManager
import com.proxyssh.data.db.ProxySshDatabase
import com.proxyssh.data.geoip.GeoIpRouter
import com.proxyssh.data.repository.RoomServerRepository
import com.proxyssh.domain.models.ConnectionStatus
import com.proxyssh.domain.models.ServerSecret
import com.proxyssh.domain.repository.ServerRepository
import com.proxyssh.service.dns.LocalDnsProxy
import com.proxyssh.service.network.AndroidNetworkMonitor
import com.proxyssh.service.network.TunnelDiagnostics
import com.proxyssh.service.network.TunnelDiagnosticsState
import com.proxyssh.service.ssh.SshConnectionSupervisor
import com.proxyssh.service.ssh.SshTunnelManager
import com.proxyssh.ui.locale.LanguageManager
import com.proxyssh.util.AppLogger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Фоновый VPN-сервис (Task 5.3).
 *
 * Связывает все сетевые компоненты:
 * - [SshTunnelManager] + [SshConnectionSupervisor] поднимают SSH и локальный SOCKS5 (127.0.0.1:10808)
 *   с автопереподключением и Kill-Switch (TUN не опускается при реконнекте);
 * - [LocalDnsProxy] слушает UDP 127.0.0.1:1053 и шлёт DNS-over-TCP через SOCKS5/SSH;
 * - [HevSocks5TunnelEngine] (нативный hev-socks5-tunnel) перенаправляет пакеты из TUN в SOCKS5;
 * - [VpnService.Builder] задаёт маршруты «весь мир, кроме RU/IR» из [GeoIpRouter],
 *   DNS 1.1.1.1 и исключает собственный процесс из TUN (защита от петли SSH).
 *
 * Сервис работает в режиме ForegroundService с постоянным уведомлением и кнопкой «Отключить».
 */
class SshVpnService : VpnService() {

    // Scope сервиса: оркестрация на главном потоке, сетевые операции уходят на Dispatchers.IO
    // внутри соответствующих компонентов.
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    // Сериализует захват/освобождение сетевых ресурсов (TUN, tun2socks, DNS, SSH).
    private val lifecycleMutex = Mutex()

    private val repository: ServerRepository by lazy {
        val appContext = applicationContext
        val dao = ProxySshDatabase.getInstance(appContext).serverProfileDao()
        val vault = AndroidKeystoreSecretVaultManager(appContext)
        RoomServerRepository(dao, vault)
    }

    private var connectJob: Job? = null
    private var disconnectJob: Job? = null
    private var statusCollectJob: Job? = null
    // Task 18.2: фоновая автодиагностика связи после поднятия VPN.
    private var diagnosticsJob: Job? = null
    private var supervisor: SshConnectionSupervisor? = null
    private var localDnsProxy: LocalDnsProxy? = null
    private var hevTunnelEngine: HevSocks5TunnelEngine? = null

    // fd, ещё не переданный движку: нужно закрыть вручную при ошибке запуска hev-socks5-tunnel.
    private var pendingTunFd: Int = -1

    override fun onCreate() {
        super.onCreate()
        // Инициализируем файловый лог как можно раньше, чтобы фиксировать весь жизненный цикл сервиса.
        AppLogger.init(applicationContext)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> {
                val profileId = intent.getLongExtra(EXTRA_PROFILE_ID, INVALID_PROFILE_ID)
                if (profileId <= 0L) {
                    AppLogger.e(TAG, "Получен ACTION_CONNECT без корректного profileId")
                    stopSelf()
                    return START_NOT_STICKY
                }

                // Защитная проверка: VPN-сервис нельзя запускать без системного согласия.
                // Обычно prepare() вызывается в Activity, но сервис защищаем от прямого/ошибочного старта.
                val consentIntent = prepare(this)
                if (consentIntent != null) {
                    AppLogger.e(TAG, "VPN-разрешение не выдано (VpnService.prepare() вернул Intent). Сервис не будет запущен.")
                    updateConnectionStatus(ConnectionStatus.DISCONNECTED)
                    stopSelf()
                    return START_NOT_STICKY
                }

                AppLogger.i(TAG, "Получен ACTION_CONNECT (profileId=$profileId): запуск foreground VPN-сервиса")
                // Foreground-требование Android: startForeground должен быть вызван сразу.
                try {
                    startForeground(
                        NOTIFICATION_ID,
                        buildNotification(ConnectionStatus.CONNECTING)
                    )
                } catch (e: Exception) {
                    // На Android 13+ при отсутствии POST_NOTIFICATIONS/ограничениях FGS возможен сбой.
                    // Логируем причину, чтобы она была видна в окне логов и в файле Downloads.
                    AppLogger.e(TAG, "Не удалось запустить foreground-сервис: ${e.javaClass.simpleName}: ${e.message ?: "без сообщения"}", e)
                    updateConnectionStatus(ConnectionStatus.DISCONNECTED)
                    stopSelf()
                    return START_NOT_STICKY
                }
                handleConnect(profileId)
            }
            ACTION_DISCONNECT -> {
                AppLogger.i(TAG, "Получен ACTION_DISCONNECT")
                handleDisconnect()
            }
            else -> {
                // Неизвестный/пустой intent: не оставляем висящий сервис.
                AppLogger.w(TAG, "Получен неизвестный intent action, сервис будет остановлен")
                handleDisconnect()
            }
        }
        // Не перезапускаем сервис системой без явного согласия пользователя и секретов.
        return START_NOT_STICKY
    }

    /** Система отозвала VPN (запущен другой VPN или пользователь отключил в настройках). */
    override fun onRevoke() {
        AppLogger.w(TAG, "Система отозвала VPN-разрешение (onRevoke)")
        handleDisconnect()
        super.onRevoke()
    }

    override fun onDestroy() {
        // Гарантированно освобождаем TUN/fd/сокеты при уничтожении сервиса.
        connectJob?.cancel()
        disconnectJob?.cancel()
        statusCollectJob?.cancel()
        diagnosticsJob?.cancel()
        diagnosticsJob = null
        // Сбрасываем результат диагностики, чтобы UI не показывал данные старой сессии.
        TunnelDiagnosticsState.reset()
        // Порядок как в releaseResourcesLocked: супервизор -> туннель -> DNS -> TUN.
        runCatching { supervisor?.close() }
        supervisor = null
        runCatching { hevTunnelEngine?.stop() }
        hevTunnelEngine = null
        runCatching { localDnsProxy?.stop() }
        localDnsProxy = null
        closePendingTunFd()
        serviceScope.cancel()
        _connectionStatus.value = ConnectionStatus.DISCONNECTED
        super.onDestroy()
    }

    private fun handleConnect(profileId: Long) {
        // Новое подключение отменяет предыдущее отключение и старую попытку connect.
        disconnectJob?.cancel()
        connectJob?.cancel()
        connectJob = serviceScope.launch {
            lifecycleMutex.withLock {
                // Пересоздаём ресурсы с нуля: старый туннель мог остаться от прошлой сессии.
                releaseResourcesLocked()
                updateConnectionStatus(ConnectionStatus.CONNECTING)
                try {
                    connectInternal(profileId)
                } catch (e: CancellationException) {
                    // Отмена (новый connect/disconnect): корректно освобождаем частичные ресурсы.
                    AppLogger.w(TAG, "Подключение отменено, освобождаем ресурсы")
                    withContext(NonCancellable) {
                        releaseResourcesLocked()
                        updateConnectionStatus(ConnectionStatus.DISCONNECTED)
                    }
                    throw e
                } catch (e: Exception) {
                    // Детали ошибки пишем в AppLogger (санитайзер маскирует секреты/IP).
                    // В системный logcat секреты/адреса не выводим.
                    AppLogger.e(TAG, "Ошибка подключения VPN: ${e.javaClass.simpleName}: ${e.message ?: "без сообщения"}", e)
                    withContext(NonCancellable) {
                        releaseResourcesLocked()
                        updateConnectionStatus(ConnectionStatus.DISCONNECTED)
                        stopForegroundCompat()
                    }
                    stopSelf()
                }
            }
        }
    }

    private fun handleDisconnect() {
        connectJob?.cancel()
        disconnectJob?.cancel()
        disconnectJob = serviceScope.launch {
            lifecycleMutex.withLock {
                AppLogger.i(TAG, "Отключение VPN: освобождение ресурсов")
                releaseResourcesLocked()
                updateConnectionStatus(ConnectionStatus.DISCONNECTED)
                stopForegroundCompat()
                AppLogger.i(TAG, "VPN остановлен")
            }
            stopSelf()
        }
    }

    private suspend fun connectInternal(profileId: Long) {
        AppLogger.i(TAG, "Шаг 1/6: загрузка профиля и секрета из хранилища")
        // 1. Загружаем профиль и расшифрованный секрет из Room/Vault (операции уже на IO).
        val profile = repository.getProfile(profileId)
            ?: throw IllegalStateException("Профиль не найден")
        val rawSecret = repository.getSecret(profileId)
            ?: throw IllegalStateException("Секрет профиля не найден")
        val secret = ServerSecret.decode(rawSecret)
        AppLogger.i(TAG, "Профиль и секрет загружены (authType=${profile.authType}, locked=${profile.isLocked})")

        // 2. Офлайн GeoIP: маршруты «весь мир, кроме RU и IR» (чтение assets на Dispatchers.IO).
        // Делаем заранее, чтобы к моменту поднятия TUN маршруты уже были готовы.
        AppLogger.i(TAG, "Шаг 2/6: загрузка GeoIP-маршрутов (исключение RU/IR)")
        val geoIpRouter = GeoIpRouter.load(applicationContext)
        AppLogger.i(TAG, "GeoIP-маршруты готовы (ipv4=${geoIpRouter.allowedRoutes.ipv4Routes.size}, ipv6=${geoIpRouter.allowedRoutes.ipv6Routes.size})")

        // 3. Сначала поднимаем SSH и локальный SOCKS5 (127.0.0.1:10808).
        // ВАЖНО (Task 11.1): TUN/tun2socks запускаем только после того, как SOCKS5 реально слушает,
        // иначе движок стартует без апстрима и соединение падает на старте.
        AppLogger.i(TAG, "Шаг 3/6: запуск SSH-туннеля и локального SOCKS5 (127.0.0.1:10808)")
        val tunnel = SshTunnelManager(
            ioDispatcher = Dispatchers.IO,
            localSocksHost = SshTunnelManager.DEFAULT_SOCKS_HOST,
            localSocksPort = SshTunnelManager.DEFAULT_SOCKS_PORT,
            serverRepository = repository
            // Task 20.1: protect()-обёртка сокета SSH убрана (TUN ещё не создан до establish());
            // петля маршрутизации исключена через addDisallowedApplication(packageName).
        )
        val connectionSupervisor = SshConnectionSupervisor(
            tunnel = tunnel,
            networkMonitor = AndroidNetworkMonitor(applicationContext),
            ioDispatcher = Dispatchers.IO
        )
        supervisor = connectionSupervisor

        // Первичное подключение: ошибка пробрасывается и приводит к остановке сервиса.
        connectionSupervisor.connect(profile, secret)
        // Явно проверяем, что локальный SOCKS5-порт действительно слушается, прежде чем идти дальше.
        ensureSocksPortListening(
            host = SshTunnelManager.DEFAULT_SOCKS_HOST,
            port = SshTunnelManager.DEFAULT_SOCKS_PORT
        )
        AppLogger.i(TAG, "Локальный SOCKS5 подтверждён: ${SshTunnelManager.DEFAULT_SOCKS_HOST}:${SshTunnelManager.DEFAULT_SOCKS_PORT} слушает")

        // 4. Локальный DNS-прокси (UDP 127.0.0.1:1053 -> DNS-over-TCP через SOCKS5 10808).
        // Запускаем только после готовности SOCKS5, т.к. прокси шлёт DNS именно через него.
        AppLogger.i(TAG, "Шаг 4/6: запуск локального DNS-прокси (127.0.0.1:1053 -> DNS-over-TCP через SOCKS5)")
        val dnsProxy = LocalDnsProxy(
            bindHost = LocalDnsProxy.DEFAULT_BIND_HOST,
            bindPort = LocalDnsProxy.DEFAULT_BIND_PORT,
            socksHost = LocalDnsProxy.DEFAULT_SOCKS_HOST,
            socksPort = LocalDnsProxy.DEFAULT_SOCKS_PORT,
            upstreamDnsHost = DNS_SERVER,
            upstreamDnsPort = LocalDnsProxy.DEFAULT_UPSTREAM_DNS_PORT,
            ioDispatcher = Dispatchers.IO
        )
        // Поле присваиваем до старта, чтобы отмена корутины всё равно остановила прокси.
        localDnsProxy = dnsProxy
        withContext(Dispatchers.IO) { dnsProxy.start() }

        // 5. Только теперь поднимаем TUN: SOCKS5 и DNS уже готовы принимать трафик.
        // С этого момента пакеты идут в TUN, поэтому движок должен стартовать сразу после establish().
        AppLogger.i(TAG, "Шаг 5/6: создание TUN-интерфейса через VpnService.Builder")
        // Переменная nullable, чтобы после detachFd() обнулить ссылку на ParcelFileDescriptor
        // и исключить повторное закрытие уже переданного движку fd (Task 14.1).
        var vpnInterface: ParcelFileDescriptor? = establishTunInterface(geoIpRouter)
            ?: throw IllegalStateException("Не удалось поднять TUN-интерфейс")
        AppLogger.i(TAG, "TUN-интерфейс создан")

        // Владение fd передаём Go-движку через detachFd, чтобы Android не закрыл его сам.
        // Безопасный вызов нужен, т.к. Kotlin не делает smart-cast для изменяемого nullable var.
        val tunFd = vpnInterface?.detachFd()
            ?: throw IllegalStateException("TUN-интерфейс недоступен для detachFd")
        // После detach fd принадлежит только нам/движку — обнуляем ссылку на PFD.
        vpnInterface = null
        pendingTunFd = tunFd
        AppLogger.i(TAG, "TUN fd получен через detachFd (fd=$tunFd), ссылка ParcelFileDescriptor обнулена")

        // 6. hev-socks5-tunnel: TUN fd -> локальный SOCKS5 127.0.0.1:10808.
        // Task 17.2: заменили падавший Go-движок libgojni.so на нативный C-движок hev-socks5-tunnel.
        AppLogger.i(TAG, "Шаг 6/6: запуск hev-socks5-tunnel (TUN -> SOCKS5 127.0.0.1:10808)")
        val engine = HevSocks5TunnelEngine(
            context = applicationContext,
            mtu = HevSocks5TunnelEngine.DEFAULT_MTU,
            socksHost = SshTunnelManager.DEFAULT_SOCKS_HOST,
            socksPort = SshTunnelManager.DEFAULT_SOCKS_PORT
        )
        // Аналогично: при отмене cleanup увидит движок и вызовет stop().
        hevTunnelEngine = engine
        withContext(Dispatchers.IO) { engine.start(tunFd) }
        // Движок успешно запущен и теперь владеет fd (закроет его в stop()) — вручную не закрываем.
        pendingTunFd = -1
        AppLogger.i(TAG, "hev-socks5-tunnel запущен")

        // Зеркалируем статус супервизора (CONNECTED/RECONNECTING/DISCONNECTED) в UI и уведомление.
        updateConnectionStatus(connectionSupervisor.connectionStatus.value)
        statusCollectJob = serviceScope.launch {
            connectionSupervisor.connectionStatus.collect { status ->
                updateConnectionStatus(status)
            }
        }
        AppLogger.i(TAG, "Подключение завершено: VPN активен")

        // Task 18.2: автоматическая диагностика связи сразу после поднятия VPN.
        // Запускаем отдельной корутиной, чтобы не задерживать завершение подключения.
        diagnosticsJob?.cancel()
        diagnosticsJob = serviceScope.launch {
            AppLogger.i(TAG, "Автозапуск диагностики связи после поднятия VPN")
            TunnelDiagnosticsState.run(TunnelDiagnostics.forAndroid(applicationContext))
        }
    }

    /**
     * Проверяет, что локальный SOCKS5-порт реально слушается после запуска SSH-туннеля.
     *
     * Это защита от гонки/скрытого сбоя старта: прежде чем поднимать TUN и tun2socks,
     * убеждаемся, что апстрим 127.0.0.1:10808 доступен. Сокет открывается только на loopback
     * и сразу закрывается; данные не отправляются.
     */
    private suspend fun ensureSocksPortListening(host: String, port: Int) {
        withContext(Dispatchers.IO) {
            val socket = Socket()
            try {
                socket.connect(InetSocketAddress(host, port), SOCKS_PORT_CHECK_TIMEOUT_MS)
            } catch (e: Exception) {
                // Не логируем адрес как чувствительный пользовательский ввод (это фиксированный loopback),
                // но пишем причину для диагностики.
                AppLogger.e(TAG, "Проверка локального SOCKS5-порта не пройдена: ${e.javaClass.simpleName}: ${e.message ?: "без сообщения"}", e)
                throw IllegalStateException("Локальный SOCKS5-прокси не слушает $host:$port", e)
            } finally {
                runCatching { socket.close() }
            }
        }
    }

    /**
     * Формирует VpnService.Builder по требованиям AGENTS.md:
     * маршруты из GeoIP (без RU/IR), DNS 1.1.1.1, исключение своего процесса.
     *
     * ВАЖНО (Task 10.1): точный инвертированный список маршрутов для RU/IR слишком велик
     * (десятки тысяч записей, > 3 МБ) и вызывает TransactionTooLargeException в Binder.
     * Поэтому используем два безопасных режима:
     * - API 33+: addRoute(0.0.0.0/0, ::/0) + excludeRoute() для укрупнённых RU/IR CIDR.
     * - API 26-32: инвертированные разрешённые маршруты, но построенные из укрупнённых
     *   исключений (/16 для IPv4, /32 для IPv6), чтобы общее число маршрутов было < 3000.
     */
    private fun establishTunInterface(router: GeoIpRouter): ParcelFileDescriptor? {
        AppLogger.i(TAG, "Настройка VpnService.Builder: MTU=${HevSocks5TunnelEngine.DEFAULT_MTU}, DNS=$DNS_SERVER, маршруты без RU/IR")
        val builder = Builder()
            .setSession(LanguageManager.localizedContext(this).getString(R.string.app_name))
            .setMtu(HevSocks5TunnelEngine.DEFAULT_MTU)
            // Виртуальные адреса внутри TUN (пакетов от них ждёт tun2socks).
            .addAddress(VPN_ADDRESS_V4, VPN_ADDRESS_V4_PREFIX)
            .addAddress(VPN_ADDRESS_V6, VPN_ADDRESS_V6_PREFIX)
            // Публичный DNS: запросы уходят в TUN, а не провайдеру.
            .addDnsServer(DNS_SERVER)

        val totalRoutesApplied: Int
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // API 33+: нативные исключения маршрутов — самый компактный и точный вариант.
            builder.addRoute("0.0.0.0", 0)
            builder.addRoute("::", 0)

            val excluded = router.coarsenedExcludedRoutes
            excluded.ipv4Routes.forEach { prefix ->
                // android.net.IpPrefix (API 33) — отдельный класс платформы, не наш IpPrefix.
                builder.excludeRoute(android.net.IpPrefix(prefix.toInetAddress(), prefix.prefixLength))
            }
            excluded.ipv6Routes.forEach { prefix ->
                builder.excludeRoute(android.net.IpPrefix(prefix.toInetAddress(), prefix.prefixLength))
            }
            totalRoutesApplied = 2 + excluded.totalRouteCount
            AppLogger.i(
                TAG,
                "Режим маршрутизации: API>=33 excludeRoute. " +
                    "Базовые маршруты=2 (0.0.0.0/0, ::/0), " +
                    "исключения RU/IR: ipv4=${excluded.ipv4Routes.size}, ipv6=${excluded.ipv6Routes.size}, " +
                    "всего записей=${totalRoutesApplied}"
            )
        } else {
            // API 26-32: excludeRoute недоступен, используем инвертированные маршруты,
            // вычисленные из укрупнённых исключений (лимит детализации /16 и /32).
            val routes = router.coarsenedAllowedRoutes
            routes.ipv4Routes.forEach { prefix ->
                builder.addRoute(prefix.addressString, prefix.prefixLength)
            }
            routes.ipv6Routes.forEach { prefix ->
                builder.addRoute(prefix.addressString, prefix.prefixLength)
            }
            totalRoutesApplied = routes.totalRouteCount
            AppLogger.i(
                TAG,
                "Режим маршрутизации: API<33 инвертированные маршруты (coarsened). " +
                    "ipv4=${routes.ipv4Routes.size}, ipv6=${routes.ipv6Routes.size}, " +
                    "всего маршрутов=${totalRoutesApplied}"
            )
        }

        // Критично (security): исключаем свой процесс, чтобы SSH и tun2socks шли напрямую,
        // а не заворачивались обратно в TUN (иначе петля и мгновенный обрыв).
        try {
            builder.addDisallowedApplication(packageName)
            AppLogger.i(TAG, "Собственный пакет исключён из VPN (защита от петли)")
        } catch (_: PackageManager.NameNotFoundException) {
            AppLogger.e(TAG, "Не удалось исключить пакет приложения из VPN")
            throw IllegalStateException("Не удалось исключить пакет приложения из VPN")
        }

        // Логируем итог перед establish(): это ключевая диагностика для TransactionTooLargeException.
        AppLogger.i(TAG, "Итоговое число маршрутов перед Builder.establish(): $totalRoutesApplied")
        val fd = builder.establish()
        if (fd == null) {
            // На Android это обычно означает отсутствие VPN-разрешения или конфликт с другим VPN.
            val consentMissing = prepare(this) != null
            if (consentMissing) {
                AppLogger.e(TAG, "VpnService.Builder.establish() вернул null: VPN-разрешение отсутствует (prepare() != null)")
            } else {
                AppLogger.e(TAG, "VpnService.Builder.establish() вернул null: возможен конфликт с другим VPN или отказ системы")
            }
        } else {
            AppLogger.i(TAG, "VpnService.Builder.establish() успешно вернул TUN fd")
        }
        return fd
    }

    /** Освобождает все сетевые ресурсы; вызывается под lifecycleMutex. */
    private suspend fun releaseResourcesLocked() {
        // Task 18.2: отменяем диагностику и сбрасываем её результат при переподключении/отключении.
        diagnosticsJob?.cancel()
        diagnosticsJob = null
        TunnelDiagnosticsState.reset()

        statusCollectJob?.cancel()
        statusCollectJob = null

        // 1. Task 18.1: СНАЧАЛА останавливаем супервизор SSH, чтобы он не запускал
        // автоматический реконнект, пока мы выключаем VPN.
        val existingSupervisor = supervisor
        supervisor = null
        if (existingSupervisor != null) {
            withContext(NonCancellable) {
                runCatching { existingSupervisor.shutdown() }
            }
        }

        // 2. Останавливаем hev-socks5-tunnel (перестаёт читать TUN), но пока НЕ закрываем TUN fd:
        // его закроем последним шагом, после остановки DNS-прокси.
        val engine = hevTunnelEngine
        hevTunnelEngine = null
        var engineOwnedTunFd = -1
        if (engine != null) {
            // stopTunnelOnly() синхронно джойнит нативный поток — уводим с Main на IO.
            val engineStarted = engine.isStarted
            withContext(Dispatchers.IO) { runCatching { engine.stopTunnelOnly() } }
            if (engineStarted) {
                // Забираем fd у движка, чтобы закрыть его строго последним шагом.
                engineOwnedTunFd = engine.takeOwnedTunFd()
                pendingTunFd = -1
            }
        }

        // 3. Останавливаем локальный DNS-прокси (UDP 127.0.0.1:1053).
        val dnsProxy = localDnsProxy
        localDnsProxy = null
        if (dnsProxy != null) {
            runCatching { dnsProxy.stop() }
        }

        // 4. TUN закрываем последним: сначала pending fd (если движок не стартовал),
        // затем fd, который принадлежал hev-socks5-tunnel.
        closePendingTunFd()
        if (engineOwnedTunFd >= 0) {
            runCatching { ParcelFileDescriptor.adoptFd(engineOwnedTunFd).close() }
                .onFailure { t ->
                    AppLogger.w(
                        TAG,
                        "Не удалось закрыть TUN fd=$engineOwnedTunFd: ${t.javaClass.simpleName}",
                        t
                    )
                }
        }
    }

    private fun closePendingTunFd() {
        val fd = pendingTunFd
        pendingTunFd = -1
        if (fd >= 0) {
            runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
        }
    }

    private fun updateConnectionStatus(status: ConnectionStatus) {
        _connectionStatus.value = status
        // notify() может быть недоступен без POST_NOTIFICATIONS на Android 13+.
        runCatching {
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(NOTIFICATION_ID, buildNotification(status))
        }
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(NOTIFICATION_CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            LanguageManager.localizedContext(this).getString(R.string.vpn_notification_channel),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            // Внутри apply `this` — это NotificationChannel, поэтому явно берём контекст сервиса.
            description = LanguageManager.localizedContext(this@SshVpnService)
                .getString(R.string.vpn_notification_channel_description)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(status: ConnectionStatus): Notification {
        val disconnectIntent = Intent(this, SshVpnService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val disconnectPendingIntent = PendingIntent.getService(
            this,
            DISCONNECT_REQUEST_CODE,
            disconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val contentIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPendingIntent = PendingIntent.getActivity(
            this,
            CONTENT_REQUEST_CODE,
            contentIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_notification)
            .setContentTitle(LanguageManager.localizedContext(this).getString(R.string.vpn_notification_title))
            .setContentText(LanguageManager.localizedContext(this).getString(status.labelRes()))
            .setContentIntent(contentPendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(
                R.drawable.ic_vpn_notification,
                LanguageManager.localizedContext(this).getString(R.string.vpn_notification_disconnect),
                disconnectPendingIntent
            )
            .build()
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun ConnectionStatus.labelRes(): Int = when (this) {
        ConnectionStatus.DISCONNECTED -> R.string.status_disconnected
        ConnectionStatus.CONNECTING -> R.string.status_connecting
        ConnectionStatus.CONNECTED -> R.string.status_connected
        ConnectionStatus.RECONNECTING -> R.string.status_reconnecting
    }

    companion object {
        private const val TAG = "SshVpnService"
        const val ACTION_CONNECT = "com.proxyssh.action.CONNECT"
        const val ACTION_DISCONNECT = "com.proxyssh.action.DISCONNECT"
        const val EXTRA_PROFILE_ID = "com.proxyssh.extra.PROFILE_ID"

        private const val INVALID_PROFILE_ID = -1L
        private const val NOTIFICATION_CHANNEL_ID = "proxyssh_vpn"
        private const val NOTIFICATION_ID = 1001
        private const val DISCONNECT_REQUEST_CODE = 1002
        private const val CONTENT_REQUEST_CODE = 1003
        // Таймаут проверки, что локальный SOCKS5-порт реально слушает перед стартом TUN/tun2socks.
        private const val SOCKS_PORT_CHECK_TIMEOUT_MS = 2_000

        // Публичный DNS (запросы заворачиваются в TUN/tun2socks).
        private const val DNS_SERVER = "1.1.1.1"
        // Внутренние адреса VPN-интерфейса.
        private const val VPN_ADDRESS_V4 = "10.0.0.2"
        private const val VPN_ADDRESS_V4_PREFIX = 32
        private const val VPN_ADDRESS_V6 = "fd00::2"
        private const val VPN_ADDRESS_V6_PREFIX = 128

        // Единый наблюдаемый статус для UI (MainViewModel).
        private val _connectionStatus = MutableStateFlow(ConnectionStatus.DISCONNECTED)
        val connectionStatus: StateFlow<ConnectionStatus> = _connectionStatus.asStateFlow()
    }
}
