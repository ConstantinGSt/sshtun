# SECURITY_AUDIT.md — Аудит сетевой безопасности (Pre-v1.0)

[English](SECURITY_AUDIT.md) | **Русский**

Дата аудита: 2026-12-29  
Область: `app/build.gradle.kts`, `app/src/main/AndroidManifest.xml`, все production-файлы `app/src/main/java/**/*.kt`.

## 1. Методика

Проведён статический аудит:
- зависимостей Gradle (прямых и локальных AAR) на предмет телеметрии/аналитики/рекламы/crash-reporting;
- разрешений и компонентов `AndroidManifest.xml`;
- исходного кода на сетевые вызовы (`Socket`, `DatagramSocket`, `InetAddress`, `HttpURLConnection`, `OkHttp`, `WebView`, DNS/HTTP API и т.п.);
- использования SSH-каналов JSch (подтверждение режима «только туннель», аналог `ssh -N`);
- захардкоженных URL/IP-литералов в production-коде.

Дополнительно в код добавлен in-process монитор сетевых событий (`AppLogger` + `TunnelDiagnostics`), а в unit-тестах — автоматическая проверка отсутствия запрещённых внешних URL/IP/маркеров трекеров и запрещённых SSH-каналов.

## 2. Зависимости (app/build.gradle.kts)

Проверенные зависимости:
- `androidx.core:core-ktx`, `androidx.lifecycle:*`, `androidx.activity:activity-compose` — базовые AndroidX.
- Compose BOM + `ui/material3` — UI.
- `androidx.room:*` + KSP — локальная БД профилей.
- `androidx.security:security-crypto` — локальное хранение секретов (Android Keystore).
- `com.github.mwiede:jsch:0.2.21` — SSH-клиент.
- `hev-socks5-tunnel.aar` (локальный файл `app/libs/hev-socks5-tunnel.aar`) — нативный TUN->SOCKS5 движок.
- `com.maxmind.db:maxmind-db` — чтение локальной GeoIP-базы (`.mmdb`) офлайн.
- `org.bouncycastle:bcprov-jdk18on` — криптопровайдер Ed25519.

**Результат:** библиотек телеметрии, аналитики, рекламы, crash-reporting, remote-config, пуш-трекинга **не обнаружено**.  
Отсутствуют: Firebase/Crashlytics/Analytics, Google Analytics/Measurement, Sentry, AppMetrica, AppsFlyer, Facebook SDK, Amplitude, Mixpanel, New Relic, Bugsnag, Datadog RUM, OkHttp/Retrofit (как отдельные сетевые SDK), AdMob/ads SDK.

## 3. Разрешения и компоненты (AndroidManifest.xml)

Разрешения:
- `android.permission.INTERNET` — требуется для исходящего SSH к серверу пользователя.
- `android.permission.ACCESS_NETWORK_STATE` — мониторинг сети для реконнекта.
- `android.permission.FOREGROUND_SERVICE` — foreground VPN-сервис.
- `android.permission.POST_NOTIFICATIONS` — уведомление foreground-сервиса (Android 13+).

Компоненты:
- `MainActivity` (exported=true, только `MAIN/LAUNCHER`).
- `SshVpnService` (`android.net.VpnService`, exported=false, `BIND_VPN_SERVICE`).

**Результат:** опасных/лишних разрешений (SMS, контакты, геолокация, камера, микрофон, телефон, Bluetooth scan и т.п.) нет. Экспортирован только launcher-activity; VPN-сервис не экспортирован.

## 4. Реестр сетевых соединений приложения

| # | Компонент | Назначение | Протокол | Куда идёт | Когда | Примечание безопасности |
|---|---|---|---|---|---|---|
| 1 | `SshTunnelManager` / JSch | SSH-подключение к выбранному серверу | TCP + SSH | **строго `profile.host:profile.port`** (адрес/порт из профиля пользователя) | Только при старте подключения/реконнекте | Реальный адрес маскируется в логах/мониторе (`[USER_SSH_SERVER]`). Секреты (пароль/ключ/passphrase) в JSch передаются только из памяти. |
| 2 | `LocalDnsProxy` | Приём DNS-запросов от TUN | UDP (loopback) | `127.0.0.1:1053` (bind/listen) | Пока активен VPN | Слушает только loopback, не доступен из сети. |
| 3 | `LocalDnsProxy` -> `Socks5ClientProtocol` | Транспорт DNS-запроса внутри туннеля | TCP (loopback) + SOCKS5 CONNECT + DNS-over-TCP | `127.0.0.1:10808` (локальный SOCKS5) и далее **через SSH** к `1.1.1.1:53` | На каждый DNS-запрос от TUN | Прямого UDP DNS во внешнюю сеть нет. DNS-резолв для upstream не выполняется локально: используется IP `1.1.1.1`. |
| 4 | `TunnelDiagnostics` (`Socks5HttpsProbe`) | Проверка связности через туннель | TCP (loopback) + SOCKS5 CONNECT + TLS/HTTPS | `127.0.0.1:10808` и далее **через SSH** к `https://google.com:443` | Автоматически после успешного поднятия VPN и вручную по кнопке «Тест связи (Ping)» | Прямого внешнего сокета приложения к google.com нет; запрос идёт только через локальный SOCKS5/SSH. Домен передаётся как SOCKS5 ATYP_DOMAIN. |
| 5 | `TunnelDiagnostics` (системная проверка) | Проверка доступности сети/DNS системным стеком | System API (`ConnectivityManager`, `InetAddress.getAllByName`) | Системный resolver/сеть ОС (не прямой сокет приложения к произвольному хосту) | Только во время диагностики | Используется только для статуса UI/лога; не отправляет пользовательские данные. |

### Что отсутствует (по результату аудита)
- Нет HTTP(S) клиентов/SDK (OkHttp/Retrofit/Ktor/WebView/Cronet/Firebase Networking).
- Нет фоновой отправки аналитики, метрик, crash dump, идентификаторов устройства.
- Нет прямых DNS-запросов в обход туннеля из кода приложения (DNS идёт через `LocalDnsProxy` -> SOCKS5 -> SSH -> `1.1.1.1:53`).
- Нет произвольных исходящих соединений к хостам, кроме выбранного SSH-сервера и проверочного `google.com` через туннель.

## 5. Режим SSH: строго только туннель (аналог `ssh -N`)

Аудит production-кода подтверждает, что приложение использует SSH **только** для проброса TCP-соединений (port forwarding) и **не может** выполнять команды на сервере или передавать файлы.

Факты по коду:
- `SshTunnelManager.kt` создаёт SSH-сессию JSch (`getSession` + `connect`) и поднимает только локальный SOCKS5-прокси (`LocalSocks5Proxy` на `127.0.0.1:10808`). Никаких команд/скриптов/PTY не вызывается.
- `Socks5Upstream.kt` (`JschSocks5Upstream`) открывает исключительно канал `session.openChannel("direct-tcpip")` для каждого SOCKS5 CONNECT-запроса. Это forwarding-канал TCP-потока (данные пользователя идут через туннель).
- В `app/src/main/java` **отсутствуют** вызовы `openChannel("exec")`, `openChannel("shell")`, `openChannel("sftp")`, `openChannel("subsystem")`.
- В `app/src/main/java` **отсутствуют** классы/вызовы JSch `ChannelExec`, `ChannelShell`, `ChannelSftp`, `ChannelSubsystem`.
- В `app/src/main/java` **отсутствуют** локальные запуски процессов (`Runtime.getRuntime()`, `ProcessBuilder`) для выполнения shell-команд.

Итог: функционально это режим port-forwarding only (аналог `ssh -N -D 127.0.0.1:10808`), без remote exec/shell/SFTP.

## 6. Защита от утечек и петли маршрутизации

- `SshVpnService.Builder.addDisallowedApplication(packageName)` — собственный трафик приложения исключён из TUN (исключает петлю SSH).
- DNS в VPN назначается как `1.1.1.1`; локальный `LocalDnsProxy` обрабатывает DNS и отправляет его по TCP через SOCKS5/SSH (защита от UDP DNS leak).
- `hev-socks5-tunnel` настроен на локальный SOCKS5 (`127.0.0.1:10808`, `udp: tcp` в конфиге).
- GeoIP bypass: маршруты RU/IR исключаются (трафик RU/IR идёт напрямую, остальной — в туннель), что соответствует требованию проекта.
- Логи санитизируются (`AppLogger.sanitize`): маскируются пароли/passphrase/секреты/приватные ключи/реальные IP.

## 7. Монитор исходящих соединений

В `AppLogger` добавлен in-process монитор:
- `recordNetworkEvent(...)` — регистрирует ожидаемые сетевые события (санитизированно);
- `networkEventsSnapshot()` / `networkEventsSummaryText()` — сводка для диагностики;
- реальные адреса пользовательского SSH-сервера не пишутся в лог/сводку (маска `[USER_SSH_SERVER]`);
- `TunnelDiagnostics` в конце проверки пишет сводку монитора (`unexpected=0` при нормальной работе).

Это не сетевой перехват ОС, а контролируемая инструментализация точек исходящих соединений самого приложения (SSH connect, loopback SOCKS5, DNS-over-SSH, HTTPS probe).

## 8. Автоматические проверки

Добавлены/используются unit-тесты:
- `app/src/test/java/com/proxyssh/util/NetworkSecurityAuditTest.kt` — сканирует production-код/манифест/gradle-конфиги на:
  - запрещённые внешние URL/IP-литералы (кроме `127.0.0.1/::1`, `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9` и проверочного `google.com`);
  - маркеры телеметрии/аналитики/рекламы/crash-reporting SDK;
  - запрещённые SSH-каналы (`exec`, `shell`, `sftp`, `subsystem`) и запрещённые JSch API (`ChannelExec/ChannelShell/ChannelSftp/ChannelSubsystem`), а также подтверждает наличие только `direct-tcpip`.
- `app/src/test/java/com/proxyssh/util/AppLoggerTest.kt` — проверяет маскирование секретов/IP и работу монитора сетевых событий.
- Существующие тесты DNS/SOCKS5/SSH/TUN-движка подтверждают, что DNS и проксирование идут через локальные/туннельные контуры.

## 9. Ограничения аудита

- Статический аудит не заменяет динамический анализ трафика на устройстве (PCAP/`tcpdump`/mitmproxy) и не проверяет поведение сторонних бинарных зависимостей на уровне машинного кода.
- Локальный AAR `hev-socks5-tunnel.aar` включён как бинарная зависимость; его исходник должен контролироваться отдельной проверкой поставки (сборка из доверенного репозитория/проверка хэша).
- Проверка системного DNS в диагностике использует API ОС (`InetAddress.getAllByName`) и предназначена только для UX-статуса.

## 10. Итог

По статическому аудиту production-кода и конфигурации проект **не содержит телеметрии/аналитики/рекламы/crash-reporting SDK** и инициирует только ожидаемые сетевые соединения:
1. SSH к серверу, выбранному пользователем (`profile.host:profile.port`).
2. Локальные loopback-соединения для SOCKS5/DNS-прокси (`127.0.0.1`).
3. DNS-over-TCP через SSH/SOCKS5 к `1.1.1.1:53` (без прямого DNS наружу).
4. Проверочный HTTPS-запрос к `google.com` только через SSH-туннель (по кнопке/после подключения).

Также подтверждён режим **только SSH-туннель (аналог `ssh -N`)**: разрешён только `direct-tcpip`; `exec`/`shell`/`sftp`/`subsystem` отсутствуют.
