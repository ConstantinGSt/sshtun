# ProxySSH

Нативное Android-приложение в стиле Hiddify: поднимает системный `VpnService`,
прокидывает весь трафик устройства через SSH-туннель (JSch + Dynamic Port
Forwarding / SOCKS5 + `tun2socks`) и применяет правила GeoIP-маршрутизации
(исключение подсетей `RU` и `IR`).

## Содержание

- [Возможности](#возможности)
- [Архитектура](#архитектура)
  - [Стек технологий](#стек-технологий)
  - [Слои и структура пакетов](#слои-и-структура-пакетов)
  - [Сетевой конвейер](#сетевой-конвейер)
  - [Компоненты](#компоненты)
- [Безопасность](#безопасность)
- [Сборка APK](#сборка-apk)
- [Тесты](#тесты)
- [Структура проекта](#структура-проекта)
- [Дисклеймер](#дисклеймер)

## Возможности

- Профиль сервера: название, адрес (`IPv4`, `IPv6` или домен), порт (1–65535),
  логин, тип аутентификации (**Пароль** / **Приватный SSH-ключ** + passphrase).
- Авторизация по паролю или по приватному ключу, переданному в JSch только из
  памяти (`jsch.addIdentity("key", privateKeyBytes, null, passphraseBytes)`) —
  расшифрованный ключ никогда не записывается на диск.
- Блокировка секрета (`isLocked = true`) после первого успешного подключения;
  в UI залоченные секреты показываются только маской `•••••••• (Зашифровано)`,
  доступны только перезапись новым значением или удаление профиля.
- Все сетевые операции выполняются строго на `Dispatchers.IO`.
- Анти-утечка DNS: локальный DNS-прокси (`127.0.0.1:1053`) принимает DNS-запросы
  по UDP и отправляет их как **DNS-over-TCP** (2-байтовый префикс длины + payload)
  строго внутри SSH-туннеля (через SOCKS5) к публичному DNS (`1.1.1.1:53`).
- GeoIP Bypass: трафик на IP-адреса `RU` и `IR` не попадает в VPN-туннель
  (идёт напрямую через физический интерфейс).
- Устойчивость к обрывам: Keep-Alive SSH-сессии (`ServerAliveInterval = 5000`,
  `ServerAliveCountMax = 2`), обратный вызов при смене сети/потере связи
  (экспоненциальный backoff: 1с, 2с, 4с, ..., потолок 30с) с сохранением
  поднятого `VpnService` (Kill-Switch).
- VPN-сервис работает в режиме `ForegroundService` с постоянным уведомлением
  и кнопкой «Отключить».

## Архитектура

### Стек технологий

| Технология | Версия / назначение |
|---|---|
| Kotlin | 2.0.21 (100% кода) |
| Jetpack Compose + Material 3 | BOM 2024.10.01 |
| AGP / Gradle | 8.6.1 / 8.9 (wrapper) |
| Kotlin plugins (Compose, KSP) | Kotlin 2.0.21 / KSP 2.0.21-1.0.28 |
| Room (runtime + KSP compiler) | 2.6.1 |
| AndroidX Security Crypto | 1.1.0 (Keystore, AES-256-GCM) |
| SSH-клиент | `com.github.mwiede:jsch` 0.2.21 (Ed25519, ECDSA, RSA) |
| tun2socks (JNI/AAR) | `hev-socks5-tunnel` 2.21.0 (локальный AAR, `arm64-v8a` + `armeabi-v7a`) |
| GeoIP (ридер .mmdb) | `com.maxmind.db:maxmind-db` 2.1.0 |

Минимальная версия API — 26, целевая/compile SDK — 35.

### Слои и структура пакетов

Архитектура MVVM + Clean Architecture (слои `domain`, `data`, `service`, `ui`).

```
app/src/main/java/com/proxyssh/
├── MainActivity.kt
├── domain/          # модели, интерфейсы репозитория, валидатор
│   ├── models/      # ServerProfile, ServerSecret, AuthType, ConnectionStatus
│   ├── repository/  # ServerRepository (интерфейс)
│   └── validation/  # HostValidator (IPv4/IPv6/Domain + порт)
├── data/            # реализации слоёв domain
│   ├── db/          # ProxySshDatabase, ServerProfileEntity, ServerProfileDao (Room)
│   ├── crypto/      # SecretVaultManager (интерфейс) + AndroidKeystoreSecretVaultManager, AesGcmVaultCipher
│   ├── geoip/       # IpPrefix, IpRouteCalculator, GeoIpRouter (RU/IR), IpAddressCodec
│   └── repository/  # RoomServerRepository (Room + SecretVaultManager)
├── service/         # сетевые компоненты
│   ├── ssh/        # SshTunnelManager, SshTunnel, LocalSocks5Proxy, Socks5Protocol, SshConnectionSupervisor, ReconnectBackoff
│   ├── dns/        # LocalDnsProxy, DnsTcpFraming, Socks5ClientProtocol
│   ├── network/    # NetworkMonitor, AndroidNetworkMonitor (ConnectivityManager)
│   └── vpn/        # SshVpnService (VpnService), HevSocks5TunnelEngine (JNI)
└── ui/             # MainActivity-экран, MainViewModel, SettingsScreen, SettingsViewModel, theme
```

Секреты (пароль, приватный ключ, passphrase) не хранятся в БД и не попадают в
доменные модели: они передаются через `SecretVaultManager` и используются только
во время подключения.

### Сетевой конвейер

```
Трафик приложения (кроме своего пакета)
        │
        ▼
SshVpnService (VpnService, ForegroundService)
  - VpnService.Builder: маршруты из GeoIpRouter (весь мир, кроме RU/IR),
    публичный DNS 1.1.1.1, виртуальные адреса в TUN
  - builder.addDisallowedApplication(packageName) — защита от петли
  - establish() → дескриптор TUN
        │
        ▼
HevSocks5TunnelEngine (JNI, hev-socks5-tunnel): пакеты из TUN-дескриптора
        │  перенаправляет TCP/UDP в
        ▼
LocalSocks5Proxy (SOCKS5, 127.0.0.1:10808, только loopback)
        │  туннелирует TCP через SSH-сессию (JSch)
        ▼
SshTunnelManager (SSH-сервер по профилю, keep-alive 5с/2)
        ▼
SSH-сервер (профиль: IPv4/IPv6/Domain, порт 1–65535)

DNS (UDP 53 от приложений внутри VPN):
        ▼
LocalDnsProxy (UDP 127.0.0.1:1053)
  каждому DNS-запросу: DNS-over-TCP (2-байтовый префикс длины + payload)
        ▼
LocalSocks5Proxy → SSH-туннель → 1.1.1.1:53 (TCP)
        ▼
ответ возвращается клиенту по UDP 127.0.0.1:1053
```

Порты по умолчанию:

| Адрес | Порт | Назначение |
|---|---|---|
| `127.0.0.1` / `::1` (loopback) | TCP 10808 | Локальный SOCKS5-прокси (для tun2socks и DNS) |
| `127.0.0.1` (loopback) | UDP 1053 | Локальный DNS-прокси |
| `1.1.1.1` | 53 | Upstream DNS (только внутри SSH-туннеля, по TCP) |
| профиля сервера | 1–65535 | SSH (подключение) |

Маршруты GeoIP (`GeoIpRouter`): из `0.0.0.0/0` и `::/0` вычитаются подсети
`RU` и `IR` (списки `assets/geoip/ru.cidr` и `assets/geoip/ir.cidr`), т.е.
подсети России и Ирана не попадают в маршруты TUN и их трафик идёт напрямую.

### Компоненты

- **`SshTunnelManager`** (`service/ssh`): управление SSH-сессией JSch
  (пароль или приватный ключ из памяти), поднятие локального SOCKS5-прокси
  `127.0.0.1:10808`, keep-alive
  (`setServerAliveInterval(5000)`, `setServerAliveCountMax(2)`).
- **`LocalSocks5Proxy` / `Socks5Protocol`** (`service/ssh`): реализация
  SOCKS5-протокола на loopback.
- **`SshConnectionSupervisor`** (`service/ssh`): первичное подключение,
  подписки на состояние сессии и реакцию на события сети; переподключение с
  backoff (`ReconnectBackoff`: 1с, 2с, 4с, …, потолок 30с).
- **`LocalDnsProxy`** (`service/dns`): слушает UDP `127.0.0.1:1053`, оборачивает
  каждый DNS-пакет в DNS-over-TCP и отправляет через SOCKS5 на `1.1.1.1:53`.
- **`DnsTcpFraming`** (`service/dns`): 2-байтовый префикс длины + payload.
- **`HevSocks5TunnelEngine`** (`service/vpn`): JNI-обёртка над нативным движком
  `hev-socks5-tunnel` (локальный AAR); генерирует YAML-конфиг в `cacheDir`,
  запускает `TProxyService.TProxyStartService(config, tunFd)` и перенаправляет
  пакеты из дескриптора TUN в локальный SOCKS5 (`127.0.0.1:10808`).
- **`SshVpnService`** (`service/vpn`): наследник `android.net.VpnService`;
  настраивает `VpnService.Builder`, связывает TUN, локальный SOCKS5 и
  локальный DNS-прокси; ForegroundService с уведомлением и кнопкой
  «Отключить».
- **`GeoIpRouter`** (`data/geoip`): загрузка CIDR-списков `RU`/`IR` из assets
  и вычисление разрешённых маршрутов (`GeoIpRoutePlan`).
- **`SecretVaultManager` + `AndroidKeystoreSecretVaultManager`**
  (`data/crypto`): изолированное хранилище секретов (интерфейс позволяет
  заменить реализацию на кастомное мульти-алгоритмическое шифрование с
  динамической солью).
- **`RoomServerRepository`** (`data/repository`): связка метаданных профилей
  (Room) и секретов (SecretVaultManager).
- **`NetworkMonitor` / `AndroidNetworkMonitor`** (`service/network`): отслеживание
  активной сети и потери связи через `ConnectivityManager`.

## Безопасность

- Секреты блокируются (`isLocked = true`) после первого успешного
  подключения; в UI они отображаются только маской `•••••••• (Зашифровано)`,
  без кнопки «показать».
- Приватный ключ загружается в JSch только из памяти; расшифрованный ключ
  нигде не хранится и не попадает в логи.
- Собственный пакет приложения исключается из VPN-маршрутов
  (`addDisallowedApplication(packageName)`), чтобы исходящие SSH-соединения
  и tun2socks шли напрямую в интернет, а не через TUN (защита от петли).
- Никакие секреты, логины, пароли, приватные ключи и реальные IP серверов
  не хардкодятся в коде и тестах, а также не попадают в логи.

## Сборка APK

Хост не содержит JDK и Android SDK, поэтому все команды Gradle выполняются
**только внутри Docker-контейнера** с образом `ssh-vpn-android-builder:latest`.

1. Создать образ (один раз):

   ```bash
   docker build -t ssh-vpn-android-builder:latest .
   ```

2. Запустить сборку и тесты (с монтированием проекта и кэша Gradle):

   ```bash
   docker run --rm -v "$(pwd):/workspace" -v "gradle-cache:/root/.gradle" -w /workspace ssh-vpn-android-builder:latest ./gradlew testDebugUnitTest assembleDebug
   ```

3. Собрать только APK (путь вывода: `app/build/outputs/apk/debug/`):

   ```bash
   docker run --rm -v "$(pwd):/workspace" -v "gradle-cache:/root/.gradle" -w /workspace ssh-vpn-android-builder:latest ./gradlew assembleDebug
   ```

Альтернативно, если на машине есть JDK 17 и Android SDK (cmdline-tools),
сборка выполняется штатными командами `./gradlew testDebugUnitTest assembleDebug`.

## Тесты

Юнит-тесты (JUnit) находятся в `app/src/test/java/com/proxyssh/`:

- `domain/validation/HostValidatorTest` — валидация IPv4/IPv6/Domain и порт.
- `data/geoip/IpPrefixTest`, `IpRouteCalculatorTest`, `GeoIpRouterTest` — парсинг
  CIDR, вычитание подсетей `RU`/`IR` из глобальных маршрутов.
- `data/crypto/AesGcmVaultCipherTest`, `domain/models/ServerSecretTest` — шифрование
  и сериализация секретов.
- `service/dns/DnsTcpFramingTest`, `LocalDnsProxyTest`, `Socks5ClientProtocolTest` —
  DNS-over-TCP и SOCKS5-клиент.
- `service/ssh/ReconnectBackoffTest`, `Socks5ProtocolTest`, `SshConnectionSupervisorTest`,
  `SshTunnelManagerTest` — backoff, протоколы, управление SSH-сессией.

Запуск всех тестов и сборки:

```bash
docker run --rm -v "$(pwd):/workspace" -v "gradle-cache:/root/.gradle" -w /workspace ssh-vpn-android-builder:latest ./gradlew testDebugUnitTest assembleDebug
```

## Структура проекта

Подробная структура каталогов описана в [Архитектуре](#архитектура).

## Дисклеймер

Это приложение с открытым исходным кодом, предназначенное для публикации в
открытом репозитории GitHub. Распространение:

- В коде и тестах **не должно** присутствовать реальные IP-адреса серверов,
  логины, пароли и приватные ключи — используйте только синтетические значения.
- Приложение создаёт VPN-туннель и перенаправляет весь трафик устройства через
  SSH. Пользователь сам отвечает за соблюдение местного законодательства
  об использовании VPN.
- Функциональность требует Android 8.0+ (VPN Service, ForegroundService,
  specialUse-уведомление). Требуется устройство с поддержкой `VpnService`.
- Приложение предоставляется «как есть», без гарантий работоспособности;
  обратная связь и исправления приветствуются через issues.
