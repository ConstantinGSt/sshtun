# ProxySSH для Андроид

[English](README.md) | **Русский**

**ProxySSH** — минималистичный Open Source Android-клиент для создания защищённого SSH-туннеля (SOCKS5 over SSH + tun2socks) к **вашему собственному VPS-серверу** с поддержкой раздельного туннелирования (Split Tunneling / GeoIP).

> Нейтральная техническая позиция: проект — это универсальный клиент SSH-туннелирования для безопасного доступа к собственной инфраструктуре. Приложение предназначено для использования в соответствии с применимым законодательством и условиями вашего хостинг-провайдера.

## Ключевые факты

- **Нет встроенных серверов.** В приложении нет предустановленных серверов, аккаунтов или сторонних эндпоинтов. Вы подключаете только свой SSH-сервер.
- **Нет телеметрии и аналитики.** В проекте нет SDK телеметрии, рекламы, аналитики и crash-reporting. См. отчёт аудита: [`SECURITY_AUDIT_RU.md`](SECURITY_AUDIT_RU.md).
- **Только режим туннеля (аналог `ssh -N`).** Приложение использует только SSH-канал `direct-tcpip` для TCP-forwarding. Оно **не** открывает каналы `exec`, `shell`, `sftp`, `subsystem` и не может выполнять команды или передавать файлы на сервере.
- **Раздельное туннелирование (GeoIP).** Маршруты рассчитываются так, чтобы трафик к выбранным исключаемым регионам (CIDR-списки RU/IR) шёл напрямую, а остальной трафик — через SSH-туннель.
- **Защита от утечек DNS.** DNS-запросы из TUN-интерфейса перехватываются локально и отправляются как DNS-over-TCP через локальный SOCKS5 внутри SSH-туннеля (без прямых UDP DNS-запросов провайдеру).

## Как это работает (архитектура)

1. **SSH-подключение** (`SshTunnelManager`, форк JSch/mwiede) подключается к настроенному пользователем `host:port` по паролю или приватному ключу.
2. Локальный endpoint **SOCKS5** поднимается на `127.0.0.1:10808` (только localhost).
3. **LocalDnsProxy** слушает `127.0.0.1:1053` и пересылает DNS-over-TCP через локальный SOCKS5-туннель на `1.1.1.1:53`.
4. **Android VpnService** (`SshVpnService`) создаёт TUN-интерфейс, исключает собственный пакет приложения (`addDisallowedApplication`) для защиты от петли маршрутизации и применяет маршруты split-tunneling.
5. **hev-socks5-tunnel** (`tun2socks`) перенаправляет пакеты TUN в локальный SOCKS5-прокси.
6. **TunnelDiagnostics** (опционально) выполняет проверку связи через локальный SOCKS5 (`https://www.google.com/generate_204`) после подключения / по запросу пользователя.

#### Схема прохождения трафика

```text
[ Приложения на устройстве ]
       │
       ├──► Трафик на IP России (RU) или Ирана (IR)
       │         └─► Исключён в GeoIpRouter -> идёт НАПРЯМУЮ через Wi-Fi / LTE
       │
       └──► Весь остальной мировой трафик
                 ▼
       [ Android VpnService (TUN) ] ──► [ HevSocks5TunnelEngine ]
                                                │
                 ┌──────────────────────────────┴──────────────────────────────┐
                 ▼ (DNS порт 53)                                               ▼ (TCP трафик)
       [ LocalDnsProxy :1053 ] ───► [ Local SOCKS5 :10808 ] ◄──────────────────┘
                                                │
                                                ▼
                                    [ SshTunnelManager (JSch) ]
                                    (только `direct-tcpip`, без shell)
                                                │
                                                ▼
                                       [ Целевой SSH-сервер ]
```

#### Структура проекта

```text
sshtun/
├── Dockerfile                        # Образ с JDK 17 и Android SDK 34 для изолированной сборки APK
├── SECURITY_AUDIT_RU.md              # Отчёт статического аудита: отсутствие телеметрии и режим «только туннель»
├── README.md / README_RU.md          # Документация проекта (EN / RU)
│
└── app/
    ├── build.gradle.kts              # Зависимости (Compose, Room, JSch, BouncyCastle, hev-socks5-tunnel)
    └── src/main/
        ├── AndroidManifest.xml       # Разрешения (INTERNET, FOREGROUND_SERVICE, VpnService)
        ├── assets/                   # Офлайн-базы маршрутизации (CIDR-списки подсетей RU и IR)
        ├── res/                      # Адаптивная векторная иконка туннеля и локализация (EN / RU)
        └── java/com/proxyssh/
            ├── data/
            │   ├── crypto/           # SecretVaultManager: 5 случайных схем шифрования (AES-GCM, ChaCha20 и др.) + соль
            │   ├── db/               # Room Database: метаданные профилей и статус блокировки секрета
            │   ├── geoip/            # GeoIpRouter: парсинг CIDR, агрегация и исключение подсетей RU/IR
            │   ├── repository/       # ServerRepository: связка БД и зашифрованного хранилища
            │   └── transfer/         # ProfileExportCrypto: шифрование/импорт файлов профиля `.sshtun.enc` по паролю
            ├── domain/model/         # Бизнес-модели (ServerProfile, AuthType, VpnState)
            ├── service/
            │   ├── ssh/              # SshTunnelManager & Socks5Upstream: SSH-сессия (только `direct-tcpip`),
            │   │                     # локальный SOCKS5 (:10808), отсечка QUIC (UDP:443) и Keep-Alive
            │   ├── dns/              # LocalDnsProxy (:1053): перехват DNS и отправка через SSH по TCP
            │   └── vpn/              # SshVpnService & HevSocks5TunnelEngine: TUN-интерфейс и C-движок `hev-socks5-tunnel`
            ├── ui/                   # Jetpack Compose UI (MainScreen, SettingsScreen, ServerEditScreen)
            └── util/                 # AppLogger (живой лог), NetMonitor (аудит сокетов), TunnelDiagnostics (Ping-тест)
```

## Модель безопасности и диагностика

- **Только режим туннеля:** Приложение может установить SSH-соединение с вашим сервером и проксировать TCP-трафик через локальный SOCKS5-туннель, но не может выполнять удалённые команды, открывать shell или работать с файлами по SFTP/SCP (покрыто автоматическим тестом).
- **Шифрованное хранилище секретов (`SecretVaultManager`):** Пароль, приватный ключ и passphrase шифруются одной из 5 случайных криптографических схем поверх Android Keystore с динамической солью, привязанной к параметрам сервера. После первого успешного подключения секреты блокируются (`isLocked = true`) и больше не отображаются в UI.
- **Экспорт профиля под паролем (`.sshtun.enc`):** Профили можно экспортировать в папку `Downloads` в зашифрованном виде под заданным пользователем паролем (`PBKDF2WithHmacSHA256` + `AES-256-GCM`) для безопасного переноса на другие устройства.
- **Живой терминал и лог сессии в `Downloads`:** На главном экране под кнопкой запуска отображается журнал работы в реальном времени. При каждом запуске приложения/сессии лог также записывается в файл **`Downloads/ProxySSH_session.log`** (хранит до **500 последних строк** текущей сессии и перезаписывается при новом запуске). Встроенный фильтр `AppLogger` автоматически очищает и маскирует пароли, приватные SSH-ключи, кодовые фразы и реальные IP-адреса серверов (`[REDACTED_IP]`) перед выводом на экран и записью в файл.

## Инструкция по безопасности: настройка изолированного пользователя на VPS (только для туннеля)

Создайте отдельного SSH-пользователя, который может только пробрасывать TCP-трафик (без shell и без команд). Выполните на VPS от root/admin:

```bash
# Создаём отдельного пользователя без интерактивной оболочки
sudo useradd -m -s /usr/sbin/nologin vpntunnel

# Готовим authorized_keys
sudo mkdir -p /home/vpntunnel/.ssh
sudo chmod 700 /home/vpntunnel/.ssh
# Добавьте ваш ПУБЛИЧНЫЙ ключ в этот файл (одной строкой)
sudo nano /home/vpntunnel/.ssh/authorized_keys
sudo chmod 600 /home/vpntunnel/.ssh/authorized_keys
sudo chown -R vpntunnel:vpntunnel /home/vpntunnel/.ssh
```

Добавьте блок ограничений в конец `/etc/ssh/sshd_config`:

```sshdconfig
Match User vpntunnel
    AllowTcpForwarding yes
    X11Forwarding no
    AllowAgentForwarding no
    PermitTunnel no
    PermitTTY no
    ForceCommand /bin/false
```

Перезагрузите SSH и проверьте:

```bash
sudo sshd -t && sudo systemctl reload ssh
# Попытка открыть shell должна завершиться отказом (это ожидаемо):
ssh vpntunnel@YOUR_SERVER
```

Примечания по безопасности:
- Используйте Ed25519-ключ (рекомендуется) и защитите его passphrase.
- Обновляйте VPS и ограничьте доступ к SSH (firewall, fail2ban, вход только по ключам).
- Приложение защищается от петли маршрутизации, исключая собственный UID/пакет из VPN-маршрутизации, но серверная изоляция пользователя всё равно обязательна.

## Сборка (только через Docker)

Репозиторий собирается через Docker (JDK/Android SDK на хосте не нужны).

```bash
# Собрать образ сборщика (один раз)
docker build -t ssh-vpn-android-builder:latest .

# Тесты + debug-сборка
docker run --rm -v "$(pwd):/workspace" -v "gradle-cache:/root/.gradle" \
  -w /workspace ssh-vpn-android-builder:latest \
  ./gradlew testDebugUnitTest assembleDebug

# Подписанный release APK (нужны локальные release.jks + keystore.properties, оба в .gitignore)
docker run --rm -v "$(pwd):/workspace" -v "gradle-cache:/root/.gradle" \
  -w /workspace ssh-vpn-android-builder:latest \
  ./gradlew testDebugUnitTest assembleDebug assembleRelease
```

Готовый release APK: `app/build/outputs/apk/release/app-release.apk`.

## Технологический стек

- Kotlin, Jetpack Compose (Material 3), MVVM + Repository
- Room (профили), Android Keystore / `security-crypto` (секреты)
- JSch (`com.github.mwiede:jsch`) для SSH + локального SOCKS5 forwarding
- `hev-socks5-tunnel` для tun2socks
- Офлайн GeoIP/CIDR split-tunneling

## Прозрачность по сети и приватности

Полный список сетевых соединений приложения и аудит исходного кода задокументированы в [`SECURITY_AUDIT_RU.md`](SECURITY_AUDIT_RU.md).

## GitHub Topics

`android`, `kotlin`, `jetpack-compose`, `ssh-tunnel`, `socks5`, `tun2socks`, `split-tunneling`, `geoip`, `self-hosted`, `vpn-client`

## Лицензия

Проект распространяется по лицензии, указанной в репозитории (добавьте файл `LICENSE` перед публикацией, если требуется).
