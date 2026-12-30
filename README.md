# sshtun

**English** | [Русский](README_RU.md)

**sshtun** is a minimalistic Open Source Android client for creating a secure SSH tunnel (SOCKS5 over SSH + tun2socks) to **your own VPS server** with split tunneling (Split Tunneling / GeoIP) support.


## Key facts

- **No built-in servers.** The app does not ship with any servers, accounts, or third-party endpoints. You configure your own SSH server.
- **No telemetry / no analytics.** The project contains no telemetry, ads, analytics, or crash-reporting SDKs. See the audit report: [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md).
- **Tunnel-only SSH mode (like `ssh -N`).** The app uses only the SSH `direct-tcpip` channel for TCP port forwarding. It does **not** open `exec`, `shell`, `sftp`, or `subsystem` channels and cannot run commands or transfer files on the server.
- **Split tunneling (GeoIP).** Routes are calculated so that traffic to selected excluded regions (RU/IR CIDR lists) goes directly, while other traffic goes through the SSH tunnel.
- **DNS leak protection.** DNS requests from the TUN interface are proxied locally and forwarded as TCP DNS through the SSH SOCKS5 tunnel (no direct UDP DNS to the local provider).

## How it works (architecture)

1. **SSH connection** (`SshTunnelManager`, JSch/mwiede fork) connects to the user-configured `host:port` using password or private key auth.
2. A local **SOCKS5** endpoint is exposed on `127.0.0.1:10808` (localhost only).
3. **LocalDnsProxy** listens on `127.0.0.1:1053` and forwards DNS-over-TCP via the local SOCKS5 tunnel to `1.1.1.1:53`.
4. **Android VpnService** (`SshVpnService`) creates a TUN interface, excludes the app's own package (`addDisallowedApplication`) to prevent routing loops, and applies split-tunnel routes.
5. **hev-socks5-tunnel** (`tun2socks`) forwards TUN packets to the local SOCKS5 proxy.
6. **TunnelDiagnostics** can optionally perform a connectivity check through the local SOCKS5 proxy (`https://www.google.com/generate_204`) after connect / on user request.

## Security model (what the app can and cannot do)

- Can: establish an SSH connection to your server and forward TCP traffic through a local SOCKS5 tunnel.
- Cannot: execute remote commands, open an interactive shell, use SFTP/SCP, or manage files on the server (no `exec`/`shell`/`sftp`/`subsystem` channels in code; covered by a unit test).
- Stores secrets (password/private key/passphrase) in an isolated vault (`SecretVaultManager`) backed by Android Keystore / AES-GCM; secrets are not written to logs.
- Exports/imports profiles as JSON only when the user explicitly requests it; exported files may contain secrets and must be handled carefully.

## VPS hardening guide: isolated tunnel-only user

Create a dedicated SSH user that can only forward TCP traffic (no shell, no commands). Run on your VPS as root/admin:

```bash
# Create a dedicated user with no interactive shell
sudo useradd -m -s /usr/sbin/nologin vpntunnel

# Prepare authorized_keys
sudo mkdir -p /home/vpntunnel/.ssh
sudo chmod 700 /home/vpntunnel/.ssh
# Put your PUBLIC key into this file (one line)
sudo nano /home/vpntunnel/.ssh/authorized_keys
sudo chmod 600 /home/vpntunnel/.ssh/authorized_keys
sudo chown -R vpntunnel:vpntunnel /home/vpntunnel/.ssh
```

Add a restriction block to `/etc/ssh/sshd_config` (at the end of the file):

```sshdconfig
Match User vpntunnel
    AllowTcpForwarding yes
    X11Forwarding no
    AllowAgentForwarding no
    PermitTunnel no
    PermitTTY no
    ForceCommand /bin/false
```

Then reload SSH and verify:

```bash
sudo sshd -t && sudo systemctl reload ssh
# Should fail to open a shell (expected):
ssh vpntunnel@YOUR_SERVER
```

Security notes:
- Use an Ed25519 key (recommended) and protect it with a passphrase.
- Keep your VPS updated and restrict SSH access (firewall, fail2ban, key-only auth).
- The app protects against routing loops by excluding its own UID/package from VPN routing, but server-side user isolation is still required.

## Build (Docker-only)

This repository is built with Docker (no host JDK/Android SDK required).

```bash
# Build the builder image (once)
docker build -t ssh-vpn-android-builder:latest .

# Run tests + debug build
docker run --rm -v "$(pwd):/workspace" -v "gradle-cache:/root/.gradle" \
  -w /workspace ssh-vpn-android-builder:latest \
  ./gradlew testDebugUnitTest assembleDebug

# Build signed release APK (requires local release.jks + keystore.properties, both gitignored)
docker run --rm -v "$(pwd):/workspace" -v "gradle-cache:/root/.gradle" \
  -w /workspace ssh-vpn-android-builder:latest \
  ./gradlew testDebugUnitTest assembleDebug assembleRelease
```

The release APK is produced at `app/build/outputs/apk/release/app-release.apk`.

## Tech stack

- Kotlin, Jetpack Compose (Material 3), MVVM + Repository
- Room (profiles), Android Keystore / `security-crypto` (secrets)
- JSch (`com.github.mwiede:jsch`) for SSH + local SOCKS5 forwarding
- `hev-socks5-tunnel` for tun2socks
- Offline GeoIP/CIDR split-tunnel routing

## Privacy & network transparency

The full list of network connections initiated by the app and the source-code audit are documented in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md).

## GitHub Topics

`android`, `kotlin`, `jetpack-compose`, `ssh-tunnel`, `socks5`, `tun2socks`, `split-tunneling`, `geoip`, `self-hosted`, `vpn-client`

## License

This project is distributed under the license specified in the repository (add a `LICENSE` file before publishing if needed).

---

## Project Structure & Architecture

```text
sshtun/
├── Dockerfile                        # Isolated JDK 17 + Android SDK 34 build environment
├── SECURITY_AUDIT.md                 # Static security audit: zero telemetry & tunnel-only verification
├── README.md / README_RU.md          # Documentation (EN / RU)
│
└── app/
    ├── build.gradle.kts              # Dependencies (Compose, Room, JSch, BouncyCastle, hev-socks5-tunnel)
    └── src/main/
        ├── AndroidManifest.xml       # System permissions (INTERNET, FOREGROUND_SERVICE, VpnService)
        ├── assets/                   # Offline GeoIP routing lists (CIDR blocks for RU and IR)
        ├── res/                      # Adaptive vector icon & localization resources (EN / RU)
        └── java/com/proxyssh/
            ├── data/
            │   ├── crypto/           # SecretVaultManager: 5 randomized cipher suites (AES-GCM, ChaCha20, etc.) + dynamic salt
            │   ├── db/               # Room Database: server profile metadata and lock state
            │   ├── geoip/            # GeoIpRouter: CIDR parsing, route aggregation, and RU/IR bypass
            │   ├── repository/       # ServerRepository: combines Room DB and encrypted SecretVaultManager
            │   └── transfer/         # ProfileExportCrypto: password-protected `.sshtun.enc` export/import (PBKDF2 + AES-GCM)
            ├── domain/model/         # Domain models (ServerProfile, AuthType, VpnState)
            ├── service/
            │   ├── ssh/              # SshTunnelManager & Socks5Upstream: JSch session (`direct-tcpip` only),
            │   │                     # local SOCKS5 (:10808), QUIC (UDP:443) fast TCP fallback & Keep-Alive
            │   ├── dns/              # LocalDnsProxy (:1053): DNS-over-TCP relay through SSH tunnel
            │   └── vpn/              # SshVpnService & HevSocks5TunnelEngine: TUN interface & native `hev-socks5-tunnel`
            ├── ui/                   # Jetpack Compose UI (MainScreen, SettingsScreen, ServerEditScreen)
            └── util/                 # AppLogger (live log), NetMonitor (socket audit), TunnelDiagnostics (latency test)
```

### Traffic Flow

```text
[ Device Applications ]
       │
       ├──► Traffic to Russia (RU) or Iran (IR) IP ranges
       │         └─► Excluded in GeoIpRouter -> routed DIRECTLY via Wi-Fi / LTE
       │
       └──► All other global traffic
                 ▼
       [ Android VpnService (TUN) ] ──► [ HevSocks5TunnelEngine ]
                                                │
                 ┌──────────────────────────────┴──────────────────────────────┐
                 ▼ (DNS port 53)                                               ▼ (TCP traffic)
       [ LocalDnsProxy :1053 ] ───► [ Local SOCKS5 :10808 ] ◄──────────────────┘
                                                │
                                                ▼
                                    [ SshTunnelManager (JSch) ]
                                    (`direct-tcpip` only, no shell/exec)
                                                │
                                                ▼
                                       [ Target SSH Server ]
```

## Diagnostics & Session Logging

* **Live UI Console:** The main screen displays a real-time connection log right below the main power button.
* **Automatic Export to `Downloads`:** On each launch/session, logs are written to **`Downloads/ProxySSH_session.log`** (capped at the **last 500 lines** of the current session and overwritten on each new start so storage is never bloated).
* **Sensitive Data Redaction:** `AppLogger` automatically strips and masks passwords, private SSH keys, passphrases, and server IP addresses (`[REDACTED_IP]`) before displaying or writing logs to disk, making the log file safe to share for troubleshooting.
