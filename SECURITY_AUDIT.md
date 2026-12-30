# SECURITY_AUDIT.md — Network Security Audit (Pre-v1.0)

**English** | [Русский](SECURITY_AUDIT_RU.md)

Audit date: 2026-12-29  
Scope: `app/build.gradle.kts`, `app/src/main/AndroidManifest.xml`, all production files under `app/src/main/java/**/*.kt`.

## 1. Methodology

A static audit was performed covering:
- Gradle dependencies (direct and local AARs) for telemetry/analytics/advertising/crash-reporting;
- permissions and components in `AndroidManifest.xml`;
- source code for network calls (`Socket`, `DatagramSocket`, `InetAddress`, `HttpURLConnection`, `OkHttp`, `WebView`, DNS/HTTP APIs, etc.);
- use of JSch SSH channels (confirmation of tunnel-only mode, equivalent to `ssh -N`);
- hardcoded URL/IP literals in production code.

Additionally, an in-process network event monitor (`AppLogger` + `TunnelDiagnostics`) was added to the code, and unit tests include automatic checks for the absence of forbidden external URLs/IPs/tracker markers and forbidden SSH channels.

## 2. Dependencies (app/build.gradle.kts)

Reviewed dependencies:
- `androidx.core:core-ktx`, `androidx.lifecycle:*`, `androidx.activity:activity-compose` — core AndroidX components.
- Compose BOM + `ui/material3` — UI.
- `androidx.room:*` + KSP — local profile database.
- `androidx.security:security-crypto` — local secret storage (Android Keystore).
- `com.github.mwiede:jsch:0.2.21` — SSH client.
- `hev-socks5-tunnel.aar` (local file `app/libs/hev-socks5-tunnel.aar`) — native TUN->SOCKS5 engine.
- `com.maxmind.db:maxmind-db` — offline reader for the local GeoIP database (`.mmdb`).
- `org.bouncycastle:bcprov-jdk18on` — Ed25519 cryptographic provider.

**Result:** no telemetry, analytics, advertising, crash-reporting, remote-config, or push-tracking libraries were found.  
Absent: Firebase/Crashlytics/Analytics, Google Analytics/Measurement, Sentry, AppMetrica, AppsFlyer, Facebook SDK, Amplitude, Mixpanel, New Relic, Bugsnag, Datadog RUM, OkHttp/Retrofit (as standalone network SDKs), AdMob/ads SDK.

## 3. Permissions and components (AndroidManifest.xml)

Permissions:
- `android.permission.INTERNET` — required for the outbound SSH connection to the user's server.
- `android.permission.ACCESS_NETWORK_STATE` — network monitoring for reconnect.
- `android.permission.FOREGROUND_SERVICE` — foreground VPN service.
- `android.permission.POST_NOTIFICATIONS` — foreground service notification (Android 13+).

Components:
- `MainActivity` (exported=true, `MAIN/LAUNCHER` only).
- `SshVpnService` (`android.net.VpnService`, exported=false, `BIND_VPN_SERVICE`).

**Result:** no dangerous or unnecessary permissions (SMS, contacts, location, camera, microphone, phone, Bluetooth scan, etc.). Only the launcher activity is exported; the VPN service is not exported.

## 4. Application network connection registry

| # | Component | Purpose | Protocol | Destination | When | Security note |
|---|---|---|---|---|---|---|
| 1 | `SshTunnelManager` / JSch | SSH connection to the selected server | TCP + SSH | **strictly `profile.host:profile.port`** (host/port from the user profile) | Only on connection start/reconnect | The real address is masked in logs/monitor (`[USER_SSH_SERVER]`). Secrets (password/key/passphrase) are passed to JSch from memory only. |
| 2 | `LocalDnsProxy` | Receive DNS queries from TUN | UDP (loopback) | `127.0.0.1:1053` (bind/listen) | While VPN is active | Listens on loopback only, not reachable from the network. |
| 3 | `LocalDnsProxy` -> `Socks5ClientProtocol` | Transport DNS queries inside the tunnel | TCP (loopback) + SOCKS5 CONNECT + DNS-over-TCP | `127.0.0.1:10808` (local SOCKS5) and then **through SSH** to `1.1.1.1:53` | On every DNS query from TUN | No direct UDP DNS to the external network. No local DNS resolution for upstream: the IP `1.1.1.1` is used. |
| 4 | `TunnelDiagnostics` (`Socks5HttpsProbe`) | Connectivity check through the tunnel | TCP (loopback) + SOCKS5 CONNECT + TLS/HTTPS | `127.0.0.1:10808` and then **through SSH** to `https://google.com:443` | Automatically after the VPN is up and manually via the "Test connection (Ping)" button | The app has no direct external socket to google.com; the request goes only through local SOCKS5/SSH. The domain is passed as SOCKS5 ATYP_DOMAIN. |
| 5 | `TunnelDiagnostics` (system check) | Network/DNS availability check via the system stack | System API (`ConnectivityManager`, `InetAddress.getAllByName`) | OS system resolver/network (not a direct app socket to an arbitrary host) | During diagnostics only | Used only for UI/log status; does not send user data. |

### What is absent (audit result)
- No HTTP(S) clients/SDKs (OkHttp/Retrofit/Ktor/WebView/Cronet/Firebase Networking).
- No background transmission of analytics, metrics, crash dumps, or device identifiers.
- No direct DNS queries bypassing the tunnel from application code (DNS goes through `LocalDnsProxy` -> SOCKS5 -> SSH -> `1.1.1.1:53`).
- No arbitrary outbound connections to hosts other than the selected SSH server and the `google.com` probe through the tunnel.

## 5. SSH mode: tunnel-only (equivalent to `ssh -N`)

The production code audit confirms that the app uses SSH **only** for TCP connection forwarding (port forwarding) and **cannot** execute commands on the server or transfer files.

Code facts:
- `SshTunnelManager.kt` creates a JSch SSH session (`getSession` + `connect`) and starts only the local SOCKS5 proxy (`LocalSocks5Proxy` on `127.0.0.1:10808`). No commands/scripts/PTY are invoked.
- `Socks5Upstream.kt` (`JschSocks5Upstream`) opens exclusively the `session.openChannel("direct-tcpip")` channel for each SOCKS5 CONNECT request. This is a TCP stream forwarding channel (user data passes through the tunnel).
- In `app/src/main/java`, there are **no** calls to `openChannel("exec")`, `openChannel("shell")`, `openChannel("sftp")`, `openChannel("subsystem")`.
- In `app/src/main/java`, there are **no** JSch classes/calls `ChannelExec`, `ChannelShell`, `ChannelSftp`, `ChannelSubsystem`.
- In `app/src/main/java`, there are **no** local process launches (`Runtime.getRuntime()`, `ProcessBuilder`) for executing shell commands.

Conclusion: functionally this is port-forwarding only mode (equivalent to `ssh -N -D 127.0.0.1:10808`), without remote exec/shell/SFTP.

## 6. Leak prevention and routing loop protection

- `SshVpnService.Builder.addDisallowedApplication(packageName)` — the app's own traffic is excluded from TUN (prevents the SSH loop).
- VPN DNS is set to `1.1.1.1`; the local `LocalDnsProxy` handles DNS and sends it over TCP through SOCKS5/SSH (UDP DNS leak protection).
- `hev-socks5-tunnel` is configured to use the local SOCKS5 (`127.0.0.1:10808`, `udp: tcp` in the config).
- GeoIP bypass: RU/IR routes are excluded (RU/IR traffic goes directly, the rest goes into the tunnel), which matches the project requirement.
- Logs are sanitized (`AppLogger.sanitize`): passwords/passphrases/secrets/private keys/real IPs are masked.

## 7. Outbound connection monitor

An in-process monitor was added to `AppLogger`:
- `recordNetworkEvent(...)` — records expected network events (sanitized);
- `networkEventsSnapshot()` / `networkEventsSummaryText()` — summary for diagnostics;
- real addresses of the user's SSH server are not written to the log/summary (mask `[USER_SSH_SERVER]`);
- `TunnelDiagnostics` writes the monitor summary at the end of the check (`unexpected=0` in normal operation).

This is not OS-level network interception but controlled instrumentation of the app's own outbound connection points (SSH connect, loopback SOCKS5, DNS-over-SSH, HTTPS probe).

## 8. Automated checks

Added/used unit tests:
- `app/src/test/java/com/proxyssh/util/NetworkSecurityAuditTest.kt` — scans production code/manifest/Gradle configs for:
  - forbidden external URL/IP literals (except `127.0.0.1/::1`, `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, and the `google.com` probe);
  - telemetry/analytics/advertising/crash-reporting SDK markers;
  - forbidden SSH channels (`exec`, `shell`, `sftp`, `subsystem`) and forbidden JSch APIs (`ChannelExec/ChannelShell/ChannelSftp/ChannelSubsystem`), and confirms only `direct-tcpip` is present.
- `app/src/test/java/com/proxyssh/util/AppLoggerTest.kt` — verifies masking of secrets/IPs and the network event monitor.
- Existing DNS/SOCKS5/SSH/TUN engine tests confirm that DNS and proxying go through local/tunnel paths.

## 9. Audit limitations

- Static audit does not replace dynamic traffic analysis on a device (PCAP/`tcpdump`/mitmproxy) and does not verify the behavior of third-party binary dependencies at the machine-code level.
- The local AAR `hev-socks5-tunnel.aar` is included as a binary dependency; its source must be controlled by a separate supply-chain check (build from a trusted repository/hash verification).
- The system DNS check in diagnostics uses OS APIs (`InetAddress.getAllByName`) and is intended for UX status only.

## 10. Conclusion

According to the static audit of production code and configuration, the project **contains no telemetry/analytics/advertising/crash-reporting SDKs** and initiates only the expected network connections:
1. SSH to the server selected by the user (`profile.host:profile.port`).
2. Local loopback connections for SOCKS5/DNS proxying (`127.0.0.1`).
3. DNS-over-TCP through SSH/SOCKS5 to `1.1.1.1:53` (no direct DNS to the outside).
4. An HTTPS probe to `google.com` only through the SSH tunnel (on button press/after connection).

It also confirms **SSH tunnel-only mode (equivalent to `ssh -N`)**: only `direct-tcpip` is allowed; `exec`/`shell`/`sftp`/`subsystem` are absent.
