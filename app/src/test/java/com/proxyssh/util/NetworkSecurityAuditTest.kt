package com.proxyssh.util

import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/**
 * Task 22.1: статический аудит исходников на отсутствие захардкоженных внешних URL/IP.
 *
 * Тест намеренно сканирует production-код (app/src/main) и build/manifest-конфиги,
 * чтобы случайная телеметрия/реклама/левый endpoint не попали в APK незаметно.
 *
 * Разрешённые назначения (по задаче/архитектуре):
 * - loopback: 127.0.0.1, ::1
 * - публичные DNS для DNS-over-TCP внутри туннеля: 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9
 * - проверочный хост диагностики: google.com (только через SOCKS5/SSH, проверяется кодом)
 */
class NetworkSecurityAuditTest {

    @Test
    fun `production sources do not contain hardcoded external urls or ips`() {
        val projectRoot = locateProjectRoot()
        val filesToScan = mutableListOf<File>()

        filesToScan += projectRoot.resolve("app/src/main/AndroidManifest.xml")
        filesToScan += projectRoot.resolve("app/build.gradle.kts")
        filesToScan += projectRoot.resolve("gradle/libs.versions.toml")
        filesToScan += projectRoot.resolve("settings.gradle.kts")
        filesToScan += projectRoot.resolve("build.gradle.kts")

        val mainSrc = projectRoot.resolve("app/src/main/java")
        assertTrue("Не найдена папка production-исходников: $mainSrc", mainSrc.isDirectory)
        mainSrc.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .forEach { filesToScan += it }

        // Также сканируем ресурсы main (xml/values), там не должно быть URL.
        val mainRes = projectRoot.resolve("app/src/main/res")
        if (mainRes.isDirectory) {
            mainRes.walkTopDown()
                .filter { it.isFile && it.extension in setOf("xml", "json", "txt") }
                .forEach { filesToScan += it }
        }

        val missing = filesToScan.filterNot { it.isFile }
        assertTrue("Не найдены файлы для аудита: ${missing.joinToString()}", missing.isEmpty())

        val violations = mutableListOf<String>()
        for (file in filesToScan) {
            val text = file.readText()
            val relative = file.relativeTo(projectRoot).invariantSeparatorsPath

            // 1) URL-схемы http/https в production-коде запрещены, кроме явного google.com probe.
            URL_REGEX.findAll(text).forEach { match ->
                val url = match.value
                val line = lineNumber(text, match.range.first)
                // Интерполированный шаблон (содержит $) не считается захардкоженным внешним endpoint.
                // Литеральные URL проверяем по allowlist.
                if ('$' in url) {
                    // Ничего: это шаблон вида https://$host/path, адрес задаётся кодом/параметром.
                } else if (isAllowedXmlNamespace(url)) {
                    // XML namespace (xmlns) — идентификатор схемы, не сетевое соединение.
                } else if (!isAllowedUrl(url)) {
                    violations += "$relative:$line: запрещённый URL: $url"
                }
            }

            // 2) IPv4-литералы запрещены, кроме loopback, публичных DNS и специальных адресов.
            IPV4_REGEX.findAll(text).forEach { match ->
                val ip = match.value
                val line = lineNumber(text, match.range.first)
                val prevChar = text.getOrNull(match.range.first - 1)
                val nextChar = text.getOrNull(match.range.last + 1)
                // Отсекаем ложные совпадения внутри длинных числовых/версийных токенов.
                if (prevChar != null && (prevChar.isDigit() || prevChar == '.')) return@forEach
                if (nextChar != null && (nextChar.isDigit() || nextChar == '.')) return@forEach
                // Отклоняем октеты с ведущими нулями (например, 01.2.3.4 в комментарии) — это не валидный IPv4.
                if (hasLeadingZeroOctet(ip)) return@forEach
                if (!isAllowedIpv4(ip)) {
                    violations += "$relative:$line: запрещённый IPv4-литерал: $ip"
                }
            }

            // 3) Явные признаки телеметрии/рекламы/crash-reporting SDK.
            FORBIDDEN_TELEMETRY_MARKERS.forEach { marker ->
                if (text.contains(marker, ignoreCase = true)) {
                    val idx = text.lowercase().indexOf(marker.lowercase())
                    val line = lineNumber(text, idx)
                    violations += "$relative:$line: найден маркер телеметрии/трекера: $marker"
                }
            }
        }

        if (violations.isNotEmpty()) {
            fail(
                "Аудит безопасности не пройден. Найдены потенциальные внешние назначения/маркеры:\n" +
                    violations.joinToString(separator = "\n")
            )
        }
    }

    @Test
    fun `manifest has no telemetry permissions or receivers`() {
        val projectRoot = locateProjectRoot()
        val manifest = projectRoot.resolve("app/src/main/AndroidManifest.xml").readText()
        val forbidden = listOf(
            "com.google.firebase",
            "com.google.android.gms.analytics",
            "io.sentry",
            "com.yandex.metrica",
            "com.appsflyer",
            "com.facebook.sdk",
            "android.permission.READ_SMS",
            "android.permission.READ_CONTACTS",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.CAMERA"
        )
        val hits = forbidden.filter { manifest.contains(it, ignoreCase = true) }
        assertTrue("В AndroidManifest.xml найдены запрещённые маркеры: $hits", hits.isEmpty())
    }

    /**
     * Task 22.1: приложение должно работать строго в режиме SSH-туннеля (аналог `ssh -N`).
     *
     * Разрешён только forwarding-канал `direct-tcpip` (SOCKS5 CONNECT -> удалённый TCP).
     * Любые каналы выполнения команд/интерактивного доступа/передачи файлов запрещены:
     * exec, shell, sftp, subsystem.
     */
    @Test
    fun `ssh implementation uses tunnel-only direct-tcpip and no exec shell sftp subsystem`() {
        val projectRoot = locateProjectRoot()
        val mainSrc = projectRoot.resolve("app/src/main/java")
        assertTrue("Не найдена папка production-исходников: $mainSrc", mainSrc.isDirectory)

        val sourceFiles = mainSrc.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .toList()

        val violations = mutableListOf<String>()
        var directTcpIpFound = false

        // Запрещённые SSH-каналы и API. Проверяем как строковые литералы openChannel("..."),
        // так и прямые использования JSch-классов каналов.
        val forbiddenChannelLiterals = listOf("exec", "shell", "sftp", "subsystem")
        val forbiddenApiMarkers = listOf(
            "ChannelExec",
            "ChannelShell",
            "ChannelSftp",
            "ChannelSubsystem",
            "openChannel(\"exec\")",
            "openChannel(\"shell\")",
            "openChannel(\"sftp\")",
            "openChannel(\"subsystem\")",
            "openChannel('exec')",
            "openChannel('shell')",
            "openChannel('sftp')",
            "openChannel('subsystem')"
        )

        for (file in sourceFiles) {
            val text = file.readText()
            val relative = file.relativeTo(projectRoot).invariantSeparatorsPath

            // Фиксируем наличие разрешённого канала, чтобы тест не прошёл "вакуумно".
            if (text.contains("openChannel(\"direct-tcpip\")")) {
                directTcpIpFound = true
            }

            // Проверяем вызовы openChannel(...) на предмет запрещённых типов.
            OPEN_CHANNEL_REGEX.findAll(text).forEach { match ->
                val channelType = match.groupValues[1].lowercase()
                val line = lineNumber(text, match.range.first)
                if (channelType in forbiddenChannelLiterals) {
                    violations += "$relative:$line: запрещённый SSH-канал: openChannel(\"$channelType\")"
                } else if (channelType != "direct-tcpip") {
                    // Любой другой тип канала тоже запрещён политикой "только туннель".
                    violations += "$relative:$line: неожиданный SSH-канал (разрешён только direct-tcpip): openChannel(\"$channelType\")"
                }
            }

            // Дополнительная страховка: запрещённые JSch-классы/маркеры не должны встречаться.
            forbiddenApiMarkers.forEach { marker ->
                val idx = text.indexOf(marker)
                if (idx >= 0) {
                    val line = lineNumber(text, idx)
                    violations += "$relative:$line: запрещённый SSH API/маркер: $marker"
                }
            }

            // Явно запрещаем запуск локальных/удалённых команд через Runtime/ProcessBuilder в main-коде.
            val forbiddenProcessMarkers = listOf("Runtime.getRuntime()", "ProcessBuilder(")
            forbiddenProcessMarkers.forEach { marker ->
                val idx = text.indexOf(marker)
                if (idx >= 0) {
                    val line = lineNumber(text, idx)
                    violations += "$relative:$line: запрещённый запуск процесса/команды: $marker"
                }
            }
        }

        assertTrue(
            "В production-коде не найден openChannel(\"direct-tcpip\") — " +
                "аудит туннельного режима недостоверен (ожидается SOCKS5 direct-tcpip forwarding)",
            directTcpIpFound
        )

        if (violations.isNotEmpty()) {
            fail(
                "Нарушение политики 'только SSH-туннель (ssh -N)': найдены запрещённые каналы/API:\n" +
                    violations.joinToString(separator = "\n")
            )
        }
    }

    private fun locateProjectRoot(): File {
        // В Docker/Gradle рабочая директория может быть /workspace или модуль app.
        val userDir = System.getProperty("user.dir") ?: "."
        val candidates = listOf(
            File(userDir),
            File(userDir).parentFile ?: File(".")
        )
        for (start in candidates) {
            var cur: File? = start.absoluteFile
            repeat(6) {
                val c = cur ?: return@repeat
                if (c.resolve("app/src/main/java").isDirectory && c.resolve("app/build.gradle.kts").isFile) {
                    return c
                }
                cur = c.parentFile
            }
        }
        fail("Не удалось найти корень проекта от user.dir=${System.getProperty("user.dir")}")
        return File(".")
    }

    private fun isAllowedUrl(url: String): Boolean {
        val normalized = url.lowercase()
        // Единственный разрешённый внешний URL — проверка связности через SSH-туннель.
        return normalized == "https://google.com" || normalized == "https://google.com/"
    }

    private fun isAllowedIpv4(ip: String): Boolean {
        if (ip.startsWith("127.")) return true
        if (ip in ALLOWED_PUBLIC_DNS_IPV4) return true
        if (ip in ALLOWED_SPECIAL_IPV4) return true
        // Приватные/внутренние адреса (RFC1918/CGNAT/link-local) не являются внешними
        // интернет-назначениями приложения. В проекте используются только как VPN/TUN
        // внутренние адреса или примеры в комментариях.
        if (isPrivateOrLocalIpv4(ip)) return true
        return false
    }

    private fun isPrivateOrLocalIpv4(ip: String): Boolean {
        val parts = ip.split('.').mapNotNull { it.toIntOrNull() }
        if (parts.size != 4) return false
        val a = parts[0]; val b = parts[1]
        return when {
            a == 10 -> true                         // 10.0.0.0/8
            a == 172 && b in 16..31 -> true         // 172.16.0.0/12
            a == 192 && b == 168 -> true            // 192.168.0.0/16
            a == 169 && b == 254 -> true            // link-local
            a == 100 && b in 64..127 -> true        // CGNAT
            else -> false
        }
    }

    private fun isAllowedXmlNamespace(url: String): Boolean {
        val normalized = url.lowercase()
        return normalized.startsWith("http://schemas.android.com/") ||
            normalized.startsWith("https://schemas.android.com/") ||
            normalized.startsWith("http://www.w3.org/") ||
            normalized.startsWith("https://www.w3.org/")
    }

    private fun hasLeadingZeroOctet(ip: String): Boolean {
        return ip.split('.').any { it.length > 1 && it.startsWith('0') }
    }

    private fun lineNumber(text: String, index: Int): Int {
        if (index <= 0) return 1
        var line = 1
        var i = 0
        val limit = minOf(index, text.length)
        while (i < limit) {
            if (text[i] == '\n') line++
            i++
        }
        return line
    }

    private companion object {
        val URL_REGEX = Regex("""https?://[^\s"'`)<]+""")
        val IPV4_REGEX = Regex(
            """\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"""
        )
        // Ищем вызовы JSch Session.openChannel("type") / ('type') в production-коде.
        val OPEN_CHANNEL_REGEX = Regex("""openChannel\(\s*["']([a-zA-Z0-9_-]+)["']\s*\)""")
        val ALLOWED_PUBLIC_DNS_IPV4 = setOf(
            "1.1.1.1", "1.0.0.1", // Cloudflare
            "8.8.8.8", "8.8.4.4", // Google DNS
            "9.9.9.9"             // Quad9
        )
        // Неспецифицированные/служебные адреса (не внешние назначения).
        val ALLOWED_SPECIAL_IPV4 = setOf(
            "0.0.0.0",       // unspecified (SOCKS5 BND.ADDR / VPN route base)
            "255.255.255.255" // broadcast (не используется как исходящее назначение)
        )
        val FORBIDDEN_TELEMETRY_MARKERS = listOf(
            "firebase",
            "crashlytics",
            "appmetrica",
            "sentry.io",
            "io.sentry",
            "google-analytics",
            "com.google.android.gms.analytics",
            "com.facebook.sdk",
            "com.appsflyer",
            "amplitude",
            "mixpanel",
            "newrelic",
            "bugsnag",
            "datadog-rum"
        )
    }
}
