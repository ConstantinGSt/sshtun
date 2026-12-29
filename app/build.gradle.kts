import java.util.Properties
import java.io.FileInputStream

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    // KSP генерирует реализации Room DAO/Database.
    alias(libs.plugins.ksp)
}

// Читаем параметры подписи из gitignored-файла keystore.properties.
// Почему так: секреты (пароли/путь к .jks) не попадают в git и не хардкодятся в коде.
// Альтернатива: брать значения только из переменных окружения (CI-стиль), но тогда
// локальная сборка в Docker потребует ручной прокидки -e флагов; properties-файл проще.
val keystorePropertiesFile: File = rootProject.file("keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) {
        // Загружаем локальные секреты подписи; сам файл исключён через .gitignore.
        load(FileInputStream(keystorePropertiesFile))
    }
}

android {
    namespace = "com.proxyssh"
    // compileSdk оставляем 34: даёт доступ к API 34 при компиляции,
    // но сам APK таргетируется под поведение Android 13 (см. targetSdk ниже).
    compileSdk = 34

    defaultConfig {
        applicationId = "com.proxyssh"
        // MinSDK 26: требуется для VpnService-сценариев и современных API.
        minSdk = 26
        // Task 8.1: targetSdk понижен до 33 (Android 13) для совместимости с устройствами
        // вроде Hotwav Cyber 13 Pro. Альтернатива — оставить targetSdk 34 и добавить
        // условные манифесты/разрешения для API 34, но это сложнее и без выгоды для MVP.
        targetSdk = 33
        // Версия публичного релиза v1.0.0 (Task 23.2). versionCode монотонно растёт для обновлений.
        versionCode = 100
        versionName = "1.0.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // Конфигурация подписи релизного APK.
    // ВАЖНО (безопасность): release.jks и keystore.properties находятся в .gitignore.
    // Утечка ключа/паролей позволит злоумышленнику подписывать поддельные обновления.
    signingConfigs {
        // Task 19.1: явно включаем v1+v2 и для debug-сборки, чтобы установщики
        // китайских прошивок Android 13 (Cyber 13 Pro) принимали APK.
        // Используется стандартный debug-ключ AGP (не release-секрет).
        getByName("debug") {
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = false
            enableV4Signing = false
        }
        create("release") {
            if (keystorePropertiesFile.exists()) {
                // storeFile указывается относительно корня проекта (файл тоже gitignored).
                storeFile = rootProject.file(keystoreProperties["storeFile"] as String)
                storePassword = keystoreProperties["storePassword"] as String
                keyAlias = keystoreProperties["keyAlias"] as String
                keyPassword = keystoreProperties["keyPassword"] as String
            }
            // v1 (JAR signing) — совместимость со старыми Android/установщиками.
            // v2 (APK Signature Scheme v2) — криптографическая защита всего APK, требование задачи.
            // Оба включены явно: v2 даёт целостность, v1 — обратную совместимость.
            // Примечание: AGP 8+ по умолчанию может отключать v1 при minSdk>=24, поэтому задаём явно.
            enableV1Signing = true
            enableV2Signing = true
            // v3/v4 не требуются задачей; оставляем по умолчанию (выключены).
            enableV3Signing = false
            enableV4Signing = false
        }
    }

    buildTypes {
        debug {
            // Привязываем явно настроенный debug signingConfig (v1 + v2).
            signingConfig = signingConfigs.getByName("debug")
        }
        release {
            // R8 отключён на этапе инициализации; включим при подготовке релиза.
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Подписываем release только при наличии локального keystore.properties.
            // Это позволяет не ломать debug/CI-сборки без секретов, но в нашей задаче файл есть.
            if (keystorePropertiesFile.exists()) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
    }

    packaging {
        resources {
            // jsch, jspecify и bcprov-jdk18on дублируют служебный OSGI-манифест
            // во всех версиях multi-release JAR (9, 11, 15, ...) — исключаем шаблоном.
            excludes += "META-INF/versions/**/OSGI-INF/MANIFEST.MF"
        }
        // Task 7.2 / Task 17.2: в APK включаем только ARM ABI — .so для arm64-v8a
        // (64-битные устройства) и armeabi-v7a (32-битный userspace на Unisoc T606).
        // Локальный AAR hev-socks5-tunnel уже содержит только эти две архитектуры;
        // исключения для x86 оставляем как страховку от транзитивных зависимостей.
        jniLibs {
            excludes += "lib/x86/*.so"
            excludes += "lib/x86_64/*.so"
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    // Task 25.1: даёт androidx.lifecycle.compose.LocalLifecycleOwner для CompositionLocalProvider.
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.activity.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    // Расширенные Material-иконки (входит в Compose BOM).
    implementation(libs.androidx.material.icons.extended)

    // Room: БД профилей серверов + генерация кода через KSP.
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)

    // Шифрованное хранилище секретов (Android Keystore).
    implementation(libs.androidx.security.crypto)

    // SSH-клиент (Ed25519/ECDSA/RSA).
    implementation(libs.jsch)
    // Task 17.2: нативный движок hev-socks5-tunnel (TUN -> SOCKS5) в виде локального AAR.
    // Внутри: classes.jar с hev.htproxy.TProxyService и jni/{arm64-v8a,armeabi-v7a}/*.so,
    // собранные из официального исходника heiher/hev-socks5-tunnel (тег 2.21.0).
    implementation(files("libs/hev-socks5-tunnel.aar"))

    // Офлайн GeoIP: чтение .mmdb (GeoLite2-Country / аналог).
    implementation(libs.maxmind.db)

    // BouncyCastle: провайдер Ed25519 для Android < 13 (Task 13.1).
    // Без него mwiede:jsch на старых Android молча пропускает ED25519-ключи.
    implementation(libs.bouncycastle.bcprov)

    debugImplementation(libs.androidx.ui.tooling)

    testImplementation(libs.junit)
}
