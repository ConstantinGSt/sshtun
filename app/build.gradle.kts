plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    // KSP генерирует реализации Room DAO/Database.
    alias(libs.plugins.ksp)
}

android {
    namespace = "com.proxyssh"
    // Task 7.1: понижаем compileSdk с 35 до 34, чтобы манифест (Android 15)
    // был совместим с установщиком Android 13 (Hotwav Cyber 13 Pro / Unisoc T606).
    compileSdk = 34

    defaultConfig {
        applicationId = "com.proxyssh"
        // MinSDK 26: требуется для VpnService-сценариев и современных API.
        minSdk = 26
        // Task 7.1: targetSdk тоже снижаем до 34 (совместимость с Android 13).
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            // R8 отключён на этапе инициализации; включим при подготовке релиза.
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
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
            // jsch и jspecify содержат одинаковый служебный OSGI-манифест в multi-release JAR.
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
        // Task 7.2: в APK включаем только ARM ABI — .so для arm64-v8a (64-битные устройства)
        // и armeabi-v7a (32-битный userspace на Unisoc T606). Из AAR зависимости tun2socks
        // попадают jni/<abi>/libgojni.so для x86/x86_64 — их исключаем из пакета.
        jniLibs {
            excludes += "lib/x86/*.so"
            excludes += "lib/x86_64/*.so"
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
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

    // SSH-клиент (Ed25519/ECDSA/RSA) и tun2socks (TUN -> SOCKS5).
    implementation(libs.jsch)
    implementation(libs.tun2socks)

    // Офлайн GeoIP: чтение .mmdb (GeoLite2-Country / аналог).
    implementation(libs.maxmind.db)

    debugImplementation(libs.androidx.ui.tooling)

    testImplementation(libs.junit)
}
