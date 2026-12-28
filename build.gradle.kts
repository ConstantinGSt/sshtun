// Корневой build-скрипт: объявляет плагины без применения к корню.
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.compose) apply false
    // KSP объявляется в корне и применяется в модуле app.
    alias(libs.plugins.ksp) apply false
}
