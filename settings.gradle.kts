pluginManagement {
    repositories {
        // Официальный репозиторий Google нужен для Android Gradle Plugin.
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "ProxySsh"
include(":app")
