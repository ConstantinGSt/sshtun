# Dockerfile для изолированной сборки Android-приложений.
# База: Eclipse Temurin JDK 17 (нужен для AGP 8.x и Gradle 8.x).
FROM eclipse-temurin:17-jdk-jammy

# Переменные окружения Android SDK (обязательны для Gradle и sdkmanager).
ENV ANDROID_HOME=/opt/android-sdk \
    ANDROID_SDK_ROOT=/opt/android-sdk \
    COMMANDLINE_TOOLS_VERSION=11076708 \
    PATH=/opt/android-sdk/cmdline-tools/latest/bin:/opt/android-sdk/platform-tools:${PATH}

# Устанавливаем утилиты, необходимые для скачивания и распаковки SDK.
# --no-install-recommends уменьшает размер образа.
RUN apt-get update && apt-get install -y --no-install-recommends \
        wget unzip git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Скачиваем и распаковываем Android Command Line Tools.
# Версия 11076708 соответствует актуальным cmdline-tools (latest).
RUN mkdir -p ${ANDROID_HOME}/cmdline-tools \
    && wget -q "https://dl.google.com/android/repository/commandlinetools-linux-${COMMANDLINE_TOOLS_VERSION}_latest.zip" -O /tmp/cmdline-tools.zip \
    && unzip -q /tmp/cmdline-tools.zip -d ${ANDROID_HOME}/cmdline-tools \
    # Переносим в каталог latest, как требует sdkmanager.
    && mv ${ANDROID_HOME}/cmdline-tools/cmdline-tools ${ANDROID_HOME}/cmdline-tools/latest \
    && rm /tmp/cmdline-tools.zip

# Принимаем лицензии SDK и устанавливаем нужные пакеты:
# платформы API 34/35, build-tools 34.0.0, platform-tools.
# yes | sdkmanager --licenses автоматически подтверждает все лицензии.
RUN yes | sdkmanager --licenses > /dev/null \
    && sdkmanager --install \
        "platforms;android-34" \
        "platforms;android-35" \
        "build-tools;34.0.0" \
        "platform-tools" \
    # Чистим временные файлы sdkmanager для уменьшения размера образа.
    && rm -rf ${ANDROID_HOME}/.temp ${ANDROID_HOME}/emulator

# Рабочая директория, куда будет монтироваться проект.
WORKDIR /workspace
