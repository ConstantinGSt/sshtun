package com.proxyssh.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// Тёмная палитра в стиле минималистичных VPN-клиентов (Hiddify).
private val DarkColors = darkColorScheme(
    primary = Color(0xFF4CAF8C),
    onPrimary = Color(0xFF00382A),
    secondary = Color(0xFF80CBC4),
    background = Color(0xFF0E1512),
    surface = Color(0xFF16201C),
    surfaceVariant = Color(0xFF22302A)
)

// Светлая палитра с тем же зелёным акцентом.
private val LightColors = lightColorScheme(
    primary = Color(0xFF1F7A5C),
    onPrimary = Color.White,
    secondary = Color(0xFF3F7F73),
    background = Color(0xFFF4F8F5),
    surface = Color.White,
    surfaceVariant = Color(0xFFE1ECE6)
)

/** Единая Material 3-тема приложения с поддержкой системной тёмной/светлой темы. */
@Composable
fun ProxySshTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content
    )
}
