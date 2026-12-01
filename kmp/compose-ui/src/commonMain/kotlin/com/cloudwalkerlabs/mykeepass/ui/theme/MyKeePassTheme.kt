package com.cloudwalkerlabs.mykeepass.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/**
 * Semantic palette mirroring MyKeePass's desktop visual identity in Dark and Light modes.
 */
@Immutable
data class MyKeePassPalette(
    val isDark: Boolean,
    val bgCanvas: Color,
    val bgSidebar: Color,
    val bgSurface: Color,
    val bgSubtle: Color,
    val bgSelected: Color,
    val bgHover: Color,
    val border: Color,
    val borderStrong: Color,
    val textPrimary: Color,
    val textMuted: Color,
    val accent: Color,
    val accentHover: Color,
    val accentSoft: Color,
    val success: Color,
    val warning: Color,
    val danger: Color,
    val info: Color,
)

val DarkMyKeePassPalette = MyKeePassPalette(
    isDark = true,
    bgCanvas = Color(0xFF11151C),
    bgSidebar = Color(0xFF161B24),
    bgSurface = Color(0xFF1C232F),
    bgSubtle = Color(0xFF141922),
    bgSelected = Color(0xFF1B3532),
    bgHover = Color(0xFF232C3A),
    border = Color(0xFF2A3342),
    borderStrong = Color(0xFF24B47E),
    textPrimary = Color(0xFFEBF0F7),
    textMuted = Color(0xFF8D9BAE),
    accent = Color(0xFF1FB17A),
    accentHover = Color(0xFF29C78B),
    accentSoft = Color(0x291FB17A),
    success = Color(0xFF22C55E),
    warning = Color(0xFFF59E0B),
    danger = Color(0xFFEF4444),
    info = Color(0xFF38BDF8),
)

val LightMyKeePassPalette = MyKeePassPalette(
    isDark = false,
    bgCanvas = Color(0xFFF3F5F9),
    bgSidebar = Color(0xFFE9EEF5),
    bgSurface = Color(0xFFFFFFFF),
    bgSubtle = Color(0xFFF6F8FB),
    bgSelected = Color(0xFFDBF4EA),
    bgHover = Color(0xFFE5EBF3),
    border = Color(0xFFD5DCE6),
    borderStrong = Color(0xFF0F8F62),
    textPrimary = Color(0xFF141A24),
    textMuted = Color(0xFF5B6779),
    accent = Color(0xFF0F9668),
    accentHover = Color(0xFF0C7D56),
    accentSoft = Color(0x1F0F9668),
    success = Color(0xFF16A34A),
    warning = Color(0xFFD97706),
    danger = Color(0xFFDC2626),
    info = Color(0xFF0284C7),
)

val LocalMyKeePassPalette = staticCompositionLocalOf { DarkMyKeePassPalette }

private val MyKeePassTypography = Typography(
    headlineSmall = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 22.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleLarge = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp,
        lineHeight = 24.sp,
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp,
    ),
    titleSmall = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 13.sp,
        lineHeight = 18.sp,
    ),
    bodyLarge = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 21.sp,
    ),
    bodyMedium = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    bodySmall = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
    labelLarge = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.sp,
        lineHeight = 18.sp,
    ),
    labelMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
    labelSmall = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 14.sp,
        fontFamily = FontFamily.Monospace,
    ),
)

@Composable
fun MyKeePassTheme(
    darkTheme: Boolean = true,
    content: @Composable () -> Unit,
) {
    val palette = if (darkTheme) DarkMyKeePassPalette else LightMyKeePassPalette
    val colorScheme = if (darkTheme) {
        darkColorScheme(
            primary = palette.accent,
            onPrimary = Color.White,
            primaryContainer = palette.bgSelected,
            onPrimaryContainer = palette.textPrimary,
            secondary = palette.info,
            onSecondary = Color.White,
            background = palette.bgCanvas,
            onBackground = palette.textPrimary,
            surface = palette.bgSurface,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.bgSidebar,
            onSurfaceVariant = palette.textMuted,
            outline = palette.border,
            error = palette.danger,
            onError = Color.White,
        )
    } else {
        lightColorScheme(
            primary = palette.accent,
            onPrimary = Color.White,
            primaryContainer = palette.bgSelected,
            onPrimaryContainer = palette.textPrimary,
            secondary = palette.info,
            onSecondary = Color.White,
            background = palette.bgCanvas,
            onBackground = palette.textPrimary,
            surface = palette.bgSurface,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.bgSidebar,
            onSurfaceVariant = palette.textMuted,
            outline = palette.border,
            error = palette.danger,
            onError = Color.White,
        )
    }

    CompositionLocalProvider(LocalMyKeePassPalette provides palette) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = MyKeePassTypography,
            content = content,
        )
    }
}
