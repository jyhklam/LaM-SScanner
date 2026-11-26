package com.lam.sscanner.ui.theme

import android.content.Context
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.graphics.Color
import com.lam.sscanner.engine.link.LinkVerdict
import com.lam.sscanner.engine.report.Severity
import com.lam.sscanner.engine.report.Tier

object RiskColors {
    val Red = Color(0xFFE5484D); val RedBg = Color(0xFF3A1416); val RedText = Color(0xFFFF8B8E)
    val Amber = Color(0xFFF5A524); val AmberBg = Color(0xFF3A2A0C); val AmberText = Color(0xFFF5B84A)
    val Green = Color(0xFF30A46C); val GreenBg = Color(0xFF10291D); val GreenText = Color(0xFF5FD39A)
    val Grey = Color(0xFF9AA1AD); val GreyBg = Color(0xFF23262D)

    fun tier(t: Tier) = when (t) { Tier.HIGH -> Triple(RedBg, RedText, Red); Tier.CAUTION -> Triple(AmberBg, AmberText, Amber); Tier.LOW -> Triple(GreenBg, GreenText, Green) }
    fun verdict(v: LinkVerdict) = when (v) {
        LinkVerdict.SUSPICIOUS_LINK -> Triple(RedBg, RedText, Red)
        LinkVerdict.DESTINATION_UNKNOWN -> Triple(AmberBg, AmberText, Amber)
        LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE -> Triple(GreenBg, GreenText, Green)
        LinkVerdict.UNSUPPORTED -> Triple(GreyBg, Grey, Grey)
    }
    fun severity(s: Severity) = when (s) {
        Severity.CRITICAL -> RedBg to RedText
        Severity.HIGH -> RedBg to RedText
        Severity.MEDIUM -> AmberBg to AmberText
        Severity.LOW, Severity.INFO -> GreyBg to Grey
    }
}

enum class ThemeChoice { SYSTEM, LIGHT, DARK }

object ThemePrefs {
    val choice = mutableStateOf(ThemeChoice.SYSTEM)
    fun load(ctx: Context) {
        val v = ctx.getSharedPreferences("ui", Context.MODE_PRIVATE).getString("theme", ThemeChoice.SYSTEM.name)
        choice.value = runCatching { ThemeChoice.valueOf(v!!) }.getOrDefault(ThemeChoice.SYSTEM)
    }
    fun save(ctx: Context, c: ThemeChoice) {
        choice.value = c
        ctx.getSharedPreferences("ui", Context.MODE_PRIVATE).edit().putString("theme", c.name).apply()
    }
}

private val Dark = darkColorScheme(
    primary = Color(0xFF6E9BFF), onPrimary = Color.White, background = Color(0xFF0F1115), surface = Color(0xFF15181E),
    surfaceVariant = Color(0xFF1A1D24), onSurface = Color(0xFFE8EAF0), onSurfaceVariant = Color(0xFF9AA1AD), outline = Color(0xFF2A2F3A),
)
private val Light = lightColorScheme(primary = Color(0xFF2A5BD7), onPrimary = Color.White)

@Composable
fun LaMTheme(content: @Composable () -> Unit) {
    val dark = when (ThemePrefs.choice.value) { ThemeChoice.SYSTEM -> isSystemInDarkTheme(); ThemeChoice.DARK -> true; ThemeChoice.LIGHT -> false }
    MaterialTheme(colorScheme = if (dark) Dark else Light, content = content)
}
