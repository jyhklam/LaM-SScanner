package com.lam.sscanner.ui.settings

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lam.sscanner.AppContainer
import com.lam.sscanner.engine.EngineInfo
import com.lam.sscanner.ui.common.SectionCard
import com.lam.sscanner.ui.common.SectionLabel
import com.lam.sscanner.ui.theme.ThemeChoice
import com.lam.sscanner.ui.theme.ThemePrefs
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(container: AppContainer) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val trusted by container.db.trust().trusted().collectAsState(initial = emptyList())
    val expected by container.db.trust().expected().collectAsState(initial = emptyList())
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Settings", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionLabel("Theme")
        ThemeChoice.entries.forEach { c ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = ThemePrefs.choice.value == c, onClick = { ThemePrefs.save(ctx, c) })
                Text(c.name.lowercase().replaceFirstChar { it.uppercase() })
            }
        }
        SectionLabel("Trusted signers (${trusted.size})")
        if (trusted.isEmpty()) Text("None. Use \"Trust this signer\" in a report to add one.", fontSize = 12.sp)
        trusted.forEach { t ->
            SectionCard {
                Text(t.packageName, fontWeight = FontWeight.SemiBold)
                Text(t.sha256.take(32) + "…", fontFamily = FontFamily.Monospace, fontSize
