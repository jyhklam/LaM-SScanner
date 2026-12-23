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
        if (trusted.isEmpty()) Text("None. Use 'Trust this signer' in a report to add one.", fontSize = 12.sp)
        trusted.forEach { t ->
            SectionCard {
                Text(t.packageName, fontWeight = FontWeight.SemiBold)
                Text(t.sha256.take(32) + "...", fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                TextButton(onClick = { scope.launch { container.db.trust().removeTrusted(t.packageName, t.sha256) } }) { Text("Remove") }
            }
        }
        SectionLabel("Marked as expected (${expected.size})")
        if (expected.isEmpty()) Text("None. In a report, open a finding's details to mark it as expected for that app.", fontSize = 12.sp)
        expected.forEach { e ->
            SectionCard {
                Text("${e.packageName}: ${e.ruleId}", fontSize = 12.sp)
                TextButton(onClick = { scope.launch { container.db.trust().removeExpected(e.packageName, e.ruleId) } }) { Text("Remove") }
            }
        }
        SectionLabel("App updates")
        UpdateSection(container)
        SectionLabel("About LaM-SScanner")
        SectionCard {
            Text("Scanning is offline - files, apps and links you check never leave this phone. The internet is used only when you tap Check for updates.", fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(6.dp))
            val appVersion = runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull() ?: "?"
            Text("Version $appVersion", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            Text("Rules schema ${EngineInfo.RULES_SCHEMA.substringAfter('/')} - weights v${EngineInfo.WEIGHTS_VERSION} - Milestone 1", fontSize = 12.sp)
            Text("Known-malware list: ${container.knownMalwareInfo}", fontSize = 12.sp)
            Spacer(Modifier.height(6.dp))
            Text("Permissions LaM-SScanner holds:", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            Text("- See installed apps (QUERY_ALL_PACKAGES): to list and scan the apps on this phone.", fontSize = 12.sp)
            Text("- Internet (INTERNET): only to check GitHub for a new LaM-SScanner version and download it when you ask. Nothing you scan is sent.", fontSize = 12.sp)
            Text("- Install apps you approve (REQUEST_INSTALL_PACKAGES): only when you tap Install on a report; Android always asks you to confirm. LaM-SScanner's own rules would rate this power as Medium (+25), so it is shown here openly.", fontSize = 12.sp)
            Spacer(Modifier.height(6.dp))
            Text("A result describes the evidence found offline. It is never a guarantee that a file or link is safe.", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(24.dp))
    }
}
