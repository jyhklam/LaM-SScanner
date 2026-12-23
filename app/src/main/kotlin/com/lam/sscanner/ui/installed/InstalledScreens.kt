package com.lam.sscanner.ui.installed

import com.lam.sscanner.data.repo.newSinceBaseline
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavHostController
import com.lam.sscanner.AppContainer
import com.lam.sscanner.data.db.PackageResult
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.platform.InstallerLabels
import com.lam.sscanner.platform.InstalledApp
import com.lam.sscanner.ui.Routes
import com.lam.sscanner.ui.common.Pill
import com.lam.sscanner.ui.common.SectionCard
import com.lam.sscanner.ui.common.formatDate
import com.lam.sscanner.ui.common.formatTime
import com.lam.sscanner.ui.theme.RiskColors
import kotlinx.coroutines.launch

private enum class Filter(val label: String) {
    NEW_SINCE_BASELINE("New since baseline"), NOT_PLAY("Not from Play Store"), NO_ICON("No icon"), NEVER_SCANNED("Never scanned"), SYSTEM("Show system apps")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InstalledScreen(container: AppContainer, nav: NavHostController) {
    val apps by produceState<List<InstalledApp>?>(null) { value = container.installed.load() }
    val results by container.db.scans().latestPerPackage().collectAsState(initial = emptyList())
    val baseline by container.installed.baseline().collectAsState(initial = emptyList())
    var filters by remember { mutableStateOf(setOf<Filter>()) }
    var confirmBaseline by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val byPkg = results.associateBy { it.packageName }
    val newSince = remember(apps, baseline) { newSinceBaseline(apps.orEmpty(), baseline) }

    val list = apps.orEmpty()
        .filter { Filter.SYSTEM in filters || !it.isSystem }
        .filter { Filter.NOT_PLAY !in filters || !InstallerLabels.isPlayStore(it.installer) }
        .filter { Filter.NO_ICON !in filters || !it.hasLauncher }
        .filter { Filter.NEVER_SCANNED !in filters || it.packageName !in byPkg }
        .filter { Filter.NEW_SINCE_BASELINE !in filters || it.packageName in newSince }
        .sortedByDescending { it.firstInstall }

    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        item {
            Spacer(Modifier.height(16.dp))
            Text("Installed apps", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            Text(if (apps == null) "Loading…" else "${list.size} shown of ${apps!!.size} visible to LaM-SScanner · newest first",
                fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Filter.entries.filter { it != Filter.NEW_SINCE_BASELINE || baseline.isNotEmpty() }.forEach { f ->
                    FilterChip(selected = f in filters, onClick = { filters = if (f in filters) filters - f else filters + f }, label = { Text(f.label) })
                }
            }
            Button(onClick = { nav.navigate(Routes.CHECKUP) }, modifier = Modifier.fillMaxWidth()) { Text("Phone checkup") }
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedButton(onClick = { confirmBaseline = true }, enabled = apps != null) { Text("Save review baseline") }
                Spacer(Modifier.padding(4.dp))
                Text(baseline.maxOfOrNull { it.savedAt }?.let { "Saved ${formatTime(it)} (${baseline.size} apps)" } ?: "No baseline yet",
                    fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.height(6.dp))
        }
        items(list, key = { it.packageName }) { a -> AppRow(a, byPkg[a.packageName]) { nav.navigate(Routes.app(a.packageName)) } }
        item { Spacer(Modifier.height(24.dp)) }
    }

    if (confirmBaseline) AlertDialog(
        onDismissRequest = { confirmBaseline = false },
        title = { Text("Save review baseline?") },
        text = { Text("Saves the list of apps on this phone now. Later, use the \"New since baseline\" filter to see which apps appeared after today. It doesn't show who approved apps already installed.") },
        confirmButton = { TextButton(onClick = { confirmBaseline = false; apps?.let { a -> scope.launch { container.installed.saveBaseline(a) } } }) { Text("Save") } },
        dismissButton = { TextButton(onClick = { confirmBaseline = false }) { Text("Cancel") } },
    )
}

@Composable
private fun AppRow(a: InstalledApp, last: PackageResult?, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp).background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(12.dp))
        .clickable(onClick = onClick).padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(a.label, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 1)
            Text("${InstallerLabels.label(a.installer)} · installed ${formatDate(a.firstInstall)}" + (if (!a.hasLauncher) " · no icon" else "") + (if (a.isSystem) " · system" else ""),
                fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
        last?.let {
            val tier = runCatching { Tier.valueOf(it.tier) }.getOrDefault(Tier.LOW)
            val (bg, fg, _) = RiskColors.tier(tier)
            Pill(if (tier == Tier.LOW) "Low · ${it.score}" else "${tier.label} · ${it.score}", bg, fg)
        }
    }
}

@Composable
fun AppDetailScreen(container: AppContainer, nav: NavHostController, pkg: String) {
    val app by produceState<InstalledApp?>(null, pkg) { value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { container.installed.get(pkg) } }
    val last by container.db.scans().latestFor(pkg).collectAsState(initial = null)
    val a = app ?: run { Text("Loading…", Modifier.padding(24.dp)); return }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text(a.label, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text(a.packageName, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
        Spacer(Modifier.height(10.dp))
        SectionCard {
            Text("Version ${a.versionName ?: "?"} (${a.versionCode})")
            Text("Installed ${formatTime(a.firstInstall)}")
            Text("Last updated ${formatTime(a.lastUpdate)}")
            Text("Installed by: ${InstallerLabels.label(a.installer)}")
            Text(if (a.hasLauncher) "Has an app icon" else "No app icon (normal for some helper and system apps)")
            if (a.isSystem) Text("System app")
            a.signerSha256.forEach { Text("Signer SHA-256 ${it.chunked(2).joinToString(":")}", fontFamily = FontFamily.Monospace, fontSize = 10.sp) }
            if (a.signerSha256.isEmpty()) Text("Signer not readable", fontSize = 12.sp)
            if (a.splitSourceDirs.isNotEmpty()) Text("${a.splitSourceDirs.size} split APK(s)", fontSize = 12.sp)
        }
        Spacer(Modifier.height(10.dp))
        Button(onClick = { nav.navigate(Routes.scanApp(pkg)) }, modifier = Modifier.fillMaxWidth()) { Text("Scan this app") }
        last?.let { r ->
            TextButton(onClick = { nav.navigate(Routes.report(r.id)) }) { Text("Last result: ${r.headline} (${r.score}) · ${formatTime(r.createdAt)}") }
        }
        Text("Missing icons and unknown installers are context, not proof of anything bad.", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
