package com.lam.sscanner.ui.report

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavHostController
import com.lam.sscanner.platform.InstallerLabels
import com.lam.sscanner.AppContainer
import com.lam.sscanner.data.db.ScanRecordEntity
import com.lam.sscanner.engine.endpoints.EndpointExtractor
import com.lam.sscanner.engine.install.InstallOption
import com.lam.sscanner.engine.install.InstallPolicy
import com.lam.sscanner.engine.report.CheckState
import com.lam.sscanner.engine.report.Finding
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.Severity
import com.lam.sscanner.engine.report.TargetKind
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.engine.sign.BaselineResult
import com.lam.sscanner.platform.ApkInstaller
import com.lam.sscanner.platform.InstallOutcome
import com.lam.sscanner.platform.SafSource
import com.lam.sscanner.ui.common.DashedNote
import com.lam.sscanner.ui.common.Pill
import com.lam.sscanner.ui.common.SectionCard
import com.lam.sscanner.ui.common.SectionLabel
import com.lam.sscanner.ui.common.formatDate
import com.lam.sscanner.ui.common.formatTime
import com.lam.sscanner.ui.theme.RiskColors
import kotlinx.coroutines.launch

@Composable
fun ReportScreen(container: AppContainer, nav: NavHostController, id: Long) {
    val loaded by produceState<Pair<ScanRecordEntity, ScanReport>?>(null, id) { value = container.scans.get(id) }
    val pair = loaded
    if (pair == null) { Text("Loading…", Modifier.padding(24.dp)); return }
    val (record, r) = pair
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var expandAll by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var confirmInstall by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    var deleted by remember { mutableStateOf(false) }
    var pdfUri by remember(record.id) { mutableStateOf(record.pdfUri?.let(Uri::parse)) }

    LaunchedEffect(Unit) { container.installEvents.collect { message = it } }

    val isApk = r.target.kind == TargetKind.APK || r.target.kind == TargetKind.BUNDLE
    val uri = record.sourceUri?.let(Uri::parse)
    fun doInstall() = scope.launch {
        if (uri == null) { message = "The original file is no longer available. Share it to LaM-SScanner again."; return@launch }
        val (outcome, msg) = ApkInstaller(ctx).install(r, uri)
        if (outcome != InstallOutcome.STARTED) message = msg
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text(listOf(r.target.source, r.target.displayName).joinToString(" · "), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        if (r.packageName != null) Text("${r.packageName}" + (r.versionName?.let { " · v$it" } ?: ""), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        if (r.appLabel != null && r.appLabel != r.target.displayName) Text("Calls itself: ${r.appLabel}", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        r.installSource?.let { src -> Text("Installed by: ${installedBy(src)}", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp) }
        VerdictCard(r)

        val visible = r.score.findings
        if (visible.isEmpty()) Text("No rule found anything to flag.", Modifier.padding(vertical = 8.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
        visible.forEach { f -> FindingCard(f, expandAll, r.packageName) { pkg, rule -> scope.launch { container.scans.markExpected(pkg, rule); message = "Marked as expected for $pkg. It applies from the next scan." } } }

        if (r.score.info.isNotEmpty()) {
            SectionLabel("Good to know")
            r.score.info.forEach { f -> SectionCard { Text(f.title, fontWeight = FontWeight.SemiBold); Text(f.why, style = MaterialTheme.typography.bodySmall) } }
        }
        r.notes.filter { it != "No trusted baseline" }.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }

        DashedNote("What to do:", whatToDo(r))

        // Actions
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            if (uri != null && !deleted && SafSource.canDelete(ctx, uri)) {
                Button(onClick = { confirmDelete = true }, modifier = Modifier.weight(1f)) { Text("Delete file") }
            }
            if (isApk) when (InstallPolicy.option(r)) {
                InstallOption.ALLOWED -> OutlinedButton(onClick = { doInstall() }, modifier = Modifier.weight(1f)) { Text("Install") }
                InstallOption.CONFIRM -> OutlinedButton(onClick = { confirmInstall = true }, modifier = Modifier.weight(1f)) { Text("Install…") }
                InstallOption.HIDDEN -> {}
            }
            OutlinedButton(onClick = { expandAll = !expandAll }, modifier = Modifier.weight(1f)) { Text(if (expandAll) "Less detail" else "Full report") }
        }
        if (isApk && InstallPolicy.option(r) == InstallOption.HIDDEN) {
            Text("Install is not offered for High-risk results.", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (uri != null && !SafSource.canDelete(ctx, uri)) {
            Text("To delete it, remove it in WhatsApp or your file manager.", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        CoverageSection(r, expandAll)
        r.signer?.let { s ->
            SectionLabel("Signer")
            SectionCard {
                Text("Signature schemes: v1 ${mark(s.v1)} · v2 ${mark(s.v2)} · v3 ${mark(s.v3)}" + if (s.debugKey) " · debug key" else "",
                    fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                s.signers.forEach { c ->
                    Text("SHA-256 ${c.sha256.chunked(2).joinToString(":")}", fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                    if (expandAll) Text("${c.subject}\nValid ${formatDate(c.notBefore)} – ${formatDate(c.notAfter)}", fontSize = 11.sp)
                }
                Text(when (s.baseline) {
                    BaselineResult.MATCH -> "Same signer as the installed app."
                    BaselineResult.ROTATED_OK -> "Signer changed through a verified key rotation."
                    BaselineResult.MISMATCH -> "Different signer from the version you trust!"
                    BaselineResult.NO_BASELINE -> "No trusted baseline"
                }, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                if (s.baseline == BaselineResult.NO_BASELINE && r.packageName != null && s.signers.size == 1) {
                    TextButton(onClick = { scope.launch { container.scans.markTrustedSigner(r.packageName!!, s.signers.single().sha256); message = "Saved. Future versions of ${r.packageName} must have this signer." } }) {
                        Text("Trust this signer for future versions")
                    }
                }
                s.errors.takeIf { expandAll }?.forEach { Text("• $it", fontSize = 10.sp) }
            }
        }
        r.endpoints?.takeIf { it.all.isNotEmpty() }?.let { e ->
            SectionLabel("Internet addresses found (${e.all.size})")
            SectionCard {
                val shown = if (expandAll) e.all else e.all.take(8)
                if (e.firstParty.isNotEmpty()) Text("App's own code", fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                shown.filter { it in e.firstParty }.forEach { Text(it.value.take(120), fontFamily = FontFamily.Monospace, fontSize = 10.sp) }
                if (e.thirdParty.isNotEmpty()) Text("Add-ons and libraries", fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                shown.filter { it in e.thirdParty }.forEach { Text(it.value.take(120), fontFamily = FontFamily.Monospace, fontSize = 10.sp) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("hosts", EndpointExtractor.hostsFile(e)))
                        Toast.makeText(ctx, "Hosts list copied", Toast.LENGTH_SHORT).show()
                    }) { Text("Copy hosts") }
                    TextButton(onClick = {
                        val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, EndpointExtractor.hostsFile(e))
                        ctx.startActivity(Intent.createChooser(send, "Share hosts list"))
                    }) { Text("Share hosts file") }
                }
            }
        }
        SectionLabel("PDF report")
        SectionCard {
            if (!container.pdf.canSave) Text("PDF saving needs Android 10 or newer.", fontSize = 12.sp)
            else {
                Text(if (pdfUri != null) "Saved as PDF in Documents/LaM-SScanner" else "No PDF saved for this report yet.", fontSize = 12.sp)
                fun withPdf(action: (Uri) -> Unit) = scope.launch {
                    val u = container.scans.ensurePdf(record.id)
                    pdfUri = u
                    if (u == null) message = "The PDF couldn't be saved." else action(u)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (pdfUri == null) TextButton(onClick = { withPdf { message = "Saved as PDF in Documents/LaM-SScanner." } }) { Text("Save PDF") }
                    else {
                        TextButton(onClick = {
                            withPdf { u ->
                                val send = Intent(Intent.ACTION_SEND).setType("application/pdf").putExtra(Intent.EXTRA_STREAM, u)
                                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                ctx.startActivity(Intent.createChooser(send, "Share PDF report"))
                            }
                        }) { Text("Share PDF") }
                        TextButton(onClick = {
                            withPdf { u ->
                                val view = Intent(Intent.ACTION_VIEW).setDataAndType(u, "application/pdf").addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                try { ctx.startActivity(view) } catch (e: ActivityNotFoundException) { message = "No PDF viewer found." }
                            }
                        }) { Text("Open PDF") }
                    }
                }
            }
        }
        SectionLabel("File")
        Text("SHA-256 ${r.target.sha256 ?: "unavailable"}", fontFamily = FontFamily.Monospace, fontSize = 10.sp)
        Text("Scanned ${formatTime(r.scannedAt)} · ${r.target.sizeBytes / 1024} KB", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(32.dp))
    }

    message?.let { m -> AlertDialog(onDismissRequest = { message = null }, confirmButton = { TextButton(onClick = { message = null }) { Text("OK") } }, text = { Text(m) }) }
    if (confirmInstall) AlertDialog(
        onDismissRequest = { confirmInstall = false },
        title = { Text("Install anyway?") },
        text = {
            Column {
                val top = r.score.findings.filter { it.awarded > 0 }.take(3)
                if (top.isNotEmpty()) { Text("This app was rated ${r.score.tier.label} because:"); top.forEach { Text("• ${it.title}") } }
                if (!r.coverage.complete) {
                    Text("Some checks didn't finish, so parts of this app were not inspected:")
                    r.coverage.notCompleted.forEach { Text("• ${checkName(it.id)}" + (it.reason?.let { why -> " — $why" } ?: "")) }
                }
            }
        },
        confirmButton = { TextButton(onClick = { confirmInstall = false; doInstall() }) { Text("Install anyway") } },
        dismissButton = { TextButton(onClick = { confirmInstall = false }) { Text("Cancel") } },
    )
    if (confirmDelete && uri != null) AlertDialog(
        onDismissRequest = { confirmDelete = false },
        title = { Text("Delete this file?") },
        text = { Text(r.target.displayName) },
        confirmButton = { TextButton(onClick = { confirmDelete = false; deleted = SafSource.delete(ctx, uri); message = if (deleted) "File deleted." else "The file couldn't be deleted here." }) { Text("Delete") } },
        dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
    )
}

private fun mark(b: Boolean) = if (b) "✓" else "✗"

@Composable
private fun VerdictCard(r: ScanReport) {
    val (bg, fg, _) = RiskColors.tier(r.score.tier)
    val isApk = r.target.kind != TargetKind.ATTACHMENT
    val title = if (r.score.tier == Tier.LOW) r.headline else r.score.tier.label
    val sub = when (r.score.tier) {
        Tier.HIGH -> if (isApk) "Don't install this app." else "Don't open this file."
        Tier.CAUTION -> if (isApk) "Review the findings before installing." else "Review the findings before opening."
        Tier.LOW -> if (r.coverage.complete) "Offline checks found nothing serious. This is not a guarantee." else "Some checks didn't finish — see below."
    }
    Column(Modifier.fillMaxWidth().padding(vertical = 10.dp).background(bg, RoundedCornerShape(16.dp)).padding(14.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(title, color = fg, fontSize = 22.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            Text("${r.score.score}", color = fg, fontSize = 28.sp, fontWeight = FontWeight.ExtraBold)
        }
        Text(sub, color = fg.copy(alpha = 0.85f), fontSize = 12.sp)
        Spacer(Modifier.height(6.dp))
        Text(if (r.coverage.complete) "✓ All checks completed" else "Scan incomplete — ${r.coverage.notCompleted.size} check(s) didn't finish",
            color = Color(0xFFB8BEC9), fontSize = 11.5.sp)
        Text("Points add up; the score stops at 100.", color = Color(0xFFB8BEC9), fontSize = 11.sp)
    }
}

@Composable
private fun FindingCard(f: Finding, expandAll: Boolean, pkg: String?, onExpected: (String, String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val show = open || expandAll
    val (bg, fg) = RiskColors.severity(f.severity)
    SectionCard {
        Row(verticalAlignment = Alignment.Top) {
            Text(f.title, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            if (f.suppressedBy == null) Pill(f.badge, bg, fg)
            else Pill(if (f.suppressedBy == "EXPECTED") "Expected · 0" else "Covered · 0", RiskColors.GreyBg, RiskColors.Grey)
        }
        Text(f.why, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp))
        if (f.suppressedBy != null && f.suppressedBy != "EXPECTED") Text("Counted as part of a bigger finding above.", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(if (show) "Hide details ‹" else "Show details ›", color = MaterialTheme.colorScheme.primary, fontSize = 12.5.sp,
            modifier = Modifier.padding(top = 6.dp).clickable { open = !open })
        if (show) {
            f.evidence.forEach { s ->
                Text("${s.id} — ${s.evidence}  [${s.origin.name.lowercase().replace('_', ' ')}]", fontFamily = FontFamily.Monospace, fontSize = 10.sp,
                    modifier = Modifier.padding(top = 2.dp))
            }
            Text("Rule ${f.ruleId} · ${f.points} points", fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (pkg != null && f.suppressedBy == null && f.severity != Severity.CRITICAL) {
                TextButton(onClick = { onExpected(pkg, f.ruleId) }) { Text("This is expected for this app") }
            }
        }
    }
}

@Composable
private fun CoverageSection(r: ScanReport, expandAll: Boolean) {
    val missing = r.coverage.notCompleted
    if (missing.isEmpty() && !expandAll) return
    SectionLabel(if (missing.isEmpty()) "Checks" else "Scan incomplete")
    SectionCard {
        r.coverage.checks.filter { expandAll || it.state != CheckState.COMPLETED }.forEach { c ->
            Text("${checkName(c.id)}: ${c.state.name.lowercase()}" + (c.reason?.let { " — $it" } ?: ""), fontSize = 12.sp)
        }
        if (missing.isNotEmpty()) Text("Findings above were still verified. An incomplete scan is not itself a sign of danger.", fontSize = 11.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

private fun checkName(id: String) = mapOf(
    "hash" to "File fingerprint", "zip.headers" to "Archive structure", "manifest" to "App manifest", "resources.xml" to "App resources",
    "dex" to "App code", "native" to "Native libraries", "assets" to "Hidden files", "signature" to "Signature", "splits" to "Split APKs",
    "endpoints" to "Internet addresses", "filename" to "File name", "content.type" to "File type", "archive.peek" to "Archive contents",
    "pdf.active" to "PDF actions", "attachment" to "Attachment checks", "identity.label" to "App name", "identity" to "Genuine-app check",
).getOrDefault(id, id)

/** "Chrome", "Play Store", or "Package installer (sideloaded)" when nothing better is known. */
internal fun installedBy(src: com.lam.sscanner.engine.identity.InstallSource): String =
    src.initiatorLabel ?: InstallerLabels.label(src.initiator ?: src.installer)

private fun whatToDo(r: ScanReport): String {
    val top = r.score.findings.firstOrNull { it.awarded > 0 }
    return when {
        r.score.tier == Tier.HIGH -> top?.next ?: "Don't open or install it. Delete the file."
        r.score.tier == Tier.CAUTION -> top?.next ?: "Install only if you trust where it came from."
        !r.coverage.complete -> "Some checks didn't finish. Only install apps from sources you trust."
        else -> "Nothing serious was found offline. Still install only apps from sources you trust."
    }
}
