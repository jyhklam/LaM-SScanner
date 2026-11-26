package com.lam.sscanner.ui.home

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavHostController
import com.lam.sscanner.AppContainer
import com.lam.sscanner.data.db.LinkRecordEntity
import com.lam.sscanner.data.db.ScanRecordEntity
import com.lam.sscanner.engine.link.LinkVerdict
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.ui.Routes
import com.lam.sscanner.ui.common.formatTime
import com.lam.sscanner.ui.openLinks
import com.lam.sscanner.ui.theme.RiskColors

private sealed interface Recent { val at: Long }
private data class RecentScan(val r: ScanRecordEntity) : Recent { override val at: Long get() = r.createdAt }
private data class RecentLink(val r: LinkRecordEntity) : Recent { override val at: Long get() = r.createdAt }

@Composable
fun HomeScreen(container: AppContainer, nav: NavHostController) {
    val ctx = LocalContext.current
    val scans by container.scans.recent().collectAsState(initial = emptyList())
    val links by container.links.recent().collectAsState(initial = emptyList())
    var showPaste by remember { mutableStateOf(false) }
    var linkInfo by remember { mutableStateOf<LinkRecordEntity?>(null) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val uri = res.data?.data
        if (res.resultCode == Activity.RESULT_OK && uri != null) nav.navigate(Routes.scan(uri.toString(), "Picked file"))
    }
    fun pick(apkOnly: Boolean) {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            if (apkOnly) putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/vnd.android.package-archive", "application/octet-stream", "application/zip", "application/x-zip-compressed"))
            putExtra(DocumentsContract.EXTRA_INITIAL_URI, Uri.parse("content://com.android.providers.downloads.documents/root/downloads"))
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
        }
        picker.launch(i)
    }

    val recent = (scans.map { RecentScan(it) } + links.map { RecentLink(it) }).sortedByDescending { it.at }.take(20)

    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        item {
            Spacer(Modifier.height(16.dp))
            Text("LaM-SScanner", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            Text("● Offline — nothing you scan leaves this phone", color = RiskColors.GreenText, fontSize = 12.sp)
            Spacer(Modifier.height(14.dp))
            Column(
                Modifier.fillMaxWidth().background(Brush.linearGradient(listOf(Color(0xFF2A5BD7), Color(0xFF1D3F9A))), RoundedCornerShape(20.dp))
                    .clickable { pick(apkOnly = true) }.padding(22.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("📦", fontSize = 30.sp)
                Text("Scan an APK before installing", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 18.sp, textAlign = TextAlign.Center)
                Text("Opens your Downloads · .apk .xapk .apks .apkm", color = Color(0xFFD6E2FF), fontSize = 12.sp, textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SmallAction("🔗 Check a link", "paste or share", Modifier.weight(1f)) { showPaste = true }
                SmallAction("📄 Scan other file", "PDF, ZIP, documents", Modifier.weight(1f)) { pick(apkOnly = false) }
            }
            Spacer(Modifier.height(16.dp))
            Text("RECENT RESULTS", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(6.dp))
            if (recent.isEmpty()) Text("Nothing scanned yet. Share an APK or link from WhatsApp to LaM-SScanner, or tap the button above.",
                color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
        }
        items(recent, key = { (if (it is RecentScan) "s" else "l") + it.at }) { r ->
            when (r) {
                is RecentScan -> {
                    val tier = runCatching { Tier.valueOf(r.r.tier) }.getOrDefault(Tier.LOW)
                    val (_, fg, dot) = RiskColors.tier(tier)
                    RecentRow(dot, r.r.displayName, "${formatTime(r.r.createdAt)} · ${r.r.source}",
                        if (tier == Tier.LOW) r.r.headline else tier.label, if (r.r.kind == "ATTACHMENT" && tier == Tier.LOW) "" else r.r.score.toString(), fg) {
                        nav.navigate(Routes.report(r.r.id))
                    }
                }
                is RecentLink -> {
                    val v = runCatching { LinkVerdict.valueOf(r.r.verdict) }.getOrDefault(LinkVerdict.UNSUPPORTED)
                    val (_, fg, dot) = RiskColors.verdict(v)
                    RecentRow(dot, r.r.storedForm.substringAfter("://"), "${formatTime(r.r.createdAt)} · link", v.label, "", fg) { linkInfo = r.r }
                }
            }
        }
        item { Spacer(Modifier.height(24.dp)) }
    }

    if (showPaste) PasteDialog(onDismiss = { showPaste = false }) { text ->
        showPaste = false
        nav.openLinks(container, text)
    }
    linkInfo?.let { l ->
        AlertDialog(onDismissRequest = { linkInfo = null }, confirmButton = { TextButton(onClick = { linkInfo = null }) { Text("Close") } },
            title = { Text(runCatching { LinkVerdict.valueOf(l.verdict).label }.getOrDefault(l.verdict)) },
            text = { Text("${l.storedForm}\n\nOnly the site address is kept in history, not the full link.\n\n" +
                l.reasons.split(',').filter { it.isNotBlank() }.joinToString("\n") { "• " + it.lowercase().replace('_', ' ') }) })
    }
}

@Composable
private fun SmallAction(title: String, sub: String, modifier: Modifier, onClick: () -> Unit) {
    Column(modifier.background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(14.dp)).clickable(onClick = onClick).padding(12.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
        Text(title, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
        Text(sub, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
    }
}

@Composable
private fun RecentRow(dot: Color, name: String, meta: String, verdict: String, score: String, fg: Color, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp).background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(12.dp))
        .clickable(onClick = onClick).padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(10.dp).background(dot, CircleShape))
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(name, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 1)
            Text(meta, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp, maxLines = 1)
        }
        Column(horizontalAlignment = Alignment.End) {
            Text(verdict, color = fg, fontSize = 11.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.End)
            if (score.isNotEmpty()) Text(score, color = fg, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
fun PasteDialog(onDismiss: () -> Unit, onCheck: (String) -> Unit) {
    val ctx = LocalContext.current
    var text by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Check a link") },
        text = {
            Column {
                Text("Paste a link or a whole message. Nothing is opened and nothing is sent anywhere.", style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(text, { text = it.take(100_000) }, modifier = Modifier.fillMaxWidth(), minLines = 3, maxLines = 6,
                    placeholder = { Text("https://…") })
                TextButton(onClick = {
                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.let { text = it.take(100_000) }
                }) { Text("Paste from clipboard") }
            }
        },
        confirmButton = { TextButton(enabled = text.isNotBlank(), onClick = { onCheck(text) }) { Text("Check") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
