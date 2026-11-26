package com.lam.sscanner.ui.link

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavHostController
import com.lam.sscanner.AppContainer
import com.lam.sscanner.engine.link.LinkInspector
import com.lam.sscanner.engine.link.LinkResult
import com.lam.sscanner.engine.link.LinkVerdict
import com.lam.sscanner.engine.link.OfficialBrand
import com.lam.sscanner.ui.Routes
import com.lam.sscanner.ui.common.DashedNote
import com.lam.sscanner.ui.common.Pill
import com.lam.sscanner.ui.common.SectionCard
import com.lam.sscanner.ui.theme.RiskColors

@Composable
fun LinkPickerScreen(container: AppContainer, nav: NavHostController) {
    val urls by container.linkSession.collectAsState()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Which link do you want to check?", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(4.dp))
        if (urls.isEmpty()) Text("No links were found in that text.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        urls.forEachIndexed { i, u ->
            SectionCard(Modifier.clickable { nav.navigate(Routes.linkResult(i)) }) {
                Text(hostOf(u), fontWeight = FontWeight.Bold)
                Text(u.take(200), fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (urls.size >= 20) Text("Only the first 20 links are shown.", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

private fun hostOf(u: String) = u.substringAfter("://", u).substringBefore('/').substringAfterLast('@').ifEmpty { u.take(40) }

@Composable
fun LinkResultScreen(container: AppContainer, nav: NavHostController, index: Int) {
    val urls by container.linkSession.collectAsState()
    val url = urls.getOrNull(index)
    if (url == null) { Text("This link is no longer available. Share or paste it again.", Modifier.padding(24.dp)); return }
    val result by produceState<LinkResult?>(null, url) { value = container.links.inspect(url) }
    val r = result ?: run { Text("Checking offline…", Modifier.padding(24.dp)); return }
    val ctx = LocalContext.current
    var chooseBrand by remember { mutableStateOf(false) }
    val (bg, fg, _) = RiskColors.verdict(r.verdict)

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text(if (urls.size > 1) "Link ${index + 1} of ${urls.size}" else "Shared link", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        Column(Modifier.fillMaxWidth().padding(vertical = 10.dp).background(bg, RoundedCornerShape(16.dp)).padding(14.dp)) {
            Text(r.verdict.label, color = fg, fontSize = 21.sp, fontWeight = FontWeight.Bold)
            Text(subline(r), color = fg.copy(alpha = 0.85f), fontSize = 12.sp)
        }
        // URL with the real owner highlighted
        Column(Modifier.fillMaxWidth().border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(12.dp)).padding(10.dp)) {
            Text(highlight(r), fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            r.registrableDomain?.let { Text("Real owner: $it" + if (r.officialMatch) " · ✓ on LaM-SScanner's official list (${r.brand?.name})" else "", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            if (r.unicodeHost != null && r.asciiHost != null && r.unicodeHost != r.asciiHost) {
                Text("Looks like: ${r.unicodeHost}\nReally is: ${r.asciiHost}", fontSize = 11.sp, color = RiskColors.RedText)
            }
        }
        Spacer(Modifier.height(8.dp))
        r.reasons.forEach { reason ->
            val (rb, rf) = RiskColors.severity(reason.severity)
            SectionCard {
                Text(reason.title, fontWeight = FontWeight.Bold)
                Pill(reason.severity.word, rb, rf)
                Text(if (reason.name == "BRAND_IMPERSONATION" && r.brand != null) "\"${r.brand!!.name}\" appears in the address, but the site belongs to ${r.registrableDomain}." else reason.why,
                    style = MaterialTheme.typography.bodyMedium)
            }
        }
        DashedNote(if (r.verdict == LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE) "Still careful:" else "What to do:", advice(r))

        val brand = r.brand
        if (brand != null && !r.officialMatch) {
            Button(onClick = { openOfficial(ctx, brand) }, modifier = Modifier.fillMaxWidth()) { Text("Open official ${brand.name} app") }
        }
        if (r.verdict == LinkVerdict.DESTINATION_UNKNOWN) {
            OutlinedButton(onClick = { chooseBrand = true }, modifier = Modifier.fillMaxWidth()) { Text("Choose official app…") }
        }
        if (r.browserHandoffAllowed) {
            if (r.verdict == LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE) Button(onClick = { openBrowser(ctx, r.url) }, modifier = Modifier.fillMaxWidth()) { Text("Open in browser") }
            else OutlinedButton(onClick = { openBrowser(ctx, r.url) }, modifier = Modifier.fillMaxWidth()) { Text("Open in browser anyway") }
        } else {
            Text("This isn't a web link, so LaM-SScanner won't open it. It is shown as text only:", fontSize = 12.sp)
            Text(r.url.take(500), fontFamily = FontFamily.Monospace, fontSize = 11.sp)
        }
        TextButton(onClick = { nav.popBackStack() }) { Text("Close") }
        Text("Checked offline: " + LinkInspector.CHECKS.joinToString(" · ") +
            ". Checking a link never tells you who really sent it.", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(24.dp))
    }

    if (chooseBrand) {
        val brands = remember { LinkInspector.fromResources().allBrands }
        AlertDialog(onDismissRequest = { chooseBrand = false }, confirmButton = { TextButton(onClick = { chooseBrand = false }) { Text("Close") } },
            title = { Text("Open the official app or site") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) { brands.forEach { b -> Text(b.name, Modifier.fillMaxWidth().clickable { chooseBrand = false; openOfficial(ctx, b) }.padding(vertical = 8.dp)) } } })
    }
}

private fun subline(r: LinkResult) = when (r.verdict) {
    LinkVerdict.SUSPICIOUS_LINK -> r.brand?.takeIf { !r.officialMatch }?.let { "This is not ${it.name}'s website. Don't enter any details." }
        ?: "Warning signs found. Don't enter any details."
    LinkVerdict.DESTINATION_UNKNOWN -> "This is a short link. LaM-SScanner can't see where it really goes without going online."
    LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE -> "Offline checks found nothing wrong. This doesn't prove the page or the sender is genuine."
    LinkVerdict.UNSUPPORTED -> "This isn't a normal web link."
}

private fun advice(r: LinkResult) = when (r.verdict) {
    LinkVerdict.SUSPICIOUS_LINK -> r.brand?.takeIf { !r.officialMatch }?.let { "Don't open it. If you're worried about your ${it.name} account, open the official app yourself." }
        ?: "Don't open it, and never enter passwords or TAC/OTP codes on it."
    LinkVerdict.DESTINATION_UNKNOWN -> "Ask the sender what it is. If it's about a parcel, bank or payment, use the official app instead of this link."
    LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE -> "Never enter banking passwords or TAC/OTP codes from a link someone sent you."
    LinkVerdict.UNSUPPORTED -> "Links like this can open other apps or run code. Ignore it unless you know exactly what it is."
}

private fun highlight(r: LinkResult) = buildAnnotatedString {
    val host = r.unicodeHost ?: r.asciiHost ?: ""
    val reg = r.registrableDomain ?: ""
    val shown = r.url.take(300)
    val hIdx = shown.indexOf(host)
    val rIdx = if (hIdx >= 0 && reg.isNotEmpty()) shown.indexOf(reg, hIdx).takeIf { it >= 0 } ?: -1 else -1
    if (rIdx < 0) { append(shown); return@buildAnnotatedString }
    append(shown.substring(0, rIdx))
    withStyle(SpanStyle(color = Color.White, background = if (r.officialMatch) Color(0xFF1B3D2B) else Color(0xFF4A1D20), fontWeight = FontWeight.Bold)) {
        append(shown.substring(rIdx, rIdx + reg.length))
    }
    append(shown.substring(rIdx + reg.length))
}

private fun openBrowser(ctx: Context, url: String) {
    val i = Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE)
    ctx.startActivity(Intent.createChooser(i, "Open with"))
}

private fun openOfficial(ctx: Context, b: OfficialBrand) {
    val launch = b.appPackage?.let { ctx.packageManager.getLaunchIntentForPackage(it) }
    try {
        if (launch != null) ctx.startActivity(launch)
        else b.officialUrl?.let { openBrowser(ctx, it) }
    } catch (e: ActivityNotFoundException) {
        b.officialUrl?.let { openBrowser(ctx, it) }
    }
}
