package com.lam.sscanner.ui.installed

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavHostController
import com.lam.sscanner.AppContainer
import com.lam.sscanner.data.repo.CheckSection
import com.lam.sscanner.data.repo.Checkup
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.ui.Routes
import com.lam.sscanner.ui.common.Pill
import com.lam.sscanner.ui.common.SectionCard
import com.lam.sscanner.ui.theme.RiskColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext

/** The phone checkup: special powers, then changed, new, outside-store and hidden apps. Runs only when opened. */
@Composable
fun CheckupScreen(container: AppContainer, nav: NavHostController) {
    var failed by remember { mutableStateOf(false) }
    val sections by produceState<List<CheckSection>?>(null) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                val apps = container.installed.load()
                val access = container.specialAccess.read(apps)
                val baseline = container.installed.baseline().first()
                Checkup.build(apps, access, baseline, System.currentTimeMillis(), container.selfPackage)
            }.getOrElse { failed = true; emptyList() }
        }
    }
    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        item {
            Spacer(Modifier.height(16.dp))
            Text("Phone checkup", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            Text("Apps marked \"Check\" didn't come from a store. If you don't recognise one, scan it, switch off its access, or uninstall it.",
                fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (sections == null) Text("Checking…", Modifier.padding(vertical = 12.dp))
            if (failed) Text("Couldn't finish the checkup. Please try again.", Modifier.padding(vertical = 12.dp))
        }
        items(sections.orEmpty(), key = { it.kind.name }) { s -> Section(s) { pkg -> nav.navigate(Routes.app(pkg)) } }
        item {
            Text("This shows what apps are able to do on this phone, checked offline. It is not proof that an app is good or bad.",
                fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(vertical = 12.dp))
        }
    }
}

/** Lists are sorted with "Check" apps first, so the ones that matter are shown. */
private const val MAX_SHOWN = 30

@Composable
private fun Section(s: CheckSection, open: (String) -> Unit) {
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(s.title, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.weight(1f))
            Text("${s.entries.size}", fontWeight = FontWeight.Bold, fontSize = 14.sp)
        }
        Text(s.why, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(4.dp))
        if (s.entries.isEmpty()) Text("None found.", fontSize = 12.sp)
        s.entries.take(MAX_SHOWN).forEach { e ->
            Row(Modifier.fillMaxWidth().clickable { open(e.packageName) }.padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(e.label, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 1)
                    Text(e.detail, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (e.warn) {
                    val (bg, fg, _) = RiskColors.tier(Tier.CAUTION)
                    Pill("Check", bg, fg)
                }
            }
        }
        if (s.entries.size > MAX_SHOWN) {
            val hidden = s.entries.drop(MAX_SHOWN)
            Text("… and ${hidden.size} more" + hidden.count { it.warn }.let { if (it > 0) " ($it marked Check)" else "" },
                fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
