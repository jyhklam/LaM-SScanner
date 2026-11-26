package com.lam.sscanner.ui.scan

import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import com.lam.sscanner.AppContainer
import com.lam.sscanner.ScanState
import com.lam.sscanner.ui.Routes

@Composable
fun ScanScreen(container: AppContainer, nav: NavHostController, uri: String?, source: String, pkg: String?) {
    val key = uri ?: "pkg:$pkg"
    val state by container.scanState.collectAsState()
    LaunchedEffect(key) {
        val cur = container.scanState.value
        val already = (cur is ScanState.Running && cur.key == key)
        if (!already) {
            if (uri != null) container.startScan(key) { progress -> container.scans.scanUri(Uri.parse(uri), source, progress) }
            else if (pkg != null) container.startScan(key) { progress ->
                progress("Reading installed app")
                val app = container.installed.get(pkg) ?: error("This app is no longer installed")
                container.installed.scanInstalled(app)
            }
        }
    }
    LaunchedEffect(state) {
        val s = state
        if (s is ScanState.Done && s.key == key) {
            container.resetScan()
            val here = nav.currentBackStackEntry?.destination?.id
            nav.navigate(Routes.report(s.recordId)) { if (here != null) popUpTo(here) { inclusive = true } }
        }
    }
    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
        when (val s = state) {
            is ScanState.Failed -> {
                Text("The scan couldn't finish", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(8.dp))
                Text(s.message, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                Text("If this came from WhatsApp, share the file to LaM-SScanner again, or save it to Downloads and pick it from the Scan tab.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(16.dp))
                Button(onClick = { container.resetScan(); nav.popBackStack() }) { Text("Back") }
            }
            else -> {
                Text("Scanning offline…", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(12.dp))
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Spacer(Modifier.height(10.dp))
                Text((s as? ScanState.Running)?.step ?: "Starting", color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(4.dp))
                Text("From: $source", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}
