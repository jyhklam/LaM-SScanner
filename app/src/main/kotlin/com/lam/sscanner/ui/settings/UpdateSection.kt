package com.lam.sscanner.ui.settings

import android.content.Intent
import android.net.Uri
import android.text.format.Formatter
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lam.sscanner.AppContainer
import com.lam.sscanner.engine.update.ReleaseInfo
import com.lam.sscanner.platform.UpdateState
import com.lam.sscanner.ui.common.SectionCard

/** "App updates" card: check GitHub Releases, then download, verify and hand to Android's installer. */
@Composable
fun UpdateSection(container: AppContainer) {
    val updater = container.updater
    val state by updater.state.collectAsState()
    var installMessage by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { container.installEvents.collect { installMessage = it } }

    SectionCard {
        Text("Current version ${updater.currentVersion}", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
        Text(
            "Checks LaM-SScanner's GitHub Releases only when you tap the button. The update is checked against its " +
                "published fingerprint (SHA-256), and Android asks you to confirm before installing.",
            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(8.dp))
        val busy = state is UpdateState.Checking || state is UpdateState.Downloading
        Button(onClick = { installMessage = null; updater.check() }, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
            Text("Check for updates")
        }
        when (val s = state) {
            UpdateState.Idle -> {}
            UpdateState.Checking -> { Spacer(Modifier.height(8.dp)); LinearProgressIndicator(Modifier.fillMaxWidth()) }
            is UpdateState.UpToDate -> Text("You have the latest version (${s.current}).", fontSize = 13.sp)
            is UpdateState.Available -> ReleaseBlock(s.release) {
                Button(onClick = { installMessage = null; updater.downloadAndInstall(s.release) }, modifier = Modifier.fillMaxWidth()) {
                    Text("Download & update")
                }
            }
            is UpdateState.Downloading -> ReleaseBlock(s.release) {
                Text("Downloading... ${(s.fraction * 100).toInt()}%", fontSize = 13.sp)
                LinearProgressIndicator(progress = { s.fraction }, modifier = Modifier.fillMaxWidth())
                OutlinedButton(onClick = { updater.cancel() }, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
            }
            is UpdateState.Installing -> ReleaseBlock(s.release) {
                Text("Verified. Confirm the update on Android's install screen. LaM-SScanner will close and restart.", fontSize = 13.sp)
                Button(onClick = { installMessage = null; updater.downloadAndInstall(s.release) }, modifier = Modifier.fillMaxWidth()) {
                    Text("Try again")
                }
            }
            is UpdateState.Failed -> {
                Text(s.message, color = MaterialTheme.colorScheme.error, fontSize = 13.sp)
                s.release?.let { r ->
                    ReleaseBlock(r) {
                        Button(onClick = { installMessage = null; updater.downloadAndInstall(r) }, modifier = Modifier.fillMaxWidth()) {
                            Text("Try again")
                        }
                    }
                }
            }
        }
        installMessage?.let { Text(it, fontSize = 13.sp, fontWeight = FontWeight.SemiBold) }
    }
}

@Composable
private fun ReleaseBlock(release: ReleaseInfo, actions: @Composable () -> Unit) {
    val ctx = LocalContext.current
    Spacer(Modifier.height(8.dp))
    Text("New version ${release.version} is available", fontWeight = FontWeight.SemiBold)
    release.apk?.let { Text("Size ${Formatter.formatShortFileSize(ctx, it.size)}", fontSize = 12.sp) }
    if (release.notes.isNotBlank()) Text(release.notes.take(600), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    Spacer(Modifier.height(6.dp))
    actions()
    if (release.pageUrl.startsWith("https://github.com/")) {
        OutlinedButton(
            onClick = { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(release.pageUrl)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Open Releases page") }
    }
}
