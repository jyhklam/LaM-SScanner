package com.lam.sscanner.platform

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.lam.sscanner.LaMSScannerApp
import com.lam.sscanner.engine.install.InstallOption
import com.lam.sscanner.engine.install.InstallPolicy
import com.lam.sscanner.engine.io.ScanBudget
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.TargetKind
import com.lam.sscanner.engine.zip.EntryStreamer
import com.lam.sscanner.engine.zip.RawZipInspector
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

enum class InstallOutcome { STARTED, NEEDS_PERMISSION, HASH_CHANGED, UNSUPPORTED, FAILED }

/**
 * Hands a scanned APK/bundle to Android's own installer via a PackageInstaller session.
 * Android always shows its confirmation screen; LaM-SScanner never installs silently.
 */
class ApkInstaller(private val ctx: Context) {
    suspend fun install(report: ScanReport, uri: Uri): Pair<InstallOutcome, String?> = withContext(Dispatchers.IO) {
        if (InstallPolicy.option(report) == InstallOption.HIDDEN) return@withContext InstallOutcome.UNSUPPORTED to "Install isn't offered for this result."
        if (!ctx.packageManager.canRequestPackageInstalls()) {
            ctx.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return@withContext InstallOutcome.NEEDS_PERMISSION to "Allow \"Install unknown apps\" for LaM-SScanner, then tap Install again."
        }
        try {
            SafSource.open(ctx, uri).use { opened ->
                val src = opened.source
                if (!InstallPolicy.hashStillMatches(report, src)) {
                    return@withContext InstallOutcome.HASH_CHANGED to "The file changed after it was scanned. Scan it again before installing."
                }
                val installer = ctx.packageManager.packageInstaller
                val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
                val sessionId = installer.createSession(params)
                val expected = report.target.sha256!!
                installer.openSession(sessionId).use { session ->
                    try {
                        val intact: Boolean
                        if (report.target.kind == TargetKind.BUNDLE) {
                            val zip = RawZipInspector.inspect(src)
                            val streamer = EntryStreamer(src, ScanBudget(maxInflateBytes = 4L shl 30, deadlineMillis = 600_000))
                            val apks = zip.entries.filter { it.name.lowercase().endsWith(".apk") }
                            if (apks.isEmpty()) error("No APKs found inside this bundle")
                            for (e in apks) {
                                session.openWrite(e.name.substringAfterLast('/'), 0, e.uncompressedSize).use { out ->
                                    streamer.open(e, Long.MAX_VALUE).use { it.copyTo(out, 65536) }
                                    session.fsync(out)
                                }
                            }
                            // the bundle must still be byte-identical to what was scanned after everything was written
                            intact = InstallPolicy.hashStillMatches(report, src)
                        } else {
                            // hash exactly the bytes handed to Android, so a swap during the copy is caught
                            var ok = false
                            session.openWrite("base.apk", 0, src.size).use { out ->
                                ok = InstallPolicy.copyVerifying(src, out, expected)
                                session.fsync(out)
                            }
                            intact = ok
                        }
                        if (!intact) {
                            session.abandon()
                            return@withContext InstallOutcome.HASH_CHANGED to "The file changed after it was scanned. Scan it again before installing."
                        }
                        val intent = Intent(ctx, InstallResultReceiver::class.java)
                        val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                        session.commit(PendingIntent.getBroadcast(ctx, sessionId, intent, flags).intentSender)
                    } catch (e: Exception) {
                        session.abandon()
                        throw e
                    }
                }
            }
            InstallOutcome.STARTED to null
        } catch (e: Exception) {
            InstallOutcome.FAILED to (e.message ?: "Install could not start")
        }
    }
}

class InstallResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val app = context.applicationContext as LaMSScannerApp
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirm: Intent? = if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                else @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_INTENT)
                confirm?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)?.let { context.startActivity(it) }
            }
            PackageInstaller.STATUS_SUCCESS -> app.container.installEvents.tryEmit("Installed.")
            PackageInstaller.STATUS_FAILURE_ABORTED -> app.container.installEvents.tryEmit("Not installed: the install was cancelled.")
            PackageInstaller.STATUS_FAILURE_CONFLICT, PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> app.container.installEvents.tryEmit(
                "Not installed: it was signed with a different key than the copy on this phone, or it is an older version. " +
                    "To switch, uninstall the old copy first (its scan history will be deleted)."
            )
            else -> app.container.installEvents.tryEmit(
                "Not installed: " + (intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "Android reported status $status")
            )
        }
    }
}
