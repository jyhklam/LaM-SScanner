package com.lam.sscanner.platform

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.lam.sscanner.engine.update.ReleaseInfo
import com.lam.sscanner.engine.update.UpdateLogic
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import kotlin.coroutines.coroutineContext

sealed interface UpdateState {
    data object Idle : UpdateState
    data object Checking : UpdateState
    data class UpToDate(val current: String) : UpdateState
    data class Available(val release: ReleaseInfo) : UpdateState
    data class Downloading(val release: ReleaseInfo, val fraction: Float) : UpdateState
    data class Installing(val release: ReleaseInfo) : UpdateState
    data class Failed(val message: String, val release: ReleaseInfo?) : UpdateState
}

/**
 * LaM-SScanner's own updates from its GitHub Releases, only when the user asks.
 *
 * The APK is streamed straight into an Android installer session (never saved as a file) while its
 * SHA-256 is computed, and the session is committed only if the size and hash match the release's
 * SHA256SUMS.txt. The session is locked to this app's package name, and Android itself refuses an
 * older version or a different signing key. Android always shows its own confirmation screen.
 */
class AppUpdater(private val ctx: Context, private val scope: CoroutineScope) {
    private val _state = MutableStateFlow<UpdateState>(UpdateState.Idle)
    val state: StateFlow<UpdateState> = _state
    private var job: Job? = null

    val currentVersion: String
        get() = runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull() ?: "0"

    fun check() {
        if (job?.isActive == true) return
        _state.value = UpdateState.Checking
        job = scope.launch(Dispatchers.IO) {
            _state.value = try {
                val text = get(UpdateLogic.RELEASES_API, MAX_METADATA).decodeToString()
                val release = UpdateLogic.latestRelease(text)
                if (release != null && UpdateLogic.isNewer(release, currentVersion)) UpdateState.Available(release)
                else UpdateState.UpToDate(currentVersion)
            } catch (e: HttpStatusException) {
                UpdateState.Failed(
                    when (e.code) {
                        404 -> "GitHub can't show LaM-SScanner's releases. The repository must be Public for the app to see them."
                        403, 429 -> "GitHub is limiting update checks right now. Try again in an hour."
                        else -> "GitHub answered with error ${e.code}. Try again later."
                    },
                    null,
                )
            } catch (e: Exception) {
                UpdateState.Failed("Couldn't reach GitHub. Check your internet connection and try again.", null)
            }
        }
    }

    fun cancel() {
        job?.cancel()
        val s = _state.value
        if (s is UpdateState.Downloading) _state.value = UpdateState.Available(s.release)
    }

    fun downloadAndInstall(release: ReleaseInfo) {
        if (job?.isActive == true) return
        if (!ctx.packageManager.canRequestPackageInstalls()) {
            ctx.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            _state.value = UpdateState.Failed("Allow \"Install unknown apps\" for LaM-SScanner, then tap Download & update again.", release)
            return
        }
        _state.value = UpdateState.Downloading(release, 0f)
        job = scope.launch(Dispatchers.IO) {
            _state.value = try {
                install(release)
                UpdateState.Installing(release)
            } catch (e: SecurityException) {
                UpdateState.Failed("Allow \"Install unknown apps\" for LaM-SScanner, then try again.", release)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: UpdateException) {
                UpdateState.Failed(e.message ?: "The update could not finish.", release)
            } catch (e: Exception) {
                UpdateState.Failed("The download stopped. Check your internet connection and try again.", release)
            }
        }
    }

    private suspend fun install(release: ReleaseInfo) {
        val apk = release.apk ?: throw UpdateException("This release has no APK file.")
        val sums = release.checksums ?: throw UpdateException("This release has no SHA256SUMS.txt, so it can't be checked. Install it from the Releases page instead.")
        if (!UpdateLogic.isTrustedDownload(apk.url) || !UpdateLogic.isTrustedDownload(sums.url)) throw UpdateException("Unexpected download location.")
        if (apk.size <= 0 || apk.size > MAX_APK) throw UpdateException("Unexpected APK size.")
        val expected = UpdateLogic.checksumFor(get(sums.url, MAX_METADATA).decodeToString(), apk.name)
            ?: throw UpdateException("The checksum list doesn't include this APK.")

        val installer = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(ctx.packageName) // Android rejects any APK that isn't LaM-SScanner
            setSize(apk.size)
        }
        val sessionId = installer.createSession(params)
        installer.openSession(sessionId).use { session ->
            try {
                val digest = MessageDigest.getInstance("SHA-256")
                var written = 0L
                open(apk.url).use { input ->
                    session.openWrite("base.apk", 0, apk.size).use { out ->
                        val buf = ByteArray(64 * 1024)
                        while (true) {
                            if (!coroutineContext.isActive) throw kotlinx.coroutines.CancellationException()
                            val n = input.read(buf)
                            if (n < 0) break
                            written += n
                            if (written > apk.size) throw UpdateException("GitHub sent more data than expected. Nothing was installed.")
                            digest.update(buf, 0, n)
                            out.write(buf, 0, n)
                            _state.value = UpdateState.Downloading(release, written.toFloat() / apk.size)
                        }
                        session.fsync(out)
                    }
                }
                if (written != apk.size) throw UpdateException("The download stopped early. Nothing was installed.")
                val actual = digest.digest().joinToString("") { "%02x".format(it) }
                if (actual != expected) throw UpdateException("The downloaded file doesn't match its published fingerprint (SHA-256). Nothing was installed.")
                val intent = Intent(ctx, InstallResultReceiver::class.java)
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                session.commit(PendingIntent.getBroadcast(ctx, sessionId, intent, flags).intentSender)
            } catch (e: Throwable) {
                session.abandon()
                throw e
            }
        }
    }

    private fun open(url: String): InputStream {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 15_000
        c.readTimeout = 30_000
        c.instanceFollowRedirects = true // GitHub downloads redirect to its own HTTPS file servers
        c.setRequestProperty("User-Agent", "LaM-SScanner-updater")
        c.setRequestProperty("Accept", if (url.startsWith("https://api.github.com/")) "application/vnd.github+json" else "application/octet-stream")
        val code = c.responseCode
        if (code !in 200..299) { c.disconnect(); throw HttpStatusException(code) }
        if (c.url.protocol != "https") { c.disconnect(); throw UpdateException("Unexpected download location.") }
        return c.inputStream
    }

    private fun get(url: String, limit: Int): ByteArray = open(url).use { input ->
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            if (out.size() + n > limit) throw UpdateException("GitHub sent an unexpectedly large answer.")
            out.write(buf, 0, n)
        }
        out.toByteArray()
    }

    private open class UpdateException(message: String) : Exception(message)
    private class HttpStatusException(val code: Int) : UpdateException("GitHub answered with error $code.")

    private companion object {
        const val MAX_METADATA = 2 * 1024 * 1024
        const val MAX_APK = 300L * 1024 * 1024
    }
}
