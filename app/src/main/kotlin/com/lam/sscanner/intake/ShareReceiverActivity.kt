package com.lam.sscanner.intake

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import com.lam.sscanner.MainActivity

/**
 * Receives "Share to LaM-SScanner" and "Open with". Forwards the file (with its read grant) or the text to MainActivity.
 * The full shared text is handed over in memory only and never stored.
 */
class ShareReceiverActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val source = sourceLabel(referrer?.host ?: callingPackage)
        val fwd = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra(MainActivity.EXTRA_SOURCE, source)
        }
        val stream = streamUri(intent)
        val text = intent.getStringExtra(Intent.EXTRA_TEXT)
        when {
            stream != null -> {
                fwd.action = MainActivity.ACTION_SCAN_FILE
                fwd.setDataAndType(stream, intent.type ?: "*/*")
                fwd.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                if (intent.action == Intent.ACTION_SEND_MULTIPLE) fwd.putExtra(MainActivity.EXTRA_NOTE, "Several files were shared; only the first one was scanned.")
            }
            !text.isNullOrBlank() -> {
                fwd.action = MainActivity.ACTION_CHECK_TEXT
                fwd.putExtra(MainActivity.EXTRA_TEXT, text.take(100_000))
            }
            else -> fwd.action = Intent.ACTION_MAIN
        }
        startActivity(fwd)
        finish()
    }

    private fun streamUri(i: Intent): Uri? = when (i.action) {
        Intent.ACTION_VIEW -> i.data
        Intent.ACTION_SEND -> if (Build.VERSION.SDK_INT >= 33) i.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            else @Suppress("DEPRECATION") i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
        Intent.ACTION_SEND_MULTIPLE -> (if (Build.VERSION.SDK_INT >= 33) i.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
            else @Suppress("DEPRECATION") i.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM))?.firstOrNull()
        else -> null
    }

    companion object {
        fun sourceLabel(pkg: String?): String = when (pkg) {
            "com.whatsapp" -> "WhatsApp"
            "com.whatsapp.w4b" -> "WhatsApp Business"
            "org.telegram.messenger", "org.telegram.messenger.web", "org.thunderdog.challegram" -> "Telegram"
            "com.android.chrome" -> "Chrome"
            "com.google.android.gm" -> "Gmail"
            null, "" -> "Shared"
            else -> "Shared"
        }
    }
}
