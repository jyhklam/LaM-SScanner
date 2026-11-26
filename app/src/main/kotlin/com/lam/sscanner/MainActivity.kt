package com.lam.sscanner

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.lam.sscanner.ui.LaMApp

class MainActivity : ComponentActivity() {
    private val container get() = (application as LaMSScannerApp).container

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) handle(intent)
        setContent { LaMApp(container) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(i: Intent?) {
        i ?: return
        val source = i.getStringExtra(EXTRA_SOURCE) ?: "Shared"
        when (i.action) {
            ACTION_SCAN_FILE -> i.data?.let { container.pendingIntake.value = Intake.File(it, source) }
            ACTION_CHECK_TEXT -> i.getStringExtra(EXTRA_TEXT)?.let { container.pendingIntake.value = Intake.Text(it) }
        }
        // the text has been handed over; drop it from the intent so it isn't kept around
        i.removeExtra(EXTRA_TEXT)
    }

    companion object {
        const val ACTION_SCAN_FILE = "com.lam.sscanner.SCAN_FILE"
        const val ACTION_CHECK_TEXT = "com.lam.sscanner.CHECK_TEXT"
        const val EXTRA_SOURCE = "source"
        const val EXTRA_TEXT = "text"
        const val EXTRA_NOTE = "note"
    }
}
