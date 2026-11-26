package com.lam.sscanner

import com.lam.sscanner.engine.report.Coverage
import com.lam.sscanner.engine.report.ReportCodec
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.TargetInfo
import com.lam.sscanner.engine.report.TargetKind
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.engine.rules.ScoreResult
import com.lam.sscanner.intake.ShareReceiverActivity
import com.lam.sscanner.platform.InstallerLabels
import org.junit.Assert.assertEquals
import org.junit.Test

class AppUnitTest {
    @Test fun installerLabels() {
        assertEquals("Play Store", InstallerLabels.label("com.android.vending"))
        assertEquals("Installer unknown", InstallerLabels.label(null))
        assertEquals("com.other.store", InstallerLabels.label("com.other.store"))
    }

    @Test fun shareSourceLabels() {
        assertEquals("WhatsApp", ShareReceiverActivity.sourceLabel("com.whatsapp"))
        assertEquals("WhatsApp Business", ShareReceiverActivity.sourceLabel("com.whatsapp.w4b"))
        assertEquals("Shared", ShareReceiverActivity.sourceLabel(null))
    }

    @Test fun reportRoundTripsThroughStorage() {
        val r = ScanReport(TargetInfo(TargetKind.APK, "a.apk", "ab", 3, "WhatsApp"), ScoreResult(0, Tier.LOW, emptyList(), emptyList()),
            Coverage(emptyList()), "No suspicious indicators found", "com.x", "1", 1, null, null, emptyList(), 5)
        assertEquals(r, ReportCodec.decode(ReportCodec.encode(r)))
    }
}
