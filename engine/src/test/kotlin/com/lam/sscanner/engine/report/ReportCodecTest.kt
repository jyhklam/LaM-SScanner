package com.lam.sscanner.engine.report

import com.lam.sscanner.engine.rules.Scorer
import com.lam.sscanner.engine.rules.TestRules
import org.junit.Assert.assertEquals
import org.junit.Test

class ReportCodecTest {
    @Test fun roundTrip() {
        val score = Scorer.score(TestRules.sig("svc:fcm", "perm:READ_SMS", "manifest:no_launcher", "perm:INTERNET"), TestRules.real)
        val r = ScanReport(
            target = TargetInfo(TargetKind.APK, "a.apk", "ab".repeat(32), 1234, "WhatsApp"),
            score = score,
            coverage = Coverage(listOf(CheckResult("dex", CheckState.PARTIAL, "too big"), CheckResult("manifest", CheckState.COMPLETED))),
            headline = "Caution",
            packageName = "com.x", versionName = null, versionCode = 7,
            signer = null, endpoints = null,
            notes = listOf("n1"), scannedAt = 99,
            appLabel = "Maybank2u",
            installSource = com.lam.sscanner.engine.identity.InstallSource("com.android.vending", "com.whatsapp", "WhatsApp", initiatorIsSystem = true),
        )
        assertEquals(r, ReportCodec.decode(ReportCodec.encode(r)))
    }

    @Test fun oldRecordsWithoutNewFieldsDecode() {
        val r = ScanReport(TargetInfo(TargetKind.APK, "a.apk", null, 1, "x"), Scorer.score(emptyList(), TestRules.real), Coverage(emptyList()),
            "h", null, null, null, null, null, emptyList(), 5)
        val old = ReportCodec.encode(r).replace(",\"label\":null", "")
        assertEquals(null, ReportCodec.decode(old).appLabel)
        assertEquals(null, ReportCodec.decode(ReportCodec.encode(r).replace(",\"inst\":null", "")).installSource)
    }
}
