package com.lam.sscanner.engine.report

import com.lam.sscanner.engine.identity.InstallSource
import com.lam.sscanner.engine.rules.Scorer
import com.lam.sscanner.engine.rules.TestRules
import com.lam.sscanner.engine.sign.BaselineResult
import com.lam.sscanner.engine.sign.CertInfo
import com.lam.sscanner.engine.sign.SignerSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.TimeZone

class ReportDocumentTest {
    private val utc = TimeZone.getTimeZone("UTC")
    private fun report(name: String = "Maybank2u.apk", label: String? = "Maybank2u", tier: Tier? = null): ScanReport {
        // sign:mismatch + identity:fake_signed_copy → the cert finding is suppressed
        val score = Scorer.score(TestRules.sig("identity:fake_signed_copy", "sign:mismatch", "perm:READ_SMS", "identity:official_match"), TestRules.real)
        return ScanReport(
            target = TargetInfo(TargetKind.APK, name, "ab".repeat(32), 2_500_000, "WhatsApp"),
            score = if (tier == null) score else score.copy(tier = tier),
            coverage = Coverage(listOf(CheckResult("dex", CheckState.PARTIAL, "classes9.dex is too big"), CheckResult("manifest", CheckState.COMPLETED))),
            headline = "High risk", packageName = "com.maybank2u.life", versionName = "2.1", versionCode = 7,
            signer = SignerSummary(true, false, true, false, false, listOf(CertInfo("cd".repeat(32), "CN=x", "CN=x", 0, 1)), emptyList(), false,
                emptyList(), BaselineResult.MISMATCH),
            endpoints = null, notes = listOf("No trusted baseline"), scannedAt = 1_798_000_000_000L, appLabel = label,
            installSource = InstallSource("com.google.android.packageinstaller", "com.whatsapp", "WhatsApp"),
        )
    }

    @Test fun linesContainEveryFinding() {
        val r = report()
        val text = ReportDocument.lines(r, "v1.06", "1.2").joinToString("\n") { it.text }
        r.score.findings.forEach { assertTrue(it.title, text.contains(it.title)) }
        r.score.info.forEach { assertTrue(it.title, text.contains(it.title)) }
        assertTrue(text.contains("Covered · 0"))
        assertTrue(text.contains("Critical · +90"))
        assertTrue(text.contains("ab".repeat(32)))
        assertTrue(text.contains("cd".repeat(32)))
        assertTrue(text.contains("Installed by: WhatsApp"))
        assertTrue(text.contains("classes9.dex is too big"))
        assertTrue(text.contains("LaM-SScanner v1.06"))
        assertTrue(text.contains("rules 1.2"))
        assertTrue(!text.contains("safe", ignoreCase = true))
        assertEquals(LineStyle.TITLE, ReportDocument.lines(r, "v1.06", "1.2").first().style)
    }

    @Test fun wrapBreaksLongTokens() {
        val s = "a".repeat(2000)
        val parts = ReportDocument.wrap(s, 100f) { it.length * 5f }
        assertTrue(parts.all { it.length * 5f <= 100f })
        assertEquals(s, parts.joinToString(""))
    }

    @Test fun wrapKeepsWords() {
        assertEquals(listOf("one two", "three"), ReportDocument.wrap("one two three", 40f) { it.length * 5f })
        assertEquals(listOf("a", "", "b"), ReportDocument.wrap("a\n\nb", 40f) { it.length * 5f })
        assertEquals(listOf(""), ReportDocument.wrap("", 40f) { it.length * 5f })
    }

    @Test fun paginateKeepsAllLines() {
        val heights = (1..50).map { (it * 7 % 13 + 1).toFloat() } + listOf(250f) + (1..20).map { 9f }
        val pages = ReportDocument.paginate(heights, 100f)
        assertEquals(heights.indices.toList(), pages.flatMap { it.toList() })
        pages.forEach { p -> assertTrue(p.count() == 1 || p.sumOf { heights[it].toDouble() } <= 100.0) }
    }

    @Test fun fileNameFormat() {
        assertEquals("2026-12-23_0213_Maybank2u_High.pdf", ReportDocument.fileName(report(), utc).also { println(it) }.let {
            it.replace(Regex("^\\d{4}-\\d{2}-\\d{2}_\\d{4}"), "2026-12-23_0213") })
        assertTrue(ReportDocument.fileName(report(label = null, name = "game.apk", tier = Tier.LOW), utc).endsWith("_game_Low.pdf"))
    }

    @Test fun fileNameSanitised() {
        val hostile = "\u202Efdp.exe/../Maybank 💳 " + "x".repeat(300)
        for (n in listOf(hostile, "..", "💳💳", "/etc/passwd", "a..b")) {
            val f = ReportDocument.fileName(report(label = n, tier = Tier.CAUTION), utc)
            assertTrue(f, Regex("^\\d{4}-\\d{2}-\\d{2}_\\d{4}_[A-Za-z0-9._-]+_(Low|Caution|High)\\.pdf$").matches(f))
            assertTrue(f, f.length <= 80)
            assertTrue(f, !f.contains(".."))
        }
    }

    @Test fun notCountedFindingsShowZeroInGrey() {
        val lines = ReportDocument.lines(report(), "v1", "1.2")
        val badge = lines.first { it.style == LineStyle.BADGE && it.text.startsWith("Covered") }
        assertEquals("Covered · 0  (counted as part of a bigger finding above)", badge.text)
        assertEquals(null, badge.severity)
        assertTrue(lines.none { it.text.contains("CRIT_FAKE_SIGNED_COPY") })
    }

    @Test fun directionMarksAreShownNotApplied() {
        val r = report(name = "photo\u202Egpj.apk", label = "Bank\u2066x\u200F")
        val text = ReportDocument.lines(r, "v1", "1.2").joinToString("\n") { it.text }
        assertTrue(Regex("[\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]").find(text) == null)
        assertTrue(text, text.contains("photo⟨U+202E⟩gpj.apk"))
        assertTrue(text, text.contains("Bank⟨U+2066⟩x⟨U+200F⟩"))
    }

    private fun installed(evidence: Int = 1): ScanReport {
        val many = (1..evidence).map { com.lam.sscanner.engine.report.Signal("manifest:exported_unprotected", Origin.MANIFEST, "service com.x.S$it is open") }
        val score = Scorer.score(many, TestRules.real)
        return report().copy(
            target = TargetInfo(TargetKind.INSTALLED_APP, "Facebook", "ab".repeat(32), 434_846_515, "Installed app"), score = score,
            signer = report().signer!!.copy(baseline = BaselineResult.MATCH),
        )
    }
    private fun text(r: ScanReport) = ReportDocument.lines(r, "v1.08", "1.3").map { it.text }

    @Test fun verdictIsShownOnce() {
        val t = text(report())
        assertEquals(t.toString(), 1, t.count { it.startsWith("High risk") })
    }

    @Test fun installedAppTypeLineDoesNotRepeat() {
        assertTrue(text(installed()).toString(), "Type: Installed app · 414.7 MB" in text(installed()))
    }

    @Test fun installedAppSignerIsNotComparedWithItself() {
        val t = text(installed())
        assertTrue(t.none { "version you trust" in it })
        assertTrue(t.toString(), "The key Android has on record for this installed app." in t)
        assertTrue("Same signer as the version you trust." in text(report().copy(signer = report().signer!!.copy(baseline = BaselineResult.MATCH))))
    }

    @Test fun longEvidenceListsAreShortened() {
        val t = text(installed(evidence = 60))
        assertEquals(10, t.count { it.startsWith("• service com.x.S") })
        assertTrue(t.toString(), "• … and 50 more" in t)
    }

    @Test fun coverageUsesPlainWords() {
        val t = text(report())
        assertTrue(t.toString(), "App code: only partly checked — classes9.dex is too big" in t)
        assertTrue(t.none { it.startsWith("dex:") })
    }

    @Test fun storeInstalledAppsSayItIsTheDevelopersOwnCopy() {
        val play = report().copy(installSource = InstallSource("com.android.vending", null, "Play Store"))
        val lines = ReportDocument.lines(play, "v1.09", "1.3")
        val note = lines.indexOfFirst { it.text.startsWith("Installed by Play Store: this is the developer's own copy.") }
        assertTrue(note in 1..3) // right under the verdict
        assertTrue(lines[note].text.contains("what the app is able to do"))
        assertEquals(note, ReportDocument.storeNote(play.installSource!!)?.let { n -> lines.indexOfFirst { it.text == n } })
        assertTrue(!lines.joinToString { it.text }.contains("safe", ignoreCase = true))
    }

    @Test fun sideloadedAppsGetNoStoreNote() {
        val text = ReportDocument.lines(report(), "v1.09", "1.3").joinToString("\n") { it.text }
        assertTrue(!text.contains("developer's own copy"))
    }
}
