package com.lam.sscanner.engine.install

import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.io.Hashing
import com.lam.sscanner.engine.report.Coverage
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.TargetInfo
import com.lam.sscanner.engine.report.TargetKind
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.engine.rules.ScoreResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallPolicyTest {
    private fun report(tier: Tier, kind: TargetKind = TargetKind.APK, sha: String? = "x") = ScanReport(
        TargetInfo(kind, "a.apk", sha, 1, "t"), ScoreResult(0, tier, emptyList(), emptyList()), Coverage(emptyList()),
        "h", null, null, null, null, null, emptyList(), 0)

    @Test fun installPolicyByTier() {
        assertEquals(InstallOption.HIDDEN, InstallPolicy.option(report(Tier.HIGH)))
        assertEquals(InstallOption.CONFIRM, InstallPolicy.option(report(Tier.CAUTION)))
        assertEquals(InstallOption.ALLOWED, InstallPolicy.option(report(Tier.LOW)))
        assertEquals(InstallOption.ALLOWED, InstallPolicy.option(report(Tier.LOW, TargetKind.BUNDLE)))
        assertEquals(InstallOption.HIDDEN, InstallPolicy.option(report(Tier.LOW, TargetKind.ATTACHMENT)))
        assertEquals(InstallOption.HIDDEN, InstallPolicy.option(report(Tier.LOW, TargetKind.INSTALLED_APP)))
    }

    @Test fun installPolicyRejectsHashMismatch() {
        val bytes = "apk-bytes".toByteArray()
        val r = report(Tier.LOW, sha = Hashing.sha256Hex(bytes))
        assertTrue(InstallPolicy.hashStillMatches(r, ByteArraySource(bytes)))
        assertFalse(InstallPolicy.hashStillMatches(r, ByteArraySource("swapped".toByteArray())))
        assertFalse(InstallPolicy.hashStillMatches(report(Tier.LOW, sha = null), ByteArraySource(bytes)))
    }
}

class InstallPolicyCoverageTest {
    private fun report(tier: Tier, checks: List<com.lam.sscanner.engine.report.CheckResult>, kind: TargetKind = TargetKind.APK) = ScanReport(
        TargetInfo(kind, "a.apk", "x", 1, "t"), ScoreResult(0, tier, emptyList(), emptyList()), Coverage(checks),
        "h", null, null, null, null, null, emptyList(), 0)
    private fun c(id: String, s: com.lam.sscanner.engine.report.CheckState) = com.lam.sscanner.engine.report.CheckResult(id, s, "r")

    @Test fun incompleteLowRiskNeedsConfirmation() =
        assertEquals(InstallOption.CONFIRM, InstallPolicy.option(report(Tier.LOW, listOf(c("dex", com.lam.sscanner.engine.report.CheckState.PARTIAL)))))

    @Test fun unreadableManifestOrArchiveHidesInstall() {
        assertEquals(InstallOption.HIDDEN, InstallPolicy.option(report(Tier.LOW, listOf(c("manifest", com.lam.sscanner.engine.report.CheckState.FAILED)))))
        assertEquals(InstallOption.HIDDEN, InstallPolicy.option(report(Tier.LOW, listOf(c("zip.headers", com.lam.sscanner.engine.report.CheckState.FAILED)))))
    }

    @Test fun bundleWithUnscannedSplitsHidesInstall() =
        assertEquals(InstallOption.HIDDEN, InstallPolicy.option(report(Tier.LOW, listOf(c("splits", com.lam.sscanner.engine.report.CheckState.PARTIAL)), TargetKind.BUNDLE)))

    @Test fun copyVerifyingDetectsChangeDuringCopy() {
        val bytes = ByteArray(200_000) { (it % 251).toByte() }
        val sha = com.lam.sscanner.engine.io.Hashing.sha256Hex(bytes)
        val out = java.io.ByteArrayOutputStream()
        assertTrue(InstallPolicy.copyVerifying(ByteArraySource(bytes), out, sha))
        assertEquals(bytes.size, out.size())
        // a source whose bytes differ from the scanned ones is rejected even though the copy itself succeeds
        val changed = bytes.copyOf().also { it[150_000] = 99 }
        assertFalse(InstallPolicy.copyVerifying(ByteArraySource(changed), java.io.ByteArrayOutputStream(), sha))
    }
}
