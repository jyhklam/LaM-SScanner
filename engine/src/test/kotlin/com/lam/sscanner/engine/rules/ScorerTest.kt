package com.lam.sscanner.engine.rules

import com.lam.sscanner.engine.report.CheckResult
import com.lam.sscanner.engine.report.CheckState
import com.lam.sscanner.engine.report.Coverage
import com.lam.sscanner.engine.report.Finding
import com.lam.sscanner.engine.report.Severity
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.engine.rules.TestRules.real
import com.lam.sscanner.engine.rules.TestRules.sig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScorerTest {
    private val complete = Coverage(listOf(CheckResult("manifest", CheckState.COMPLETED)))
    private val incomplete = Coverage(listOf(CheckResult("dex", CheckState.FAILED, "boom")))

    private fun ScoreResult.find(id: String) = findings.first { it.ruleId == id }

    @Test fun single55StaysCaution() {
        val r = Scorer.score(sig("svc:fcm", "perm:READ_SMS"), real)
        assertEquals(55, r.score)
        assertEquals(Tier.CAUTION, r.tier)
    }

    @Test fun comboSuppressesConstituents() {
        val r = Scorer.score(sig("perm:REQUEST_INSTALL_PACKAGES", "svc:accessibility", "perm:INTERNET"), real)
        assertEquals(90, r.find("CRIT_AUTO_INSTALL_DROP").awarded)
        val med = r.find("MED_INSTALL_PKGS")
        assertEquals(0, med.awarded)
        assertEquals("CRIT_AUTO_INSTALL_DROP", med.suppressedBy)
        assertEquals(92, r.score)
        assertEquals(Tier.HIGH, r.tier)
    }

    @Test fun clampAt100() {
        val r = Scorer.score(
            sig("svc:accessibility", "perm:SYSTEM_ALERT_WINDOW", "perm:INTERNET", "perm:READ_SMS", "api:http", "dex:self_hide"),
            real
        )
        assertEquals(100, r.score)
    }

    @Test fun trackerCap() {
        val r = Scorer.score(sig("tracker:a", "tracker:b", "tracker:c", "tracker:d", "tracker:e", "tracker:f", "tracker:g"), real)
        assertEquals(15, r.find("LOW_TRACKER_SDK").awarded)
        assertEquals(15, r.score)
    }

    @Test fun trackerCountsDistinctIds() {
        val r = Scorer.score(sig("tracker:a", "tracker:b"), real)
        assertEquals(6, r.find("LOW_TRACKER_SDK").awarded)
    }

    @Test fun expectedRuleZeroed() {
        val r = Scorer.score(sig("svc:vpn"), real, expected = setOf("MED_VPN_SERVICE_UNEXP"))
        val f = r.find("MED_VPN_SERVICE_UNEXP")
        assertEquals(0, f.awarded)
        assertEquals("EXPECTED", f.suppressedBy)
        assertEquals(0, r.score)
    }

    @Test fun incompleteAloneNotQuarantineEligible() {
        val r = Scorer.score(emptyList(), real)
        assertEquals("Low risk", Verdicts.headline(r, incomplete))
        assertFalse(Verdicts.quarantineEligible(r))
    }

    @Test fun confirmedHighSurvivesIncompleteCoverage() {
        val r = Scorer.score(sig("zip:tamper"), real)
        assertEquals(65, r.score)
        assertEquals(Tier.HIGH, r.tier)
        assertEquals("High risk", Verdicts.headline(r, incomplete))
        assertTrue(Verdicts.quarantineEligible(r))
    }

    @Test fun cleanCompleteSaysNoIndicators() {
        val r = Scorer.score(sig("perm:INTERNET"), real)
        assertEquals("No suspicious indicators found", Verdicts.headline(r, complete))
    }

    @Test fun mediumFindingIsLowRiskNotNoIndicators() {
        val r = Scorer.score(sig("manifest:cleartext"), real)
        assertEquals(15, r.score)
        assertEquals("Low risk", Verdicts.headline(r, complete))
    }

    @Test fun badgeText() {
        val f = Finding("X", Severity.CRITICAL, 85, 85, null, "t", "w", "n", emptyList())
        assertEquals("Critical · +85", f.badge)
        assertNull(f.suppressedBy)
    }

    @Test fun infoNotesCollectedWithoutPoints() {
        val r = Scorer.score(sig("manifest:no_launcher", "recv:BOOT_COMPLETED"), real)
        assertEquals(0, r.score)
        assertTrue(r.info.any { it.evidence.any { s -> s.id == "manifest:no_launcher" } })
        assertTrue(r.findings.isEmpty())
    }

    @Test fun inlineAnyAndPrefixConditions() {
        val rs = RuleSet.parse(
            """{"rules":[{"id":"R","points":10,"severity":"MEDIUM","kind":"single",
               "when":{"any":["x:*","y"]},"title":"t","why":"w","next":"n"}],"info":[]}"""
        )
        assertEquals(10, Scorer.score(sig("x:abc"), rs).score)
        assertEquals(0, Scorer.score(sig("z"), rs).score)
    }

    private fun fired(vararg ids: String) = Scorer.score(sig(*ids), real).findings.filter { it.awarded > 0 }.map { it.ruleId }

    @Test fun pushPlusPasteOrFileReadIsNotRemoteCollection() {
        assertTrue("HIGH_FCM_C2_COMBO" !in fired("svc:fcm", "api:ClipboardManager.getPrimaryClip", "api:file_read"))
        assertTrue("HIGH_FCM_C2_COMBO" in fired("svc:fcm", "perm:READ_SMS"))
        assertTrue("HIGH_FCM_C2_COMBO" in fired("svc:fcm", "perm:READ_CALL_LOG"))
    }

    @Test fun cardRelayNeedsCardTalkAndARawConnection() {
        assertTrue("CRIT_NFC_RELAY" !in fired("perm:NFC", "api:IsoDep", "api:TlsSocket"))
        assertTrue("CRIT_NFC_RELAY" in fired("perm:NFC", "api:IsoDep.transceive", "api:Socket"))
        assertTrue("CRIT_NFC_RELAY" in fired("perm:NFC", "svc:hce", "api:WebSocket"))
        assertTrue("CRIT_NFC_RELAY" in fired("perm:NFC", "api:IsoDep.transceive", "api:TlsSocket"))
    }

    @Test fun backgroundCollectionNeedsTheAppsOwnUpload() {
        assertTrue("HIGH_BG_EXFIL" !in fired("recv:BOOT_COMPLETED", "api:file_read", "api:http"))
        assertTrue("HIGH_BG_EXFIL" in fired("recv:BOOT_COMPLETED", "api:file_read", "api:http_app"))
    }

    @Test fun encryptedFileNeedsALoaderOrInstaller() {
        assertTrue(fired("asset:high_entropy").isEmpty())
        assertTrue("HIGH_ENCRYPTED_CODE" in fired("asset:high_entropy", "api:dexloader"))
        assertTrue("HIGH_ENCRYPTED_CODE" in fired("asset:high_entropy", "perm:REQUEST_INSTALL_PACKAGES"))
        assertTrue("CRIT_HIDDEN_ASSET_DROP" !in fired("asset:high_entropy", "api:dexloader"))
    }

    @Test fun bareAddressIsMediumWebhookStaysHigh() {
        assertEquals(listOf("MED_RAW_IP"), fired("endpoint:raw_ip"))
        assertEquals(listOf("HIGH_WEBHOOK_C2"), fired("endpoint:webhook"))
    }
}
