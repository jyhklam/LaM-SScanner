package com.lam.sscanner.engine.sign

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SignerBaselineTest {
    private fun cert(sha: String, subject: String = "CN=Dev") = CertInfo(sha, subject, subject, 0, 1)
    private fun summary(vararg sha: String, lineage: List<String> = emptyList(), v1: Boolean = true, v2: Boolean = true, v3: Boolean = false,
                        subject: String = "CN=Dev") =
        SignerSummary(true, v1, v2, v3, false, sha.map { cert(it, subject) }, lineage, subject.contains("CN=Android Debug"), emptyList())

    @Test fun matchSameCert() = assertEquals(BaselineResult.MATCH, SignerBaseline.compare(summary("aa"), TrustedSigners(setOf("aa"), emptyList())))

    @Test fun rotationViaScannedLineage() =
        assertEquals(BaselineResult.ROTATED_OK, SignerBaseline.compare(summary("bb", lineage = listOf("aa", "bb")), TrustedSigners(setOf("aa"), emptyList())))

    @Test fun rotationViaTrustedLineage() =
        assertEquals(BaselineResult.ROTATED_OK, SignerBaseline.compare(summary("aa"), TrustedSigners(setOf("bb"), listOf("aa", "bb"))))

    @Test fun mismatchEmitsSignal() {
        val s = summary("cc")
        val withBaseline = s.copy(baseline = SignerBaseline.compare(s, TrustedSigners(setOf("aa"), emptyList())))
        assertEquals(BaselineResult.MISMATCH, withBaseline.baseline)
        assertTrue(SignerBaseline.signals(withBaseline).any { it.id == "sign:mismatch" })
    }

    @Test fun multiSignerSetMustMatchExactly() {
        assertEquals(BaselineResult.MISMATCH, SignerBaseline.compare(summary("aa", "zz"), TrustedSigners(setOf("aa"), emptyList())))
        assertEquals(BaselineResult.MATCH, SignerBaseline.compare(summary("aa", "zz"), TrustedSigners(setOf("zz", "aa"), emptyList())))
    }

    @Test fun noBaselineNoSignal() {
        assertEquals(BaselineResult.NO_BASELINE, SignerBaseline.compare(summary("aa"), null))
        assertFalse(SignerBaseline.signals(summary("aa")).any { it.id == "sign:mismatch" })
    }

    @Test fun debugSubjectDetected() =
        assertTrue(SignerBaseline.signals(summary("aa", subject = "C=US, O=Android, CN=Android Debug")).any { it.id == "sign:debug_key" })

    @Test fun v1OnlyDetected() {
        assertTrue(SignerBaseline.signals(summary("aa", v1 = true, v2 = false, v3 = false)).any { it.id == "sign:v1_only" })
        assertFalse(SignerBaseline.signals(summary("aa", v1 = true, v2 = true)).any { it.id == "sign:v1_only" })
    }
}
