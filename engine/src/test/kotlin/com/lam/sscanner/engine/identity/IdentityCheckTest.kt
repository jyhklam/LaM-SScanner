package com.lam.sscanner.engine.identity

import com.lam.sscanner.engine.BaselineLookup
import com.lam.sscanner.engine.sign.CertInfo
import com.lam.sscanner.engine.sign.SignerSummary
import com.lam.sscanner.engine.sign.TrustedSigners
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class IdentityCheckTest {
    private val cat = BrandCatalog.fromResources()
    private val a = "aa".repeat(32)
    private val b = "bb".repeat(32)

    private fun signer(sha: String, lineage: List<String> = emptyList()) =
        SignerSummary(true, false, true, false, false, listOf(CertInfo(sha, "CN=x", "CN=x", 0, 1)), lineage, false, emptyList())

    private fun lookup(packages: Map<String, Set<String>> = emptyMap(), refs: Map<String, TrustedSigners> = emptyMap()) = object : BaselineLookup {
        override fun trusted(packageName: String): TrustedSigners? = null
        override fun expected(packageName: String): Set<String> = emptySet()
        override fun officialPackages(brandId: String) = packages[brandId].orEmpty()
        override fun officialSigners(packageName: String) = refs[packageName]
    }

    private fun ids(label: String?, pkg: String, s: SignerSummary? = signer(a), l: BaselineLookup? = lookup(), store: Boolean = false) =
        IdentityCheck.signals(cat.claim(label, pkg, null), pkg, s, l, store).map { it.id }

    @Test fun fakeNameWhenBrandHasPackages() {
        assertEquals(listOf("identity:fake_brand"), ids("Maybank2u", "com.fake.m2u"))
        val ev = IdentityCheck.signals(cat.claim("Maybank2u", "com.fake.m2u", null), "com.fake.m2u", signer(a), lookup(), false).single().evidence
        assertTrue(ev, ev.contains("Maybank2u") && ev.contains("com.fake.m2u") && ev.contains("Maybank"))
    }

    @Test fun weakClaimIsNeverCritical() {
        assertEquals(listOf("identity:unverified_brand"), ids("Maybank2u Loan Calculator Pro", "com.example.calc"))
    }

    @Test fun unverifiedWhenBrandHasNoPackages() {
        assertEquals(listOf("identity:unverified_brand"), ids("CIMB OCTO", "com.cimb.octo"))
    }

    @Test fun learnedPackageTurnsUnverifiedIntoFake() {
        assertEquals(listOf("identity:fake_brand"), ids("CIMB OCTO", "com.cimb.fake", l = lookup(mapOf("cimb" to setOf("com.cimb.real")))))
    }

    @Test fun wrongKeyIsFakeCopy() {
        val l = lookup(refs = mapOf("com.maybank2u.life" to TrustedSigners(setOf(a), emptyList())))
        assertEquals(listOf("identity:fake_signed_copy"), ids("MAE", "com.maybank2u.life", signer(b), l))
    }

    @Test fun matchingAndRotatedKeysMatch() {
        val l = lookup(refs = mapOf("com.maybank2u.life" to TrustedSigners(setOf(a), emptyList())))
        assertEquals(listOf("identity:official_match"), ids("MAE", "com.maybank2u.life", signer(a), l))
        assertEquals(listOf("identity:official_match"), ids("MAE", "com.maybank2u.life", signer(b, listOf(a, b)), l))
    }

    @Test fun noLearnedKey() {
        assertEquals(listOf("identity:no_official_copy"), ids("MAE", "com.maybank2u.life"))
        assertEquals(listOf("identity:no_official_copy"), ids(null, "com.google.android.gm", l = null))
    }

    @Test fun storeInstalledNeverFake() {
        assertEquals(listOf("identity:official_match"), ids("Maybank2u", "com.odd.package", store = true))
    }

    @Test fun storeInstallWithUnexplainedKeyChangeIsCritical() {
        val l = lookup(refs = mapOf("com.maybank2u.life" to TrustedSigners(setOf(a), emptyList())))
        assertEquals(listOf("identity:fake_signed_copy"), ids("MAE", "com.maybank2u.life", signer(b), l, store = true))
    }

    @Test fun noClaimNoSignals() {
        assertEquals(emptyList<String>(), ids("Calculator", "com.example.calc"))
    }

    @Test fun lookupFailureIsTreatedAsNothingLearned() {
        val broken = object : BaselineLookup {
            override fun trusted(packageName: String): TrustedSigners? = null
            override fun expected(packageName: String): Set<String> = emptySet()
            override fun officialPackages(brandId: String): Set<String> = error("db closed")
        }
        assertEquals(listOf("identity:unverified_brand"), ids("CIMB OCTO", "com.cimb.octo", l = broken))
    }
}
