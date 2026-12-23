package com.lam.sscanner.engine

import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.report.CheckState
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.engine.identity.InstallSource
import com.lam.sscanner.engine.sign.TrustedSigners
import com.lam.sscanner.engine.testkit.ArscBuilder
import com.lam.sscanner.engine.testkit.AxmlBuilder
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.launcher
import com.lam.sscanner.engine.testkit.FakeDexReader
import com.lam.sscanner.engine.testkit.FakeVerifier
import com.lam.sscanner.engine.testkit.ZipBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScannerIdentityTest {
    private val read: (String) -> String = { javaClass.classLoader.getResource(it)!!.readText() }
    private fun scanner() = EngineFactory.fromAssets(read, FakeDexReader(), FakeVerifier())
    private fun apk(manifest: ByteArray) = ZipBuilder().add("AndroidManifest.xml", manifest).add("classes.dex", "DEX1".toByteArray()).build()

    private fun labelledApk(withArsc: Boolean, name: String = "Maybank2u") = ZipBuilder()
        .add("AndroidManifest.xml", AxmlBuilder.manifest("com.example.app", appAttrs = listOf("label" to AxmlBuilder.Ref(0x7f0b0001)), components = listOf(launcher(".Main"))))
        .add("classes.dex", "DEX1".toByteArray())
        .apply { if (withArsc) add("resources.arsc", ArscBuilder().string(0x7f0b0001, name).build()) }
        .build()

    @Test fun apkLabelResolvedFromArsc() {
        val r = scanner().scanApkOrBundle("x.apk", "test", ByteArraySource(labelledApk(true)))
        assertEquals("Maybank2u", r.appLabel)
        assertTrue(r.coverage.notCompleted.toString(), r.coverage.complete)
    }

    @Test fun literalLabelUsedAsIs() {
        val apk = apk(AxmlBuilder.manifest("com.example.app", appAttrs = listOf("label" to "CIMB OCTO"), components = listOf(launcher(".Main"))))
        assertEquals("CIMB OCTO", scanner().scanApkOrBundle("x.apk", "test", ByteArraySource(apk)).appLabel)
    }

    @Test fun missingArscMarksLabelPartialWithoutScore() {
        val with = scanner().scanApkOrBundle("x.apk", "test", ByteArraySource(labelledApk(true, "Notes Pro")))
        val without = scanner().scanApkOrBundle("x.apk", "test", ByteArraySource(labelledApk(false, "Notes Pro")))
        assertEquals(null, without.appLabel)
        assertEquals(CheckState.PARTIAL, without.coverage.checks.first { it.id == "identity.label" }.state)
        assertEquals(with.score.score, without.score.score)
    }

    private fun named(label: String, pkg: String) = apk(AxmlBuilder.manifest(pkg, appAttrs = listOf("label" to label), components = listOf(launcher(".Main"))))
    private fun lookup(trusted: TrustedSigners? = null, refs: Map<String, TrustedSigners> = emptyMap()) = object : BaselineLookup {
        override fun trusted(packageName: String) = trusted
        override fun expected(packageName: String): Set<String> = emptySet()
        override fun officialSigners(packageName: String) = refs[packageName]
    }

    @Test fun fakeMaybankApkIsHigh() {
        val r = scanner().scanApkOrBundle("Maybank2u.apk", "test", ByteArraySource(named("Maybank2u", "com.secure.m2u.update")))
        val f = r.score.findings.first { it.ruleId == "CRIT_FAKE_BRAND_APP" }
        assertEquals(90, f.awarded)
        assertEquals(Tier.HIGH, r.score.tier)
        assertTrue(r.coverage.notCompleted.toString(), r.coverage.complete)
    }

    @Test fun fakeSignedCopySuppressesCertMismatch() {
        val other = TrustedSigners(setOf("cc".repeat(32)), emptyList())
        val r = scanner().scanApkOrBundle("m.apk", "test", ByteArraySource(named("MAE", "com.maybank2u.life")),
            lookup = lookup(other, mapOf("com.maybank2u.life" to other)))
        assertEquals(90, r.score.findings.first { it.ruleId == "CRIT_FAKE_SIGNED_COPY" }.awarded)
        val cert = r.score.findings.first { it.ruleId == "CRIT_CERT_MISMATCH" }
        assertEquals(0, cert.awarded)
        assertEquals("CRIT_FAKE_SIGNED_COPY", cert.suppressedBy)
    }

    @Test fun unverifiedBrandAloneIsCaution() {
        val r = scanner().scanApkOrBundle("octo.apk", "test", ByteArraySource(named("CIMB OCTO", "com.cimb.octo")))
        assertEquals(30, r.score.findings.first { it.ruleId == "MED_UNVERIFIED_BRAND_APP" }.awarded)
        assertEquals(30, r.score.score)
        assertEquals(Tier.CAUTION, r.score.tier)
    }

    @Test fun matchingOfficialKeyIsInfoOnly() {
        val mine = TrustedSigners(setOf("aa".repeat(32)), emptyList())
        val r = scanner().scanApkOrBundle("m.apk", "test", ByteArraySource(named("MAE", "com.maybank2u.life")), lookup = lookup(mine, mapOf("com.maybank2u.life" to mine)))
        assertEquals(0, r.score.score)
        assertTrue(r.score.info.any { it.ruleId == "INFO_OFFICIAL_MATCH" })
    }

    @Test fun installedByOtherAppInfo() {
        val bytes = named("Calculator", "com.example.calc")
        val r = scanner().scanInstalled("Calculator", listOf("base.apk" to ByteArraySource(bytes)), null, emptySet(),
            installSource = InstallSource("com.google.android.packageinstaller", "com.random.cleaner", "Super Cleaner"))
        assertTrue(r.score.info.any { it.ruleId == "INFO_INSTALLED_BY_OTHER_APP" })
        assertEquals("com.random.cleaner", r.installSource!!.initiator)
        assertEquals(0, r.score.score)
    }

    @Test fun storeInstalledBrandAppNotFlagged() {
        val bytes = named("Maybank2u", "com.odd.package")
        val r = scanner().scanInstalled("Maybank2u", listOf("base.apk" to ByteArraySource(bytes)), null, emptySet(),
            installSource = InstallSource("com.android.vending", null, null))
        assertTrue(r.score.findings.none { it.ruleId == "CRIT_FAKE_BRAND_APP" })
    }
}
