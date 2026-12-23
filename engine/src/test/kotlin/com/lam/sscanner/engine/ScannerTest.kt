package com.lam.sscanner.engine

import com.lam.sscanner.engine.dex.DexClass
import com.lam.sscanner.engine.dex.DexMethod
import com.lam.sscanner.engine.dex.MethodRef
import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.report.CheckState
import com.lam.sscanner.engine.report.TargetKind
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.engine.testkit.AxmlBuilder
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.el
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.launcher
import com.lam.sscanner.engine.testkit.FakeDexReader
import com.lam.sscanner.engine.testkit.FakeVerifier
import com.lam.sscanner.engine.testkit.ZipBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScannerTest {
    private val read: (String) -> String = { javaClass.classLoader.getResource(it)!!.readText() }
    private fun scanner(dex: FakeDexReader = FakeDexReader(), verifier: FakeVerifier = FakeVerifier()) =
        EngineFactory.fromAssets(read, dex, verifier)

    private fun manifest(perms: List<String> = emptyList(), comps: List<AxmlBuilder.El> = emptyList()) =
        AxmlBuilder.manifest("com.example.app", perms = perms.map { "android.permission.$it" }, components = listOf(launcher(".Main")) + comps)

    private fun apk(manifest: ByteArray, cfg: ZipBuilder.() -> Unit = {}) =
        ZipBuilder().add("AndroidManifest.xml", manifest).add("classes.dex", "DEX1".toByteArray()).apply(cfg).build()

    @Test fun minimalApkCompleteAndClean() {
        val r = scanner().scanApkOrBundle("app.apk", "test", ByteArraySource(apk(manifest())))
        assertEquals(0, r.score.score)
        assertTrue(r.coverage.notCompleted.toString(), r.coverage.complete)
        assertEquals("No suspicious indicators found", r.headline)
        assertEquals("com.example.app", r.packageName)
        assertEquals(TargetKind.APK, r.target.kind)
        assertEquals(64, r.target.sha256!!.length)
    }

    @Test fun bankingOverlayApkIsHigh() {
        val m = manifest(listOf("SYSTEM_ALERT_WINDOW", "INTERNET"),
            listOf(el("service", "name" to ".Acc", "permission" to "android.permission.BIND_ACCESSIBILITY_SERVICE")))
        val r = scanner().scanApkOrBundle("PosLaju_Tracking.apk", "WhatsApp", ByteArraySource(apk(m)))
        assertEquals(Tier.HIGH, r.score.tier)
        assertTrue(r.score.findings.any { it.ruleId == "CRIT_BANK_OVERLAY" && it.awarded == 85 })
    }

    @Test fun tamperedApkKeepsOtherFindings() {
        val m = manifest(listOf("SYSTEM_ALERT_WINDOW", "INTERNET"),
            listOf(el("service", "name" to ".Acc", "permission" to "android.permission.BIND_ACCESSIBILITY_SERVICE")))
        val z = ZipBuilder().add("AndroidManifest.xml", m).add("classes.dex", "DEX1".repeat(20).toByteArray()) { lfhMethod = 0 }.build()
        val r = scanner().scanApkOrBundle("x.apk", "t", ByteArraySource(z))
        val ids = r.score.findings.map { it.ruleId }
        assertTrue(ids.toString(), "CRIT_BADPACK_TAMPER" in ids && "CRIT_BANK_OVERLAY" in ids)
    }

    @Test fun dexSignalsFlowIntoScore() {
        val spy = DexClass("Lcom/example/app/Spy;", "Ljava/lang/Object;", emptyList(), listOf(DexMethod("run", emptySet(),
            listOf(MethodRef("Landroid/media/projection/MediaProjectionManager;", "createScreenCaptureIntent"),
                MethodRef("Landroid/accessibilityservice/AccessibilityService;", "performGlobalAction")), emptyList(), emptySet(), 5, false)))
        val r = scanner(FakeDexReader(mapOf("DEX1" to listOf(spy)))).scanApkOrBundle("x.apk", "t", ByteArraySource(apk(manifest())))
        assertTrue(r.score.findings.any { it.ruleId == "CRIT_RAT_COMBO" })
    }

    @Test fun oversizedDexIsPartialNotCrash() {
        val dex = FakeDexReader()
        val z = apk(manifest()) { add("classes2.dex", "DEX2".toByteArray()) { fakeUncompressedSize = 100L shl 20 } }
        val r = scanner(dex).scanApkOrBundle("big.apk", "t", ByteArraySource(z))
        val c = r.coverage.checks.first { it.id == "dex" }
        assertEquals(CheckState.PARTIAL, c.state)
        assertTrue(c.reason!!, "classes2.dex" in c.reason!!)
        assertEquals(1, dex.reads)
    }

    @Test fun bundleStoredSplitsScanned() {
        val base = apk(manifest(listOf("SYSTEM_ALERT_WINDOW", "INTERNET"), listOf(el("service", "name" to ".Acc", "permission" to "android.permission.BIND_ACCESSIBILITY_SERVICE"))))
        val split = ZipBuilder().add("AndroidManifest.xml", manifest()).add("lib/arm64-v8a/libx.so", "\u0000/system/xbin/su\u0000".toByteArray()).build()
        val xapk = ZipBuilder().add("base.apk", base, method = 0).add("split_config.arm64_v8a.apk", split, method = 0).add("manifest.json", "{}").build()
        val r = scanner().scanApkOrBundle("game.xapk", "t", ByteArraySource(xapk))
        assertEquals(TargetKind.BUNDLE, r.target.kind)
        val ids = r.score.findings.map { it.ruleId }
        assertTrue(ids.toString(), "CRIT_BANK_OVERLAY" in ids && "MED_NATIVE_SHELL" in ids)
        assertEquals(CheckState.COMPLETED, r.coverage.checks.first { it.id == "splits" }.state)
    }

    @Test fun bundleCompressedLargeSplitSkipped() {
        val base = apk(manifest())
        val xapk = ZipBuilder().add("base.apk", base, method = 0)
            .add("split_config.en.apk", "PK".toByteArray()) { fakeUncompressedSize = 60L shl 20 }.build()
        val r = scanner().scanApkOrBundle("x.apks", "t", ByteArraySource(xapk))
        val c = r.coverage.checks.first { it.id == "splits" }
        assertEquals(CheckState.PARTIAL, c.state)
        assertTrue("split_config.en.apk" in c.reason!!)
    }

    @Test fun attachmentRoutedByContent() {
        val z = ZipBuilder().add("pay.exe", "MZ").build()
        val r = scanner().scanAny("photo.jpg", "t", ByteArraySource(z))
        assertEquals(TargetKind.ATTACHMENT, r.target.kind)
        assertTrue(r.score.findings.any { it.ruleId == "CRIT_ZIP_DANGEROUS" })
    }

    @Test fun apkRoutedEvenWithOddName() {
        val r = scanner().scanAny("update.bin", "t", ByteArraySource(apk(manifest())))
        assertEquals(TargetKind.APK, r.target.kind)
    }

    @Test fun trustedSignerMismatchIsCritical() {
        val r = scanner().scanApkOrBundle("x.apk", "t", ByteArraySource(apk(manifest())),
            trusted = com.lam.sscanner.engine.sign.TrustedSigners(setOf("bb".repeat(32)), emptyList()))
        assertTrue(r.score.findings.any { it.ruleId == "CRIT_CERT_MISMATCH" })
    }

    @Test fun installedAppWithUnreadableSplit() {
        val r = scanner().scanInstalled("App", listOf("base.apk" to ByteArraySource(apk(manifest())), "split_x.apk" to null), null, emptySet())
        assertEquals(TargetKind.INSTALLED_APP, r.target.kind)
        val c = r.coverage.checks.first { it.id == "splits" }
        assertEquals(CheckState.PARTIAL, c.state)
        assertTrue(c.reason!!.contains("split_x.apk"))
    }

    @Test fun garbageApkIsIncompleteNotTamper() {
        val r = scanner().scanApkOrBundle("x.apk", "t", ByteArraySource(ByteArray(3000) { 1 }))
        assertTrue(r.score.findings.none { it.ruleId == "CRIT_BADPACK_TAMPER" })
        assertTrue(!r.coverage.complete)
    }
}

class ScannerEndpointWiringTest {
    @Test fun bareDomainsFoundViaPsl() {
        val read: (String) -> String = { javaClass.classLoader.getResource(it)!!.readText() }
        val cls = DexClass("Lcom/example/app/Net;", "Ljava/lang/Object;", emptyList(), listOf(DexMethod("run", emptySet(), emptyList(),
            listOf("cdn.badhost.xyz"), emptySet(), 1, false)))
        val s = EngineFactory.fromAssets(read, FakeDexReader(mapOf("DEX1" to listOf(cls))), FakeVerifier())
        val z = ZipBuilder().add("AndroidManifest.xml", AxmlBuilder.manifest("com.example.app", components = listOf(launcher(".M"))))
            .add("classes.dex", "DEX1".toByteArray()).build()
        val r = s.scanApkOrBundle("a.apk", "t", ByteArraySource(z))
        assertTrue(r.endpoints!!.firstParty.any { it.host == "cdn.badhost.xyz" })
    }
}

class ScannerLookupTest {
    @Test fun lookupSuppliesTrustAndExpectedByPackage() {
        val read: (String) -> String = { javaClass.classLoader.getResource(it)!!.readText() }
        val s = EngineFactory.fromAssets(read, FakeDexReader(), FakeVerifier())
        val m = AxmlBuilder.manifest("com.vpn.app", components = listOf(launcher(".M"),
            el("service", "name" to ".V", "permission" to "android.permission.BIND_VPN_SERVICE")))
        val z = ZipBuilder().add("AndroidManifest.xml", m).build()
        val asked = mutableListOf<String>()
        val lookup = object : BaselineLookup {
            override fun trusted(packageName: String) = com.lam.sscanner.engine.sign.TrustedSigners(setOf("bb".repeat(32)), emptyList()).also { asked += packageName }
            override fun expected(packageName: String) = setOf("MED_VPN_SERVICE_UNEXP")
        }
        val r = s.scanApkOrBundle("v.apk", "t", ByteArraySource(z), lookup = lookup)
        assertEquals(listOf("com.vpn.app"), asked)
        assertTrue(r.score.findings.any { it.ruleId == "CRIT_CERT_MISMATCH" })
        assertEquals("EXPECTED", r.score.findings.first { it.ruleId == "MED_VPN_SERVICE_UNEXP" }.suppressedBy)
    }

}
