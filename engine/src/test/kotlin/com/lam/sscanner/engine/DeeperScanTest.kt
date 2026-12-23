package com.lam.sscanner.engine

import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.io.Hashing
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.engine.rules.KnownMalware
import com.lam.sscanner.engine.testkit.AxmlBuilder
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.el
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.launcher
import com.lam.sscanner.engine.testkit.FakeDexReader
import com.lam.sscanner.engine.testkit.FakeVerifier
import com.lam.sscanner.engine.testkit.ZipBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v1.11: packers, new keys, known-malware fingerprints, other app code, fake bank sites, apps hidden inside apps. */
class DeeperScanTest {
    private val read: (String) -> String = { javaClass.classLoader.getResource(it)!!.readText() }
    private val day = 86_400_000L
    private val now = 1_800_000_000_000L

    private fun scanner(verifier: FakeVerifier = FakeVerifier(), known: KnownMalware? = null) =
        EngineFactory.fromAssets(read, FakeDexReader(), verifier, clock = { now }, knownMalware = known)

    private fun apk(pkg: String = "com.example.app", perms: List<String> = emptyList(), comps: List<AxmlBuilder.El> = emptyList(),
                    cfg: ZipBuilder.() -> Unit = {}) = ZipBuilder()
        .add("AndroidManifest.xml", AxmlBuilder.manifest(pkg, perms.map { "android.permission.$it" }, components = listOf(launcher(".Main")) + comps))
        .add("classes.dex", "DEX1".toByteArray()).apply(cfg).build()

    private fun scan(bytes: ByteArray, s: Scanner = scanner()): ScanReport = s.scanApkOrBundle("x.apk", "test", ByteArraySource(bytes))
    private fun awarded(r: ScanReport) = r.score.findings.filter { it.awarded > 0 }.map { it.ruleId }
    private fun finding(r: ScanReport, id: String) = r.score.findings.single { it.ruleId == id }

    // 7. protection wrappers
    @Test fun protectionWrapperIsNamedInPlainWords() {
        val r = scan(apk { add("lib/arm64-v8a/libjiagu_a64.so", ByteArray(64)) })
        assertTrue(awarded(r).toString(), "MED_PACKER" in awarded(r))
        assertTrue(finding(r, "MED_PACKER").evidence.single().evidence.contains("Jiagu (Qihoo 360)"))
        assertFalse("MED_OBFUSCATION" in awarded(r)) // the same thing is not counted twice
    }

    @Test fun ordinaryLibraryNamesAreNotWrappers() {
        val r = scan(apk { add("lib/arm64-v8a/libshellcheck_helper.so", ByteArray(64)); add("lib/arm64-v8a/libsqlite.so", ByteArray(64)) })
        assertFalse("MED_PACKER" in awarded(r))
    }

    // 8. brand-new signing key
    @Test fun signingKeyMadeDaysAgoIsALowWarning() {
        val r = scan(apk(), scanner(FakeVerifier(notBefore = now - 5 * day)))
        val f = finding(r, "LOW_NEW_KEY")
        assertEquals(10, f.awarded)
        assertTrue(f.evidence.single().evidence.contains("5 days"))
        assertEquals(Tier.LOW, r.score.tier)
    }

    @Test fun oldSigningKeyIsNotMentioned() {
        assertFalse("LOW_NEW_KEY" in awarded(scan(apk(), scanner(FakeVerifier(notBefore = now - 400 * day)))))
    }

    // 9. known-malware fingerprints
    @Test fun knownMalwareFingerprintIsCritical() {
        val bytes = apk()
        val sha = Hashing.sha256Hex(ByteArraySource(bytes))
        val list = KnownMalware.parse("# MalwareBazaar APK SHA-256 · 2026-12-24\n${"0".repeat(64)}\n$sha\n${"f".repeat(64)}\n")
        val r = scan(bytes, scanner(known = list))
        assertEquals(Tier.HIGH, r.score.tier)
        assertEquals(100, finding(r, "CRIT_KNOWN_MALWARE").awarded)
        assertTrue(finding(r, "CRIT_KNOWN_MALWARE").evidence.single().evidence.contains("MalwareBazaar"))
    }

    @Test fun knownMalwareListBasics() {
        val list = KnownMalware.parse("# MalwareBazaar APK SHA-256 · 2026-12-24\n" + "AB".repeat(32) + "\n\nnot-a-hash\n" + "01".repeat(32) + "\n")
        assertEquals(2, list.size)
        assertEquals("2026-12-24", list.date)
        assertTrue(list.contains("ab".repeat(32)))
        assertFalse(list.contains("cd".repeat(32)))
        assertEquals(0, KnownMalware.parse("").size)
    }

    // 5. code that lives outside classes.dex
    @Test fun reactNativeBundleAddressesAreRead() {
        val js = "var a=1;fetch(\"https://api.parcel-track-my.top/upload\");".toByteArray()
        val r = scan(apk { add("assets/index.android.bundle", js) })
        assertTrue(r.endpoints!!.all.map { it.host }.toString(), r.endpoints!!.all.any { it.host == "api.parcel-track-my.top" })
        assertTrue(r.coverage.checks.any { it.id == "framework.code" })
    }

    @Test fun unityAndDotNetCodeFilesAreRead() {
        val r = scan(apk {
            add("assets/bin/Data/Managed/Metadata/global-metadata.dat", "xx https://unity-c2.example.net/a xx".toByteArray())
            add("assemblies/Shop.Core.dll", "MZ https://dotnet-c2.example.org/b".toByteArray())
        })
        val hosts = r.endpoints!!.all.map { it.host }
        assertTrue(hosts.toString(), "unity-c2.example.net" in hosts && "dotnet-c2.example.org" in hosts)
        assertTrue(r.score.info.any { it.title.startsWith("Built with") })
    }

    // 4. web addresses inside the app that pretend to be a bank, e-wallet or government site
    @Test fun fakeBankWebsiteInsideTheAppIsHigh() {
        val js = "load(\"https://maybank2u-secure-login.com/m2u\")".toByteArray()
        val r = scan(apk(perms = listOf("INTERNET")) { add("assets/index.android.bundle", js) })
        assertTrue(awarded(r).toString(), "HIGH_FAKE_SITE" in awarded(r))
        assertTrue(finding(r, "HIGH_FAKE_SITE").evidence.single().evidence.contains("Maybank"))
    }

    @Test fun realBankWebsitesAndShortWordsAreNotFake() {
        val js = ("a(\"https://www.maybank2u.com.my/home\");b(\"https://pos.example-shop.com/\");c(\"https://tng.cdn-images.net/x\");" +
            "d(\"https://www.google-analytics.com/collect\")").toByteArray()
        assertFalse("HIGH_FAKE_SITE" in awarded(scan(apk { add("assets/index.android.bundle", js) })))
    }

    @Test fun aBanksOwnAppMayUseItsOtherCountrySites() {
        val js = "a(\"https://www.maybank2u.com.sg/home\")".toByteArray()
        assertFalse("HIGH_FAKE_SITE" in awarded(scan(apk(pkg = "com.maybank2u.life") { add("assets/index.android.bundle", js) })))
    }

    // 6. an app hidden inside the app is scanned too (in memory only)
    @Test fun dangerousAppHiddenInsideIsReported() {
        val inner = apk(pkg = "com.pos.real", perms = listOf("SYSTEM_ALERT_WINDOW", "INTERNET"),
            comps = listOf(el("service", "name" to ".Acc", "permission" to "android.permission.BIND_ACCESSIBILITY_SERVICE")))
        val r = scan(apk(perms = listOf("REQUEST_INSTALL_PACKAGES")) { add("assets/update.dat", inner) })
        val f = finding(r, "HIGH_NESTED_DANGER")
        assertTrue(f.awarded > 0)
        val text = f.evidence.single().evidence
        assertTrue(text, text.contains("assets/update.dat") && text.contains("com.pos.real") && text.contains("High risk"))
    }

    @Test fun harmlessAppInsideAddsNoNestedFinding() {
        val r = scan(apk(perms = listOf("REQUEST_INSTALL_PACKAGES")) { add("assets/plugin.apk", apk(pkg = "com.example.plugin")) })
        assertFalse(r.score.findings.any { it.ruleId == "HIGH_NESTED_DANGER" })
        assertTrue(r.coverage.checks.any { it.id == "nested" })
    }

    @Test fun knownMalwareHiddenInsideIsCritical() {
        val inner = apk(pkg = "com.inner.x")
        val list = KnownMalware.parse(Hashing.sha256Hex(ByteArraySource(inner)))
        val r = scan(apk { add("assets/x.bin", inner) }, scanner(known = list))
        assertTrue(awarded(r).toString(), "CRIT_KNOWN_MALWARE" in awarded(r))
        assertTrue(finding(r, "CRIT_KNOWN_MALWARE").evidence.single().evidence.contains("assets/x.bin"))
    }

    // review fixes
    @Test fun genuineBankAndOfficialSitesAreNotFake() {
        val hosts = listOf("boost.ai", "www.boost.org", "api.game-boost.net", "s.hongleongconnect.my", "www.amonline.com.my",
            "ebanking.bankislam.biz", "www.poslaju.com.my", "www.jtexpress.sg", "www.maybank2u.com.sg", "www.publicbankgroup.com",
            "www.cimb.com.sg", "www.hasil.org.my", "semakan-hasil.example.my", "www.tngdigital.com", "www.pdrm.gov.my", "www.myeg.com")
        for (h in hosts) {
            val js = "a(\"https://$h/page\")".toByteArray()
            assertFalse(h, "HIGH_FAKE_SITE" in awarded(scan(apk(pkg = "com.shop.app") { add("assets/index.android.bundle", js) })))
        }
    }

    @Test fun malaysianStylePackageNamesDoNotSwitchTheFakeSiteCheckOff() {
        val js = "a(\"https://tngdigital-verify.top/\")".toByteArray()
        assertTrue("HIGH_FAKE_SITE" in awarded(scan(apk(pkg = "my.com.parcel.track") { add("assets/index.android.bundle", js) })))
        val js2 = "a(\"https://cimbclicks-update.xyz/\")".toByteArray()
        assertTrue("HIGH_FAKE_SITE" in awarded(scan(apk(pkg = "com.maybank2u.fake") { add("assets/index.android.bundle", js2) })))
    }

    @Test fun packersStoredInAssetsAreNamed() {
        val r = scan(apk { add("assets/libjiagu_a64.so", ByteArray(64)) })
        assertTrue(awarded(r).toString(), "MED_PACKER" in awarded(r))
        assertFalse("MED_PACKER" in awarded(scan(apk { add("lib/arm64-v8a/libtuple_math.so", ByteArray(64)) })))
    }
}
