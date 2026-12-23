package com.lam.sscanner

import com.lam.sscanner.engine.report.Coverage
import com.lam.sscanner.engine.report.ReportCodec
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.TargetInfo
import com.lam.sscanner.engine.report.TargetKind
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.engine.rules.ScoreResult
import com.lam.sscanner.intake.ShareReceiverActivity
import com.lam.sscanner.data.db.toEntity
import com.lam.sscanner.data.db.toRef
import com.lam.sscanner.platform.InstallerLabels
import com.lam.sscanner.platform.installSource
import com.lam.sscanner.platform.observedRef
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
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

    private fun app(installer: String?, initiator: String? = null) = com.lam.sscanner.platform.InstalledApp(
        "com.maybank2u.life", "MAE", "1", 1, 1, 2, installer, false, true, listOf("bb", "aa"), listOf("aa", "bb"), null, emptyList(), initiator)

    @Test fun officialRefRoundTrip() {
        val ref = com.lam.sscanner.engine.identity.OfficialRef("com.maybank2u.life", "maybank", setOf("bb", "aa"), listOf("aa", "bb"), "MAE", 7, 10, 20)
        val e = ref.toEntity()
        assertEquals("aa,bb", e.signers)
        assertEquals(ref, e.toRef())
        assertEquals(ref.copy(brandId = null), ref.copy(brandId = null).toEntity().toRef())
    }

    @Test fun observedRefFromStoreApp() {
        val r = app("com.android.vending").observedRef("maybank", 99)!!
        assertEquals(setOf("aa", "bb"), r.signers)
        assertEquals(99L, r.firstSeen)
        assertEquals(null, app("com.random.store").observedRef("maybank", 99))
        assertEquals(null, app("com.android.vending").copy(signerSha256 = emptyList()).observedRef("maybank", 99))
        // installer faked as Play by adb or a dropper: never learned as genuine
        assertEquals(null, app("com.android.vending", "com.android.shell").observedRef("maybank", 99))
        assertEquals("maybank", app("com.android.vending", "com.android.vending").observedRef("maybank", 99)!!.brandId)
    }

    @Test fun installSourceFromInstalledApp() {
        val s = app("com.android.vending").installSource { null }
        assertEquals(com.lam.sscanner.engine.identity.InstallerKind.STORE, s.kind)
        assertTrue(s.fromReferenceStore)
        val w = app("com.google.android.packageinstaller", "com.random.cleaner").installSource { if (it == "com.random.cleaner") "Super Cleaner" else null }
        assertEquals("Super Cleaner", w.initiatorLabel)
        assertEquals(com.lam.sscanner.engine.identity.InstallerKind.OTHER_APP, w.kind)
        val clone = app("com.hihonor.packageinstaller", "com.hihonor.phoneclone").copy(initiatorIsSystem = true).installSource { "Phone Clone" }
        assertEquals(com.lam.sscanner.engine.identity.InstallerKind.SYSTEM_INSTALLER, clone.kind)
    }

    private fun row(pkg: String, firstInstall: Long) = com.lam.sscanner.data.db.BaselineEntity(pkg, pkg, 1, null, "aa", null, firstInstall, firstInstall, 100)

    @Test fun newSinceBaselineFindsAddedAndReinstalled() {
        val apps = listOf(app("x").copy(packageName = "kept", firstInstall = 5), app("x").copy(packageName = "added", firstInstall = 50),
            app("x").copy(packageName = "reinstalled", firstInstall = 60))
        val base = listOf(row("kept", 5), row("reinstalled", 6), row("removed", 1))
        assertEquals(setOf("added", "reinstalled"), com.lam.sscanner.data.repo.newSinceBaseline(apps, base))
    }

    @Test fun emptyBaselineMeansNothingNew() {
        assertEquals(emptySet<String>(), com.lam.sscanner.data.repo.newSinceBaseline(listOf(app("x")), emptyList()))
    }

    @Test fun appsSignedByLeavesOutSystemApps() {
        val user = app("com.google.android.packageinstaller")
        val system = user.copy(packageName = "com.hihonor.notes", isSystem = true)
        val other = user.copy(packageName = "net.osmand.plus", signerSha256 = listOf("cc"))
        assertEquals(setOf("com.maybank2u.life"), com.lam.sscanner.platform.appsSignedBy(listOf(user, system, other), "aa"))
        assertEquals(setOf("net.osmand.plus"), com.lam.sscanner.platform.appsSignedBy(listOf(user, system, other), "cc"))
        assertTrue(com.lam.sscanner.platform.appsSignedBy(listOf(user, system, other), "zz").isEmpty())
    }

    @Test fun appsSignedByLeavesOutStoreApps() {
        // a store ties each key to one developer account, so a store app sharing a key is that developer's
        val sideloaded = app("com.google.android.packageinstaller")
        val fromPlay = sideloaded.copy(packageName = "com.google.android.apps.photos", installer = "com.android.vending")
        assertEquals(setOf("com.maybank2u.life"), com.lam.sscanner.platform.appsSignedBy(listOf(sideloaded, fromPlay), "aa"))
    }
}
