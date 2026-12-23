package com.lam.sscanner

import com.lam.sscanner.data.db.BaselineEntity
import com.lam.sscanner.data.repo.AccessSnapshot
import com.lam.sscanner.data.repo.CheckKind
import com.lam.sscanner.data.repo.Checkup
import com.lam.sscanner.data.repo.Power
import com.lam.sscanner.platform.InstalledApp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CheckupTest {
    private val day = 86_400_000L
    private val now = 100 * day

    private fun app(pkg: String, installer: String? = "com.google.android.packageinstaller", system: Boolean = false, icon: Boolean = true,
                    installed: Long = 10 * day, signers: List<String> = listOf("aa"), perms: Set<String> = emptySet()) =
        InstalledApp(pkg, pkg.substringAfterLast('.'), "1", 1, installed, installed, installer, system, icon, signers, emptyList(), null,
            emptyList(), null, false, requestedPermissions = perms)

    private val none = Power(emptySet(), emptySet())
    private fun access(accessibility: Power = none, admin: Power = none, notif: Power = none, sms: String? = null,
                       overlay: Power = none, install: Power = none) = AccessSnapshot(accessibility, admin, notif, sms, overlay, install)

    private fun base(pkg: String, signer: String = "aa", installer: String? = "com.android.vending", perms: String? = "") =
        BaselineEntity(pkg, pkg, 1, "1", signer, installer, 10 * day, 10 * day, 50 * day, perms)

    private fun section(kind: CheckKind, apps: List<InstalledApp>, a: AccessSnapshot = access(), baseline: List<BaselineEntity> = emptyList()) =
        Checkup.build(apps, a, baseline, now, "com.lam.sscanner").single { it.kind == kind }

    @Test fun sideloadedAppWithAccessibilityIsWarnedStoreAppIsListedOnly() {
        val apps = listOf(app("com.fake.parcel"), app("com.lastpass.lpandroid", installer = "com.android.vending"))
        val s = section(CheckKind.ACCESSIBILITY, apps, access(accessibility = Power(setOf("com.fake.parcel", "com.lastpass.lpandroid"), emptySet())))
        assertEquals(listOf("com.fake.parcel", "com.lastpass.lpandroid"), s.entries.map { it.packageName }) // warnings first
        assertTrue(s.entries[0].warn)
        assertFalse(s.entries[1].warn)
        assertTrue(s.known)
    }

    @Test fun whenAndroidDoesNotSayWhoHasItTheAppsThatAskAreShown() {
        val s = section(CheckKind.OVERLAY, listOf(app("com.fake.bank")), access(overlay = Power(null, setOf("com.fake.bank"))))
        assertFalse(s.known)
        assertTrue(s.title.startsWith("Asks to"))
        assertEquals(listOf("com.fake.bank"), s.entries.map { it.packageName })
    }

    @Test fun systemAppsAndLaMSScannerAreLeftOutOfOverlayAndInstallLists() {
        val apps = listOf(app("com.hihonor.launcher", system = true), app("com.lam.sscanner"), app("com.free.vpn"))
        val s = section(CheckKind.INSTALL_OTHERS, apps, access(install = Power(setOf("com.hihonor.launcher", "com.lam.sscanner", "com.free.vpn"), emptySet())))
        assertEquals(listOf("com.free.vpn"), s.entries.map { it.packageName })
    }

    @Test fun defaultSmsAppIsShown() {
        val s = section(CheckKind.SMS, listOf(app("com.sms.free")), access(sms = "com.sms.free"))
        assertEquals(listOf("com.sms.free"), s.entries.map { it.packageName })
        assertTrue(s.entries.single().warn)
    }

    @Test fun recentOutsideStoreAndHiddenApps() {
        val apps = listOf(
            app("com.new.one", installed = now - 3 * day),
            app("com.old.store", installer = "com.android.vending", installed = now - 60 * day),
            app("com.hidden.helper", icon = false, installed = now - 60 * day),
            app("com.android.phone", system = true, icon = false, installed = now - day),
        )
        assertEquals(listOf("com.new.one"), section(CheckKind.RECENT, apps).entries.map { it.packageName })
        assertEquals(setOf("com.new.one", "com.hidden.helper"), section(CheckKind.OUTSIDE_STORE, apps).entries.map { it.packageName }.toSet())
        assertEquals(listOf("com.hidden.helper"), section(CheckKind.NO_ICON, apps).entries.map { it.packageName })
    }

    @Test fun changesSinceBaseline() {
        val apps = listOf(
            app("com.bank.app", installer = "com.android.vending", signers = listOf("bb")),
            app("com.game.app", installer = "com.google.android.packageinstaller"),
            app("com.notes.app", installer = "com.android.vending", perms = setOf("android.permission.READ_SMS", "android.permission.CAMERA", "android.permission.INTERNET")),
            app("com.same.app", installer = "com.android.vending", perms = setOf("android.permission.READ_SMS")),
            app("com.brand.new"),
        )
        val baseline = listOf(base("com.bank.app"), base("com.game.app"), base("com.notes.app", perms = "android.permission.CAMERA"),
            base("com.same.app", perms = null))
        val s = section(CheckKind.CHANGED, apps, baseline = baseline)
        val byPkg = s.entries.groupBy { it.packageName }
        assertTrue(byPkg.getValue("com.bank.app").single().detail.contains("signing key changed"))
        assertTrue(byPkg.getValue("com.bank.app").single().warn)
        assertTrue(byPkg.getValue("com.game.app").single().detail.contains("Now installed by Package installer (sideloaded), was Play Store"))
        assertEquals("New access: SMS", byPkg.getValue("com.notes.app").single().detail)
        assertTrue(byPkg.getValue("com.brand.new").single().detail.contains("New app"))
        assertFalse("com.same.app" in byPkg) // saved before v1.10: its permissions weren't recorded
    }

    @Test fun noBaselineMeansNoChangeList() {
        val s = section(CheckKind.CHANGED, listOf(app("com.x")))
        assertTrue(s.entries.isEmpty())
        assertTrue(s.why.contains("Save review baseline"))
    }

    @Test fun baselineRecordsOnlyTheSensitivePermissionsInPlainOrder() {
        assertEquals("android.permission.CAMERA,android.permission.READ_SMS",
            Checkup.sensitive(setOf("android.permission.READ_SMS", "android.permission.INTERNET", "android.permission.CAMERA")))
    }

    @Test fun phoneCloneRestoresAndPreloadsAreNotMarkedCheck() {
        val setup = 5 * day
        val apps = listOf(
            app("android", installer = null, system = true, installed = setup),
            app("com.booking", installer = null, installed = setup + 3_600_000L),                      // came with the phone
            InstalledApp("com.restored.bank", "bank", "1", 1, 50 * day, 50 * day, "com.hihonor.phoneclone", false, true, listOf("aa"),
                emptyList(), null, emptyList(), "com.hihonor.phoneclone", true),                     // restored by Phone Clone
            app("com.sideloaded.x", installed = 60 * day),
        )
        val outside = section(CheckKind.OUTSIDE_STORE, apps).entries.map { it.packageName }
        assertEquals(listOf("com.sideloaded.x"), outside)
        val acc = section(CheckKind.ACCESSIBILITY, apps, access(accessibility = Power(setOf("com.booking", "com.restored.bank"), emptySet())))
        assertTrue(acc.entries.none { it.warn })
        assertTrue(acc.entries.single { it.packageName == "com.booking" }.detail.contains("Came with the phone"))
    }
}
