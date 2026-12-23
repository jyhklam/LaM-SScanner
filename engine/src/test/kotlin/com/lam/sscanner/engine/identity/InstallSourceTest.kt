package com.lam.sscanner.engine.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallSourceTest {
    @Test fun classifiesKnownInstallers() {
        assertEquals(InstallerKind.STORE, InstallerKinds.classify("com.android.vending"))
        assertEquals(InstallerKind.STORE, InstallerKinds.classify("com.hihonor.appmarket"))
        assertEquals(InstallerKind.BROWSER, InstallerKinds.classify("com.android.chrome"))
        assertEquals(InstallerKind.FILE_MANAGER, InstallerKinds.classify("com.hihonor.filemanager"))
        assertEquals(InstallerKind.SYSTEM_INSTALLER, InstallerKinds.classify("com.google.android.packageinstaller"))
        assertEquals(InstallerKind.MESSAGING, InstallerKinds.classify("com.whatsapp"))
        assertEquals(InstallerKind.UNKNOWN, InstallerKinds.classify(null))
        assertEquals(InstallerKind.OTHER_APP, InstallerKinds.classify("com.random.cleaner"))
    }

    @Test fun initiatorWinsOverInstaller() {
        assertEquals(InstallerKind.MESSAGING, InstallSource("com.google.android.packageinstaller", "com.whatsapp", null).kind)
        assertEquals(InstallerKind.STORE, InstallSource("com.android.vending", null, null).kind)
    }

    @Test fun referenceStoreUsesInstallerOfRecord() {
        assertTrue(InstallSource("com.android.vending", null, null).fromReferenceStore)
        assertTrue(InstallSource("com.hihonor.appmarket", "com.hihonor.appmarket", null).fromReferenceStore)
        assertTrue(!InstallSource("com.huawei.appmarket", null, null).fromReferenceStore)
        assertTrue(!InstallSource(null, "com.android.vending", null).fromReferenceStore)
        // adb install -i com.android.vending, or a dropper with INSTALL_PACKAGES, claiming Play as installer
        assertTrue(!InstallSource("com.android.vending", "com.android.shell", null).fromReferenceStore)
        assertTrue(!InstallSource("com.android.vending", "com.evil.dropper", null).fromReferenceStore)
        assertTrue(InstallSource("com.android.vending", "com.android.vending", null).fromReferenceStore)
    }

    @Test fun systemInitiatorsAreNotOtherApps() {
        val clone = InstallSource("com.hihonor.packageinstaller", "com.hihonor.phoneclone", "Phone Clone", initiatorIsSystem = true)
        assertEquals(InstallerKind.SYSTEM_INSTALLER, clone.kind)
        assertEquals(emptyList<Any>(), clone.signals())
    }

    @Test fun otherAppSignalNamesIt() {
        val s = InstallSource("com.google.android.packageinstaller", "com.random.cleaner", "Super Cleaner").signals()
        assertEquals(listOf("install:by_other_app"), s.map { it.id })
        assertTrue(s.single().evidence.contains("Super Cleaner"))
        assertEquals(emptyList<Any>(), InstallSource("com.android.vending", null, null).signals())
        assertEquals(emptyList<Any>(), InstallSource(null, null, null).signals())
    }
}
