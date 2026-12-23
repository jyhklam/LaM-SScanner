package com.lam.sscanner.engine.analyze

import com.lam.sscanner.engine.axml.AxmlParser
import com.lam.sscanner.engine.axml.AxmlResult
import com.lam.sscanner.engine.axml.ManifestReader
import com.lam.sscanner.engine.axml.XmlElement
import com.lam.sscanner.engine.testkit.AxmlBuilder
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.el
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.launcher
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.manifest
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ManifestAnalyzerTest {
    private fun ids(b: ByteArray, xml: List<XmlElement> = emptyList()): Set<String> {
        val m = ManifestReader.read((AxmlParser.parse(b) as AxmlResult.Ok).root)
        return ManifestAnalyzer.signals(m, xml).map { it.id }.toSet()
    }
    private fun withLauncher(vararg c: AxmlBuilder.El) = listOf(launcher(".Main")) + c

    @Test fun permissionsShortNamed() {
        val s = ids(manifest("com.ex", perms = listOf("android.permission.READ_SMS", "com.vendor.CUSTOM"), components = withLauncher()))
        assertTrue("perm:READ_SMS" in s); assertTrue("perm:com.vendor.CUSTOM" in s)
    }

    @Test fun accessibilityServiceSignal() {
        val s = ids(manifest("com.ex", components = withLauncher(el("service", "name" to ".A", "permission" to "android.permission.BIND_ACCESSIBILITY_SERVICE"))))
        assertTrue("svc:accessibility" in s)
        assertFalse("manifest:exported_unprotected" in s)
    }

    @Test fun fcmServiceSignal() {
        val s = ids(manifest("com.ex", components = withLauncher(el("service", "name" to ".F", "exported" to false, children = listOf(
            el("intent-filter", children = listOf(el("action", "name" to "com.google.firebase.MESSAGING_EVENT"))))))))
        assertTrue("svc:fcm" in s)
    }

    @Test fun bootReceiverSignal() {
        val s = ids(manifest("com.ex", components = withLauncher(el("receiver", "name" to ".B", "exported" to false, children = listOf(
            el("intent-filter", children = listOf(el("action", "name" to "android.intent.action.BOOT_COMPLETED"),
                el("action", "name" to "android.provider.Telephony.SMS_RECEIVED"))))))))
        assertTrue("recv:BOOT_COMPLETED" in s); assertTrue("recv:SMS_RECEIVED" in s)
    }

    @Test fun exportedWithoutPermissionFlagged() {
        assertTrue("manifest:exported_unprotected" in ids(manifest("com.ex", components = withLauncher(el("provider", "name" to ".P", "exported" to true)))))
    }

    @Test fun implicitExportOnOldTargetFlagged() {
        val c = el("receiver", "name" to ".R", children = listOf(el("intent-filter", children = listOf(el("action", "name" to "x.Y")))))
        assertTrue("manifest:exported_unprotected" in ids(manifest("com.ex", components = withLauncher(c), targetSdk = 30)))
        assertFalse("manifest:exported_unprotected" in ids(manifest("com.ex", components = withLauncher(c), targetSdk = 33)))
    }

    @Test fun launcherNotCountedAsExportedUnprotected() {
        assertFalse("manifest:exported_unprotected" in ids(manifest("com.ex", components = withLauncher())))
    }

    @Test fun noLauncherIsInfoSignal() {
        assertTrue("manifest:no_launcher" in ids(manifest("com.ex")))
    }

    @Test fun foreignApplicationClassFlagged() {
        assertTrue("manifest:foreign_startup" in ids(manifest("com.example.app", appAttrs = listOf("name" to "np.manager.FuckSign"), components = withLauncher())))
    }

    @Test fun foreignLauncherFlagged() {
        assertTrue("manifest:foreign_startup" in ids(manifest("com.example.app", components = listOf(launcher("com.mod.menu.Loader")))))
    }

    @Test fun multidexApplicationNotForeign() {
        assertFalse("manifest:foreign_startup" in ids(manifest("com.example.app", appAttrs = listOf("name" to "androidx.multidex.MultiDexApplication"), components = withLauncher())))
    }

    @Test fun sameOrgPrefixNotForeign() {
        assertFalse("manifest:foreign_startup" in ids(manifest("com.maybank2u.life", appAttrs = listOf("name" to "com.maybank2u.core.App"), components = withLauncher())))
    }

    @Test fun paymentAidGroupDetected() {
        val xml = XmlElement("host-apdu-service", emptyMap(), listOf(XmlElement("aid-group", mapOf("category" to "payment"), emptyList())))
        assertTrue("manifest:hce_payment" in ids(manifest("com.ex", components = withLauncher()), listOf(xml)))
    }

    @Test fun flagsSignals() {
        val s = ids(manifest("com.ex", appAttrs = listOf("debuggable" to true, "allowBackup" to true, "usesCleartextTraffic" to true), components = withLauncher()))
        assertTrue(setOf("manifest:debuggable", "manifest:allow_backup", "manifest:cleartext").all { it in s })
    }

    @Test fun vpnServiceSignal() {
        assertTrue("svc:vpn" in ids(manifest("com.ex", components = withLauncher(el("service", "name" to ".V", "permission" to "android.permission.BIND_VPN_SERVICE")))))
    }

    @Test fun googlePlayProtectionIsNotAWrapper() {
        assertFalse("manifest:foreign_startup" in ids(manifest("my.mimos.signetclient", appAttrs = listOf("name" to "com.pairip.application.Application"), components = withLauncher())))
    }

    private fun exported(type: String, action: String?) = el(type, "name" to ".C", "exported" to true,
        children = if (action == null) emptyList() else listOf(el("intent-filter", children = listOf(el("action", "name" to action)))))

    @Test fun normalOpenPartsAreNotLooseSettings() {
        for ((type, action) in listOf("activity" to "android.intent.action.SEND", "activity" to "android.intent.action.VIEW", "activity" to null,
                "activity-alias" to "android.intent.action.SEND_MULTIPLE", "receiver" to "android.appwidget.action.APPWIDGET_UPDATE",
                "receiver" to "android.intent.action.MEDIA_BUTTON", "service" to "android.media.browse.MediaBrowserService",
                "service" to "androidx.car.app.CarAppService", "service" to "androidx.media3.session.MediaSessionService")) {
            assertFalse("$type $action", "manifest:exported_unprotected" in ids(manifest("com.ex", components = withLauncher(exported(type, action)))))
        }
    }

    @Test fun openServicesReceiversAndProvidersStillCount() {
        for ((type, action) in listOf("service" to "com.ex.action.RUN", "receiver" to "com.ex.action.DO", "provider" to null)) {
            assertTrue("$type $action", "manifest:exported_unprotected" in ids(manifest("com.ex", components = withLauncher(exported(type, action)))))
        }
    }

    @Test fun androidxLibraryReceiversDoNotMeanAutostart() {
        val s = ids(manifest("com.ex", components = withLauncher(el("receiver", "name" to "androidx.work.impl.background.systemalarm.RescheduleReceiver",
            "exported" to false, children = listOf(el("intent-filter", children = listOf(el("action", "name" to "android.intent.action.BOOT_COMPLETED"))))))))
        assertFalse("recv:BOOT_COMPLETED" in s)
    }

    @Test fun openReceiverBorrowingAnAndroidxNameStillCounts() {
        val s = ids(manifest("com.ex", components = withLauncher(el("receiver", "name" to "androidx.work.Boot", "exported" to true,
            children = listOf(el("intent-filter", children = listOf(el("action", "name" to "android.intent.action.BOOT_COMPLETED"))))))))
        assertTrue("recv:BOOT_COMPLETED" in s)
    }
}
