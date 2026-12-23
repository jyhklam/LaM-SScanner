package com.lam.sscanner.engine.analyze

import com.lam.sscanner.engine.axml.Component
import com.lam.sscanner.engine.axml.ManifestModel
import com.lam.sscanner.engine.axml.XmlElement
import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal

/** Turns the parsed manifest (and res/xml documents) into rule signals. */
object ManifestAnalyzer {
    private val BOUND_SERVICE = mapOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to "svc:accessibility",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to "svc:notification_listener",
        "android.permission.BIND_NFC_SERVICE" to "svc:hce",
        "android.permission.BIND_VPN_SERVICE" to "svc:vpn",
        "android.permission.BIND_DEVICE_ADMIN" to "svc:device_admin",
        "android.permission.BIND_SCREENING_SERVICE" to "svc:call_screening",
    )
    private val ACTION_SIGNALS = mapOf(
        "com.google.firebase.MESSAGING_EVENT" to "svc:fcm",
        "android.content.SyncAdapter" to "svc:sync_adapter",
        "android.app.action.DEVICE_ADMIN_ENABLED" to "svc:device_admin",
        "android.intent.action.BOOT_COMPLETED" to "recv:BOOT_COMPLETED",
        "android.intent.action.LOCKED_BOOT_COMPLETED" to "recv:LOCKED_BOOT_COMPLETED",
        "android.intent.action.USER_PRESENT" to "recv:USER_PRESENT",
        "android.provider.Telephony.SMS_RECEIVED" to "recv:SMS_RECEIVED",
        "android.intent.action.PACKAGE_ADDED" to "recv:PACKAGE_ADDED",
    )
    // Only real framework namespaces; malware often borrows com.google./com.android. names, so those still count as foreign.
    // com.pairip. is Google Play's own app-protection wrapper, which Play adds to the app itself.
    private val FRAMEWORK_STARTUP = listOf("android.", "androidx.", "com.pairip.")

    fun signals(m: ManifestModel, xmlResources: List<XmlElement>): List<Signal> {
        val out = mutableListOf<Signal>()
        fun add(id: String, ev: String) { out += Signal(id, Origin.MANIFEST, ev) }

        for (p in m.usesPermissions) add("perm:" + p.removePrefix("android.permission."), "uses-permission $p")
        if (m.debuggable) add("manifest:debuggable", "android:debuggable=\"true\"")
        if (m.allowBackup == true) add("manifest:allow_backup", "android:allowBackup=\"true\"")
        if (m.usesCleartext == true) add("manifest:cleartext", "android:usesCleartextTraffic=\"true\"")

        val launchers = m.launcherActivities.map { it.name }.toSet()
        for (c in m.components) {
            val bound = c.permission?.let { BOUND_SERVICE[it] }
            bound?.let { add(it, "${c.type} ${c.name} (${c.permission})") }
            // androidx library receivers (WorkManager rescheduling etc.) only restore the library's own state
            if (!(c.name.startsWith("androidx.") && c.exported != true)) for (a in c.actions) ACTION_SIGNALS[a]?.let { add(it, "${c.type} ${c.name} listens for $a") }
            if (bound == null && c.name !in launchers && isExposed(c, m.targetSdk) && !normallyOpen(c)) {
                add("manifest:exported_unprotected", "${c.type} ${c.name} is open to other apps without a permission")
            }
        }

        if (launchers.isEmpty()) add("manifest:no_launcher", "no MAIN/LAUNCHER activity")

        val startup = listOfNotNull(m.applicationClass) + launchers +
            m.launcherActivities.mapNotNull { it.targetActivity }
        for (cls in startup) {
            if (isForeign(m.packageName, cls)) add("manifest:foreign_startup", "startup class $cls is outside ${m.packageName}")
        }

        val payment = xmlResources.any { doc ->
            doc.walk().any { it.name == "aid-group" && it.attrs["category"] == "payment" }
        }
        if (payment) add("manifest:hce_payment", "payment aid-group registered")
        return out.distinctBy { it.id to it.evidence }
    }

    /**
     * Parts that must be open for Android or other apps to use them: screens (links, share targets, widget setup),
     * home-screen widgets, media buttons and media/car player services. Open services, receivers and providers
     * that do anything else still count.
     */
    private fun normallyOpen(c: Component): Boolean =
        c.type == "activity" || c.type == "activity-alias" || c.actions.any { it in NORMAL_OPEN_ACTIONS }

    private val NORMAL_OPEN_ACTIONS = setOf(
        "android.appwidget.action.APPWIDGET_UPDATE", "android.intent.action.MEDIA_BUTTON",
        "android.media.browse.MediaBrowserService", "androidx.media3.session.MediaSessionService",
        "androidx.media3.session.MediaLibraryService", "androidx.car.app.CarAppService",
        "android.service.quicksettings.action.QS_TILE", "android.service.chooser.ChooserTargetService",
    )

    private fun isExposed(c: Component, targetSdk: Int?): Boolean {
        if (c.permission != null) return false
        return when (c.exported) {
            true -> true
            false -> false
            null -> c.hasIntentFilter && (targetSdk ?: 0) < 31 && c.type != "provider"
        }
    }

    fun isForeign(pkg: String, cls: String): Boolean {
        if (FRAMEWORK_STARTUP.any { cls.startsWith(it) }) return false
        if (cls.startsWith("$pkg.")) return false
        val root = pkg.split('.').take(2).joinToString(".")
        return !(cls.startsWith("$root.") || cls == root)
    }
}
