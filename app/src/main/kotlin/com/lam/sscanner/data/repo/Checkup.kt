package com.lam.sscanner.data.repo

import com.lam.sscanner.data.db.BaselineEntity
import com.lam.sscanner.engine.identity.InstallSource
import com.lam.sscanner.engine.identity.InstallerKind
import com.lam.sscanner.engine.identity.InstallerKinds
import com.lam.sscanner.platform.InstalledApp
import com.lam.sscanner.platform.InstallerLabels
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * One special power as Android reports it. [granted] is null when Android doesn't say who has it; then [asks] (the
 * apps that request it) is shown instead.
 */
data class Power(val granted: Set<String>?, val asks: Set<String>)

data class AccessSnapshot(
    val accessibility: Power,
    val deviceAdmin: Power,
    val notifications: Power,
    val defaultSms: String?,
    val overlay: Power,
    val installOthers: Power,
)

enum class CheckKind { ACCESSIBILITY, DEVICE_ADMIN, NOTIFICATIONS, SMS, OVERLAY, INSTALL_OTHERS, CHANGED, RECENT, OUTSIDE_STORE, NO_ICON }

/** [warn]: the app didn't come from a store and isn't part of the phone's system, so it deserves a closer look. */
data class CheckEntry(val packageName: String, val label: String, val detail: String, val warn: Boolean)

/** [known] is false when the list shows apps that ask for the power, not apps that have it. */
data class CheckSection(val kind: CheckKind, val title: String, val why: String, val entries: List<CheckEntry>, val known: Boolean = true)

/** The phone checkup: which apps hold the powers scammers want, and which apps are new, hidden or changed. */
object Checkup {
    private const val RECENT_DAYS = 30

    /** Requested permissions worth remembering in the baseline, with the words shown when one is new. */
    private val SENSITIVE = linkedMapOf(
        "android.permission.READ_SMS" to "SMS", "android.permission.RECEIVE_SMS" to "SMS", "android.permission.SEND_SMS" to "SMS",
        "android.permission.READ_CALL_LOG" to "call log", "android.permission.READ_CONTACTS" to "contacts",
        "android.permission.RECORD_AUDIO" to "microphone", "android.permission.CAMERA" to "camera",
        "android.permission.ACCESS_FINE_LOCATION" to "location", "android.permission.ACCESS_BACKGROUND_LOCATION" to "location",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "installing apps", "android.permission.SYSTEM_ALERT_WINDOW" to "drawing over apps",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "all your files", "android.permission.READ_PHONE_STATE" to "phone details",
    )

    /** The sensitive permissions of [requested], sorted, comma-separated: stored in the baseline. */
    fun sensitive(requested: Set<String>): String = requested.filter { it in SENSITIVE }.sorted().joinToString(",")

    fun build(apps: List<InstalledApp>, access: AccessSnapshot, baseline: List<BaselineEntity>, now: Long, self: String): List<CheckSection> {
        val byPkg = apps.associateBy { it.packageName }
        val user = apps.filter { !it.isSystem && it.packageName != self }
        val phoneSince = apps.firstOrNull { it.packageName == "android" }?.firstInstall
        fun needsLook(a: InstalledApp) = needsLookAt(a, phoneSince)
        fun origin(a: InstalledApp) = originAt(a, phoneSince)
        fun entry(pkg: String, detail: String? = null): CheckEntry {
            val a = byPkg[pkg]
            return CheckEntry(pkg, a?.label ?: pkg, detail ?: a?.let { origin(it) } ?: "Not visible to LaM-SScanner", a != null && needsLook(a))
        }
        fun list(pkgs: Collection<String>, userOnly: Boolean = false) = pkgs.asSequence()
            .filter { it != self && (!userOnly || byPkg[it]?.isSystem != true) }
            .map { entry(it) }.sortedWith(compareBy({ !it.warn }, { it.label.lowercase() })).toList()
        fun power(kind: CheckKind, p: Power, has: String, asks: String, why: String, userOnly: Boolean = false) =
            if (p.granted != null) CheckSection(kind, has, why, list(p.granted, userOnly))
            else CheckSection(kind, asks, "$why Android doesn't tell other apps who has this turned on, so this lists the apps that ask for it.",
                list(p.asks, userOnly), known = false)

        return listOf(
            power(CheckKind.ACCESSIBILITY, access.accessibility, "Can read your screen and tap for you (Accessibility)",
                "Asks to read your screen and tap for you (Accessibility)",
                "Banking scams use this to see your passwords and approve payments. Turn it off for any app you don't recognise: Settings → Accessibility."),
            power(CheckKind.DEVICE_ADMIN, access.deviceAdmin, "Hard to uninstall (Device admin)", "Asks to be hard to uninstall (Device admin)",
                "A device admin can lock the phone or block its own removal. Remove apps you don't know from Settings → Security → Device admin apps."),
            power(CheckKind.NOTIFICATIONS, access.notifications, "Can read your notifications, including OTP codes",
                "Asks to read your notifications, including OTP codes",
                "It sees every message that appears in your notifications, including bank codes."),
            CheckSection(CheckKind.SMS, "Handles your SMS (default SMS app)", "This app receives every SMS, including bank codes.",
                list(listOfNotNull(access.defaultSms))),
            power(CheckKind.OVERLAY, access.overlay, "Can draw over other apps", "Asks to draw over other apps",
                "Fake login screens are drawn on top of real banking apps this way.", userOnly = true),
            power(CheckKind.INSTALL_OTHERS, access.installOthers, "Can install other apps", "Asks to install other apps",
                "Droppers use this to install the real malware after you open them.", userOnly = true),
            changes(apps, baseline, ::entry, self),
            CheckSection(CheckKind.RECENT, "Installed in the last $RECENT_DAYS days", "Check that you installed each of these yourself.",
                list(user.filter { now - it.firstInstall <= RECENT_DAYS * 86_400_000L }.sortedByDescending { it.firstInstall }.map { it.packageName })),
            CheckSection(CheckKind.OUTSIDE_STORE, "Installed from outside a store",
                "Not from Play Store or HONOR App Market. Fine if you chose it; scan the ones you don't recognise.",
                list(user.filter { needsLook(it) }.map { it.packageName })),
            CheckSection(CheckKind.NO_ICON, "No icon in your app drawer",
                "Normal for some helper apps; hidden scam apps also remove their icon.",
                list(user.filter { !it.hasLauncher }.map { it.packageName })),
        )
    }

    /**
     * Sideloaded or unknown origin. Not: system apps, store installs, Phone Clone or backup restores (a system app
     * installed them), and apps that came with the phone (no installer, installed when the phone was first set up).
     */
    private fun needsLookAt(a: InstalledApp, phoneSince: Long?): Boolean {
        if (a.isSystem || cameWithPhone(a, phoneSince)) return false
        if (InstallSource(a.installer, a.initiator).fromReferenceStore) return false
        // Restored by Phone Clone or a backup: a preinstalled app that isn't a browser, file manager, chat app or
        // Android's own package installer started the install. Sideloads through those still count.
        val restored = a.initiator != null && a.initiatorIsSystem && InstallerKinds.classify(a.initiator) == InstallerKind.OTHER_APP
        return !restored
    }

    private fun cameWithPhone(a: InstalledApp, phoneSince: Long?) =
        a.installer == null && phoneSince != null && kotlin.math.abs(a.firstInstall - phoneSince) <= 86_400_000L

    private fun originAt(a: InstalledApp, phoneSince: Long?) =
        (if (cameWithPhone(a, phoneSince)) "Came with the phone" else InstallerLabels.label(a.installer)) +
            " · installed ${day(a.firstInstall)}" + if (a.isSystem) " · system app" else ""

    private fun day(t: Long) = SimpleDateFormat("d MMM yyyy", Locale.getDefault()).format(Date(t))

    private fun changes(apps: List<InstalledApp>, baseline: List<BaselineEntity>, entry: (String, String?) -> CheckEntry, self: String): CheckSection {
        val title = "Changed since your saved baseline"
        if (baseline.isEmpty()) return CheckSection(CheckKind.CHANGED, title,
            "Tap \"Save review baseline\" on the Installed tab once. Next time, this shows new apps, new signing keys and new access.", emptyList())
        val saved = baseline.associateBy { it.packageName }
        val fresh = newSinceBaseline(apps, baseline)
        val out = mutableListOf<CheckEntry>()
        for (a in apps) {
            if (a.packageName == self) continue
            if (a.packageName in fresh) {
                if (!a.isSystem) out += entry(a.packageName, "New app since your baseline · ${InstallerLabels.label(a.installer)}")
                continue
            }
            val b = saved[a.packageName] ?: continue
            val oldKeys = b.signerSha256.split(',').filter { it.isNotEmpty() }.toSet()
            if (oldKeys.isNotEmpty() && a.signerSha256.isNotEmpty() && oldKeys != a.signerSha256.toSet())
                out += entry(a.packageName, "Its signing key changed since your baseline. Unless the developer announced a new key, this can be a fake update.")
                    .copy(warn = true)
            if (b.installer != null && a.installer != null && b.installer != a.installer)
                out += entry(a.packageName, "Now installed by ${InstallerLabels.label(a.installer)}, was ${InstallerLabels.label(b.installer)}")
            val oldPerms = b.permissions ?: continue // saved before v1.10: not recorded
            val was = oldPerms.split(',').filter { it.isNotEmpty() }.mapNotNull { SENSITIVE[it] }.toSet()
            val added = a.requestedPermissions.mapNotNull { SENSITIVE[it] }.filter { it !in was }.distinct().sorted()
            if (added.isNotEmpty()) out += entry(a.packageName, "New access: ${added.joinToString(", ")}")
        }
        return CheckSection(CheckKind.CHANGED, title, "What is different from the list you saved.",
            out.sortedWith(compareBy({ !it.warn }, { it.label.lowercase() })))
    }
}
