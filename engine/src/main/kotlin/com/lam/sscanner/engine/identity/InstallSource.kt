package com.lam.sscanner.engine.identity

import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

enum class InstallerKind { STORE, BROWSER, FILE_MANAGER, SYSTEM_INSTALLER, MESSAGING, OTHER_APP, UNKNOWN }

/**
 * Who put an installed app on the phone: the installer of record and (API 30+) the app that started the install.
 * [initiatorIsSystem]: the initiator is a preinstalled system app (e.g. HONOR Phone Clone, a restore), never "another app".
 */
data class InstallSource(val installer: String?, val initiator: String?, val initiatorLabel: String? = null, val initiatorIsSystem: Boolean = false) {
    val kind: InstallerKind get() = InstallerKinds.classify(initiator ?: installer).let {
        if (it == InstallerKind.OTHER_APP && initiator != null && initiatorIsSystem) InstallerKind.SYSTEM_INSTALLER else it
    }

    /**
     * Installed by Play Store or HONOR App Market: this install defines the genuine app. The initiator must be the
     * store too (when Android reports one), because `adb install -i com.android.vending` or a dropper can fake the installer.
     */
    val fromReferenceStore: Boolean get() = installer != null && installer in InstallerKinds.referenceStores &&
        (initiator == null || initiator in InstallerKinds.referenceStores)

    fun signals(): List<Signal> =
        if (kind == InstallerKind.OTHER_APP) listOf(Signal("install:by_other_app", Origin.MANIFEST, "installed by ${initiatorLabel ?: initiator ?: installer}"))
        else emptyList()
}

object InstallerKinds {
    private val table: Map<String, InstallerKind>
    val referenceStores: Set<String>

    init {
        val o = Json.parseToJsonElement(InstallerKinds::class.java.getResourceAsStream("/identity/installers.json")!!
            .use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject
        fun list(k: String) = o[k]!!.jsonArray.map { it.jsonPrimitive.content }
        val t = LinkedHashMap<String, InstallerKind>()
        // later lists don't override earlier ones: a store is a store even if it also appears elsewhere
        for ((k, kind) in listOf("store" to InstallerKind.STORE, "systemInstaller" to InstallerKind.SYSTEM_INSTALLER,
            "browser" to InstallerKind.BROWSER, "fileManager" to InstallerKind.FILE_MANAGER, "messaging" to InstallerKind.MESSAGING)) {
            for (p in list(k)) t.getOrPut(p) { kind }
        }
        table = t
        referenceStores = list("referenceStores").toSet()
    }

    fun classify(pkg: String?): InstallerKind = if (pkg.isNullOrBlank()) InstallerKind.UNKNOWN else table[pkg] ?: InstallerKind.OTHER_APP
}
