package com.lam.sscanner.platform

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.lam.sscanner.engine.identity.InstallSource
import com.lam.sscanner.engine.identity.OfficialRef
import com.lam.sscanner.engine.io.Hashing

data class InstalledApp(
    val packageName: String,
    val label: String,
    val versionName: String?,
    val versionCode: Long,
    val firstInstall: Long,
    val lastUpdate: Long,
    val installer: String?,
    val isSystem: Boolean,
    val hasLauncher: Boolean,
    val signerSha256: List<String>,
    val lineage: List<String>,
    val sourceDir: String?,
    val splitSourceDirs: List<String>,
    /** API 30+: the app that started the install (e.g. a browser, WhatsApp or a file manager). */
    val initiator: String? = null,
    /** The initiator is a preinstalled system app (Phone Clone, restore, the system installer). */
    val initiatorIsSystem: Boolean = false,
    /** Linux user id, needed to ask Android about the app's special access. */
    val uid: Int = -1,
    val requestedPermissions: Set<String> = emptySet(),
)

fun InstalledApp.installSource(labelOf: (String) -> String?): InstallSource =
    InstallSource(installer, initiator, (initiator ?: installer)?.let(labelOf), initiatorIsSystem)

/** This app as a genuine reference, if Play Store / HONOR App Market installed it and its key is known. */
fun InstalledApp.observedRef(brandId: String?, now: Long): OfficialRef? =
    if (!InstallSource(installer, initiator).fromReferenceStore || signerSha256.isEmpty()) null
    else OfficialRef(packageName, brandId, signerSha256.toSet(), lineage, label, versionCode, now, now)

/**
 * Sideloaded user apps signed with [sha256]. System apps share platform keys, and a store (Play, HONOR App Market)
 * ties each key to one developer account, so both are left out.
 */
fun appsSignedBy(apps: List<InstalledApp>, sha256: String): Set<String> =
    apps.filter { !it.isSystem && !InstallSource(it.installer, it.initiator).fromReferenceStore && sha256 in it.signerSha256 }
        .map { it.packageName }.toSet()

object InstallerLabels {
    private val KNOWN = mapOf(
        "com.android.vending" to "Play Store",
        "com.google.android.packageinstaller" to "Package installer (sideloaded)",
        "com.android.packageinstaller" to "Package installer (sideloaded)",
        "com.hihonor.appmarket" to "HONOR App Market",
        "com.huawei.appmarket" to "Huawei AppGallery",
        "com.sec.android.app.samsungapps" to "Galaxy Store",
        "org.fdroid.fdroid" to "F-Droid",
        "com.lam.sscanner" to "LaM-SScanner",
    )
    fun known(installer: String): String? = KNOWN[installer]
    fun label(installer: String?): String = when (installer) {
        null, "" -> "Installer unknown"
        else -> KNOWN[installer] ?: installer
    }
    fun isPlayStore(installer: String?) = installer == "com.android.vending"
}

/** Lists packages visible to this user/profile (QUERY_ALL_PACKAGES), including system apps and apps without icons. */
class PackageInventory(private val ctx: Context) {
    private val pm: PackageManager get() = ctx.packageManager

    fun list(): List<InstalledApp> {
        val packages: List<PackageInfo> = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(signingFlag().toLong()))
        } else {
            @Suppress("DEPRECATION") pm.getInstalledPackages(signingFlag())
        }
        return packages.mapNotNull { runCatching { toApp(it) }.getOrNull() }
    }

    fun get(packageName: String): InstalledApp? = runCatching {
        val info = if (Build.VERSION.SDK_INT >= 33) pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(signingFlag().toLong()))
        else @Suppress("DEPRECATION") pm.getPackageInfo(packageName, signingFlag())
        toApp(info)
    }.getOrNull()

    @Suppress("DEPRECATION")
    private fun signingFlag(): Int = PackageManager.GET_PERMISSIONS or
        if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES

    private fun toApp(p: PackageInfo): InstalledApp {
        val ai: ApplicationInfo? = p.applicationInfo
        val (signers, lineage) = signers(p)
        val (installer, initiator) = installSource(p.packageName)
        return InstalledApp(
            packageName = p.packageName,
            label = ai?.loadLabel(pm)?.toString() ?: p.packageName,
            versionName = p.versionName,
            versionCode = if (Build.VERSION.SDK_INT >= 28) p.longVersionCode else @Suppress("DEPRECATION") p.versionCode.toLong(),
            firstInstall = p.firstInstallTime,
            lastUpdate = p.lastUpdateTime,
            installer = installer,
            isSystem = ai != null && (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
            hasLauncher = pm.getLaunchIntentForPackage(p.packageName) != null,
            signerSha256 = signers,
            lineage = lineage,
            sourceDir = ai?.sourceDir,
            splitSourceDirs = ai?.splitSourceDirs?.toList().orEmpty(),
            initiator = initiator,
            initiatorIsSystem = initiator != null && isSystemApp(initiator),
            uid = ai?.uid ?: -1,
            requestedPermissions = p.requestedPermissions?.toSet().orEmpty(),
        )
    }

    private fun isSystemApp(pkg: String): Boolean = runCatching {
        val ai = if (Build.VERSION.SDK_INT >= 33) pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
        else @Suppress("DEPRECATION") pm.getApplicationInfo(pkg, 0)
        (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
    }.getOrDefault(false)

    /** A known store name, else the installed app's own label, else null. */
    fun labelOf(pkg: String): String? = InstallerLabels.known(pkg) ?: runCatching {
        val ai = if (Build.VERSION.SDK_INT >= 33) pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
        else @Suppress("DEPRECATION") pm.getApplicationInfo(pkg, 0)
        pm.getApplicationLabel(ai).toString()
    }.getOrNull()

    /** Installer of record and (API 30+) the initiating app. */
    private fun installSource(pkg: String): Pair<String?, String?> = runCatching {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).let { it.installingPackageName to it.initiatingPackageName }
        else @Suppress("DEPRECATION") (pm.getInstallerPackageName(pkg) to null)
    }.getOrDefault(null to null)

    @Suppress("DEPRECATION")
    private fun signers(p: PackageInfo): Pair<List<String>, List<String>> {
        if (Build.VERSION.SDK_INT >= 28) {
            val si = p.signingInfo ?: return emptyList<String>() to emptyList()
            return if (si.hasMultipleSigners()) {
                si.apkContentsSigners.map { Hashing.sha256Hex(it.toByteArray()) } to emptyList()
            } else {
                val history = si.signingCertificateHistory?.map { Hashing.sha256Hex(it.toByteArray()) }.orEmpty()
                listOfNotNull(history.lastOrNull()) to history
            }
        }
        return p.signatures?.map { Hashing.sha256Hex(it.toByteArray()) }.orEmpty() to emptyList()
    }
}
