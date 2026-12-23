package com.lam.sscanner.engine.axml

data class Component(
    val type: String,
    val name: String,
    val exported: Boolean?,
    val permission: String?,
    val actions: Set<String>,
    val categories: Set<String>,
    val hasIntentFilter: Boolean,
    val targetActivity: String?,
)

data class ManifestModel(
    val packageName: String,
    val versionCode: Long?,
    val versionName: String?,
    val minSdk: Int?,
    val targetSdk: Int?,
    val usesPermissions: Set<String>,
    val applicationClass: String?,
    val debuggable: Boolean,
    val allowBackup: Boolean?,
    val usesCleartext: Boolean?,
    val components: List<Component>,
    val metaData: Map<String, String>,
    /** Raw application@label: literal text, or a reference like "@0x7f0b0021". */
    val label: String? = null,
) {
    val launcherActivities: List<Component>
        get() = components.filter {
            (it.type == "activity" || it.type == "activity-alias") &&
                "android.intent.action.MAIN" in it.actions && "android.intent.category.LAUNCHER" in it.categories
        }
}

object ManifestReader {
    private val COMPONENTS = setOf("activity", "activity-alias", "service", "receiver", "provider")

    fun read(root: XmlElement): ManifestModel {
        val pkg = root.attrs["package"] ?: ""
        val sdk = root.child("uses-sdk")
        val app = root.child("application")
        val perms = root.children.filter { it.name == "uses-permission" || it.name == "uses-permission-sdk-23" }
            .mapNotNull { it.attrs["name"] }.toSet()
        val components = app?.children.orEmpty().filter { it.name in COMPONENTS }.map { c ->
            val filters = c.all("intent-filter")
            Component(
                type = c.name,
                name = qualify(pkg, c.attrs["name"] ?: ""),
                exported = c.attrs["exported"]?.toBooleanStrictOrNull(),
                permission = c.attrs["permission"],
                actions = filters.flatMap { f -> f.all("action").mapNotNull { it.attrs["name"] } }.toSet(),
                categories = filters.flatMap { f -> f.all("category").mapNotNull { it.attrs["name"] } }.toSet(),
                hasIntentFilter = filters.isNotEmpty(),
                targetActivity = c.attrs["targetActivity"]?.let { qualify(pkg, it) },
            )
        }
        val meta = app?.all("meta-data").orEmpty()
            .mapNotNull { m -> m.attrs["name"]?.let { it to (m.attrs["value"] ?: m.attrs["resource"] ?: "") } }.toMap()
        return ManifestModel(
            packageName = pkg,
            versionCode = root.attrs["versionCode"]?.toLongOrNull(),
            versionName = root.attrs["versionName"],
            minSdk = sdk?.attrs?.get("minSdkVersion")?.toIntOrNull(),
            targetSdk = sdk?.attrs?.get("targetSdkVersion")?.toIntOrNull(),
            usesPermissions = perms,
            applicationClass = app?.attrs?.get("name")?.let { qualify(pkg, it) },
            debuggable = app?.attrs?.get("debuggable") == "true",
            allowBackup = app?.attrs?.get("allowBackup")?.toBooleanStrictOrNull(),
            usesCleartext = app?.attrs?.get("usesCleartextTraffic")?.toBooleanStrictOrNull(),
            components = components,
            metaData = meta,
            label = app?.attrs?.get("label")?.takeIf { it.isNotBlank() },
        )
    }

    fun qualify(pkg: String, n: String): String = when {
        n.startsWith(".") -> pkg + n
        '.' !in n && n.isNotEmpty() -> "$pkg.$n"
        else -> n
    }
}
