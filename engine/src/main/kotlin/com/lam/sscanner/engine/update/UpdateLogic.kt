package com.lam.sscanner.engine.update

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

data class ReleaseAsset(val name: String, val url: String, val size: Long)

data class ReleaseInfo(
    val tag: String,
    val version: String,
    val notes: String,
    val pageUrl: String,
    val apk: ReleaseAsset?,
    val checksums: ReleaseAsset?,
)

/**
 * Pure logic for LaM-SScanner's own app updates: reading GitHub's release list, comparing versions and
 * reading the release's SHA-256 list. No networking here: the app fetches the text and passes it in.
 */
object UpdateLogic {
    const val REPO = "jyhklam/LaM-SScanner"
    const val CHECKSUMS = "SHA256SUMS.txt"
    const val RELEASES_API = "https://api.github.com/repos/$REPO/releases?per_page=10"
    private const val DOWNLOAD_PREFIX = "https://github.com/$REPO/releases/download/"
    private const val MAX_NOTES = 4000

    private val json = Json { ignoreUnknownKeys = true }
    private val sha256 = Regex("[0-9a-fA-F]{64}")

    /** The newest release that is published (not a draft or pre-release) and has a version tag like v1.05. */
    fun latestRelease(releasesJson: String): ReleaseInfo? {
        val list = json.parseToJsonElement(releasesJson) as? JsonArray ?: return null
        for (el in list) {
            val r = el as? JsonObject ?: continue
            if (r.bool("draft") || r.bool("prerelease")) continue
            val tag = r.str("tag_name") ?: continue
            val version = tag.removePrefix("v")
            if (parse(version) == null) continue
            val assets = (r["assets"] as? JsonArray).orEmpty().mapNotNull { a ->
                val o = a as? JsonObject ?: return@mapNotNull null
                val url = o.str("browser_download_url") ?: return@mapNotNull null
                if (!isTrustedDownload(url)) return@mapNotNull null
                ReleaseAsset(o.str("name").orEmpty(), url, o["size"]?.jsonPrimitive?.longOrNull ?: 0L)
            }
            return ReleaseInfo(
                tag = tag,
                version = version,
                notes = r.str("body").orEmpty().take(MAX_NOTES),
                pageUrl = r.str("html_url").orEmpty(),
                apk = assets.firstOrNull { it.name.endsWith(".apk", ignoreCase = true) },
                checksums = assets.firstOrNull { it.name == CHECKSUMS },
            )
        }
        return null
    }

    fun isNewer(release: ReleaseInfo, currentVersion: String): Boolean = compareVersions(release.version, currentVersion) > 0

    /** Only this repository's own release downloads, over HTTPS. */
    fun isTrustedDownload(url: String): Boolean = url.startsWith(DOWNLOAD_PREFIX, ignoreCase = true) &&
        url.startsWith("https://github.com/")

    /** The SHA-256 the checksum file lists for [fileName] (sha256sum format), or null. */
    fun checksumFor(checksumsText: String, fileName: String): String? = checksumsText.lines()
        .map { it.trim().split(Regex("\\s+")) }
        .firstOrNull { it.size == 2 && it[1].removePrefix("*") == fileName }
        ?.get(0)?.takeIf { sha256.matches(it) }?.lowercase()

    /** Numbers of a version like "1.05" or "1.05-dev"; null if it is not a version. */
    fun parse(version: String): List<Int>? {
        val parts = version.substringBefore('-').split('.')
        if (parts.size !in 1..4) return null
        return parts.map { p -> p.toIntOrNull()?.takeIf { it >= 0 } ?: return null }
    }

    /** Numeric comparison; a "-dev" build sorts before the same plain version. Unreadable versions sort lowest. */
    fun compareVersions(a: String, b: String): Int {
        val pa = parse(a) ?: return -1
        val pb = parse(b) ?: return 1
        for (i in 0 until maxOf(pa.size, pb.size)) {
            val c = pa.getOrElse(i) { 0 }.compareTo(pb.getOrElse(i) { 0 })
            if (c != 0) return c
        }
        val sa = a.contains('-')
        val sb = b.contains('-')
        return if (sa == sb) 0 else if (sa) -1 else 1
    }

    private fun JsonObject.str(key: String): String? = this[key]?.let { runCatching { it.jsonPrimitive.contentOrNull }.getOrNull() }
    private fun JsonObject.bool(key: String): Boolean = this[key]?.let { runCatching { it.jsonPrimitive.booleanOrNull }.getOrNull() } ?: false
}
