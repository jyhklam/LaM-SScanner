package com.lam.sscanner.engine.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateLogicTest {
    private val base = "https://github.com/jyhklam/LaM-SScanner/releases/download"

    private fun release(tag: String, draft: Boolean = false, pre: Boolean = false, assets: String = defaultAssets(tag)) = """
        {"tag_name":"$tag","name":"LaM-SScanner $tag","draft":$draft,"prerelease":$pre,
         "html_url":"https://github.com/jyhklam/LaM-SScanner/releases/tag/$tag","body":"notes for $tag",
         "assets":[$assets]}
    """.trimIndent()

    private fun defaultAssets(tag: String) = """
        {"name":"LaM-SScanner-$tag.apk","size":1234,"browser_download_url":"$base/$tag/LaM-SScanner-$tag.apk"},
        {"name":"SHA256SUMS.txt","size":90,"browser_download_url":"$base/$tag/SHA256SUMS.txt"}
    """.trimIndent()

    @Test fun picksNewestPublishedRelease() {
        val json = "[${release("v1.07", draft = true)},${release("v1.06", pre = true)},${release("v1.05")},${release("v1.04")}]"
        val r = UpdateLogic.latestRelease(json)!!
        assertEquals("v1.05", r.tag)
        assertEquals("1.05", r.version)
        assertEquals("LaM-SScanner-v1.05.apk", r.apk!!.name)
        assertEquals(1234L, r.apk!!.size)
        assertEquals("$base/v1.05/SHA256SUMS.txt", r.checksums!!.url)
        assertEquals("notes for v1.05", r.notes)
    }

    @Test fun skipsTagsThatAreNotVersions() {
        val json = "[${release("nightly")},${release("v1.03")}]"
        assertEquals("v1.03", UpdateLogic.latestRelease(json)!!.tag)
    }

    @Test fun emptyListMeansNoRelease() {
        assertNull(UpdateLogic.latestRelease("[]"))
    }

    @Test fun releaseWithoutApkOrChecksums() {
        val r = UpdateLogic.latestRelease("[${release("v1.02", assets = "")}]")!!
        assertNull(r.apk)
        assertNull(r.checksums)
    }

    @Test fun ignoresApkAssetsFromOtherLocations() {
        val assets = """{"name":"LaM-SScanner-v1.02.apk","size":5,"browser_download_url":"https://evil.example/LaM-SScanner-v1.02.apk"}"""
        assertNull(UpdateLogic.latestRelease("[${release("v1.02", assets = assets)}]")!!.apk)
    }

    @Test fun versionComparison() {
        assertTrue(UpdateLogic.compareVersions("1.05", "1.04") > 0)
        assertTrue(UpdateLogic.compareVersions("1.10", "1.09") > 0)
        assertTrue(UpdateLogic.compareVersions("2.00", "1.99") > 0)
        assertEquals(0, UpdateLogic.compareVersions("1.04", "1.04"))
        // a "-dev" test build counts as older than the same plain version
        assertTrue(UpdateLogic.compareVersions("1.04", "1.04-dev") > 0)
        assertTrue(UpdateLogic.compareVersions("1.05", "1.04-dev") > 0)
        assertTrue(UpdateLogic.compareVersions("garbage", "1.00") < 0)
    }

    @Test fun isNewer() {
        val r = UpdateLogic.latestRelease("[${release("v1.05")}]")!!
        assertTrue(UpdateLogic.isNewer(r, "1.04"))
        assertFalse(UpdateLogic.isNewer(r, "1.05"))
        assertFalse(UpdateLogic.isNewer(r, "1.06"))
    }

    @Test fun checksumLookup() {
        val h = "a".repeat(64)
        val text = "${"b".repeat(64)}  other.apk\n$h  LaM-SScanner-v1.05.apk\n"
        assertEquals(h, UpdateLogic.checksumFor(text, "LaM-SScanner-v1.05.apk"))
        assertEquals(h, UpdateLogic.checksumFor("$h *LaM-SScanner-v1.05.apk", "LaM-SScanner-v1.05.apk"))
        assertNull(UpdateLogic.checksumFor(text, "missing.apk"))
        assertNull(UpdateLogic.checksumFor("not-a-hash  LaM-SScanner-v1.05.apk", "LaM-SScanner-v1.05.apk"))
    }

    @Test fun downloadLocationMustBeThisRepository() {
        assertTrue(UpdateLogic.isTrustedDownload("$base/v1.05/x.apk"))
        assertTrue(UpdateLogic.isTrustedDownload("https://github.com/jyhklam/lam-sscanner/releases/download/v1.05/x.apk"))
        assertFalse(UpdateLogic.isTrustedDownload("http://github.com/jyhklam/LaM-SScanner/releases/download/v1.05/x.apk"))
        assertFalse(UpdateLogic.isTrustedDownload("https://github.com/someone/LaM-SScanner/releases/download/v1.05/x.apk"))
        assertFalse(UpdateLogic.isTrustedDownload("https://github.com.evil.example/jyhklam/LaM-SScanner/releases/download/x.apk"))
    }
}
