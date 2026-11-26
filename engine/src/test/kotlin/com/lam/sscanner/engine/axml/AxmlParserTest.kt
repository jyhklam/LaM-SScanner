package com.lam.sscanner.engine.axml

import com.lam.sscanner.engine.testkit.AxmlBuilder
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.el
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.launcher
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.manifest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AxmlParserTest {
    private fun model(b: ByteArray): ManifestModel {
        val r = AxmlParser.parse(b)
        assertTrue(r.toString(), r is AxmlResult.Ok)
        return ManifestReader.read((r as AxmlResult.Ok).root)
    }

    @Test fun parsesPackageAndPermissions() {
        val m = model(manifest("com.example.app", perms = listOf("android.permission.INTERNET", "android.permission.READ_SMS")))
        assertEquals("com.example.app", m.packageName)
        assertEquals(3L, m.versionCode); assertEquals("1.0", m.versionName)
        assertEquals(26, m.minSdk); assertEquals(34, m.targetSdk)
        assertEquals(setOf("android.permission.INTERNET", "android.permission.READ_SMS"), m.usesPermissions)
    }

    @Test fun resolvesRelativeComponentNames() {
        val m = model(manifest("com.ex", appAttrs = listOf("name" to ".App"),
            components = listOf(el("service", "name" to "Svc"), el("receiver", "name" to "org.other.R"))))
        assertEquals("com.ex.App", m.applicationClass)
        assertEquals(listOf("com.ex.Svc", "org.other.R"), m.components.map { it.name })
    }

    @Test fun exportedDefaultsWithIntentFilter() {
        val m = model(manifest("com.ex", components = listOf(el("receiver", "name" to ".R", children = listOf(
            el("intent-filter", children = listOf(el("action", "name" to "android.intent.action.BOOT_COMPLETED"))))))))
        val c = m.components.single()
        assertNull(c.exported); assertTrue(c.hasIntentFilter)
        assertEquals(setOf("android.intent.action.BOOT_COMPLETED"), c.actions)
    }

    @Test fun launcherDetected() {
        val m = model(manifest("com.ex", components = listOf(launcher(".Main"), el("activity", "name" to ".Other"))))
        assertEquals(listOf("com.ex.Main"), m.launcherActivities.map { it.name })
    }

    @Test fun flagsParsed() {
        val m = model(manifest("com.ex", appAttrs = listOf("debuggable" to true, "allowBackup" to false, "usesCleartextTraffic" to true)))
        assertTrue(m.debuggable); assertEquals(false, m.allowBackup); assertEquals(true, m.usesCleartext)
    }

    @Test fun stringIndexOutOfPoolIsTamper() {
        val b = AxmlBuilder().apply { corruptStringIndex = true }.build(el("manifest", "package" to "x", children = listOf(el("uses-permission", "name" to "p"))))
        assertTrue(AxmlParser.parse(b) is AxmlResult.Tamper)
    }

    @Test fun chunkOverrunIsTamper() {
        val b = AxmlBuilder().apply { overrunChunk = true }.build(el("manifest", "package" to "x"))
        assertTrue(AxmlParser.parse(b).toString(), AxmlParser.parse(b) is AxmlResult.Tamper)
    }

    @Test fun deepNestingIsIncomplete() {
        var e = el("leaf")
        repeat(70) { e = AxmlBuilder.El("n", children = listOf(e)) }
        val b = AxmlBuilder().build(el("manifest", "package" to "x", children = listOf(e)))
        assertTrue(AxmlParser.parse(b) is AxmlResult.Incomplete)
    }

    @Test fun obfuscatedAttrNameResolvedByResourceId() {
        // attribute name string is junk, but its resource id says android:name — Android trusts the id
        val b = AxmlBuilder().build(AxmlBuilder.El("manifest", listOf(AxmlBuilder.Attr("package", "com.ob")), listOf(
            AxmlBuilder.El("uses-permission", listOf(AxmlBuilder.Attr("zz​", "android.permission.CAMERA", resId = 0x01010003))))))
        val m = model(b)
        assertEquals(setOf("android.permission.CAMERA"), m.usesPermissions)
    }

    @Test fun notBinaryXmlIsIncomplete() {
        assertTrue(AxmlParser.parse("<manifest/>".toByteArray()) is AxmlResult.Incomplete)
    }
}
