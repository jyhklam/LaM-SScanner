package com.lam.sscanner.engine

import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.report.CheckState
import com.lam.sscanner.engine.testkit.ArscBuilder
import com.lam.sscanner.engine.testkit.AxmlBuilder
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.launcher
import com.lam.sscanner.engine.testkit.FakeDexReader
import com.lam.sscanner.engine.testkit.FakeVerifier
import com.lam.sscanner.engine.testkit.ZipBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScannerIdentityTest {
    private val read: (String) -> String = { javaClass.classLoader.getResource(it)!!.readText() }
    private fun scanner() = EngineFactory.fromAssets(read, FakeDexReader(), FakeVerifier())
    private fun apk(manifest: ByteArray) = ZipBuilder().add("AndroidManifest.xml", manifest).add("classes.dex", "DEX1".toByteArray()).build()

    private fun labelledApk(withArsc: Boolean) = ZipBuilder()
        .add("AndroidManifest.xml", AxmlBuilder.manifest("com.example.app", appAttrs = listOf("label" to AxmlBuilder.Ref(0x7f0b0001)), components = listOf(launcher(".Main"))))
        .add("classes.dex", "DEX1".toByteArray())
        .apply { if (withArsc) add("resources.arsc", ArscBuilder().string(0x7f0b0001, "Maybank2u").build()) }
        .build()

    @Test fun apkLabelResolvedFromArsc() {
        val r = scanner().scanApkOrBundle("x.apk", "test", ByteArraySource(labelledApk(true)))
        assertEquals("Maybank2u", r.appLabel)
        assertTrue(r.coverage.notCompleted.toString(), r.coverage.complete)
    }

    @Test fun literalLabelUsedAsIs() {
        val apk = apk(AxmlBuilder.manifest("com.example.app", appAttrs = listOf("label" to "CIMB OCTO"), components = listOf(launcher(".Main"))))
        assertEquals("CIMB OCTO", scanner().scanApkOrBundle("x.apk", "test", ByteArraySource(apk)).appLabel)
    }

    @Test fun missingArscMarksLabelPartialWithoutScore() {
        val with = scanner().scanApkOrBundle("x.apk", "test", ByteArraySource(labelledApk(true)))
        val without = scanner().scanApkOrBundle("x.apk", "test", ByteArraySource(labelledApk(false)))
        assertEquals(null, without.appLabel)
        assertEquals(CheckState.PARTIAL, without.coverage.checks.first { it.id == "identity.label" }.state)
        assertEquals(with.score.score, without.score.score)
    }
}
