package com.lam.sscanner.engine.assets

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class AssetScannerTest {
    private fun ids(name: String, head: ByteArray) = AssetScanner.inspect(name, head).map { it.id }

    @Test fun dexMagicInAssetFlagged() {
        assertTrue("asset:hidden_payload" in ids("assets/data/config.bin", "dex\n035\u0000".toByteArray() + ByteArray(100)))
    }

    @Test fun apkInsideRawFlagged() {
        val zipHead = byteArrayOf(0x50, 0x4b, 3, 4) + ByteArray(26) + "AndroidManifest.xml".toByteArray()
        assertTrue("asset:hidden_payload" in ids("res/raw/update.dat", zipHead))
    }

    @Test fun pngNotEntropyFlagged() {
        val png = byteArrayOf(0x89.toByte(), 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a) + random(8192)
        assertFalse("asset:hidden_payload" in ids("assets/logo.png", png))
    }

    @Test fun randomBlobEntropyFlagged() {
        val r = random(8192)
        assertTrue(AssetScanner.entropy(r) > 7.9)
        assertTrue("asset:hidden_payload" in ids("assets/аbc/blob", r))
    }

    @Test fun smallRandomNotFlagged() {
        assertFalse("asset:hidden_payload" in ids("assets/k", random(1000)))
    }

    @Test fun hermesDetectedByName() {
        assertTrue("asset:hermes" in ids("assets/index.android.bundle", "var x=1".toByteArray()))
    }

    @Test fun nonAssetPathIgnored() {
        assertTrue(ids("lib/arm64-v8a/x.so", "dex\n035\u0000".toByteArray()).isEmpty())
    }

    private fun random(n: Int) = ByteArray(n).also { SecureRandom().nextBytes(it) }
}
