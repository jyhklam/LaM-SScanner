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
        assertTrue("asset:high_entropy" in ids("assets/аbc/blob", r))
    }

    @Test fun smallRandomNotFlagged() {
        assertFalse("asset:high_entropy" in ids("assets/k", random(1000)))
    }

    @Test fun hermesDetectedByName() {
        assertTrue("asset:hermes" in ids("assets/index.android.bundle", "var x=1".toByteArray()))
    }

    @Test fun nonAssetPathIgnored() {
        assertTrue(ids("lib/arm64-v8a/x.so", "dex\n035\u0000".toByteArray()).isEmpty())
    }

    private fun random(n: Int) = ByteArray(n).also { SecureRandom().nextBytes(it) }

    @Test fun encryptedLookingBlobIsHighEntropyNotHiddenApp() {
        val s = ids("assets/data.bin", random(8192))
        assertTrue("asset:high_entropy" in s)
        assertFalse("asset:hidden_payload" in s)
    }

    @Test fun knownCompressedFormatsAreNotEncrypted() {
        val formats = mapOf(
            "assets/dexopt/baseline.prof" to "pro\u0000010\u0000".toByteArray(),
            "assets/dexopt/baseline.profm" to "prm\u0000002\u0000".toByteArray(),
            "assets/Model/seg.tflite" to byteArrayOf(0x1c, 0, 0, 0) + "TFL3".toByteArray(),
            "assets/pack.data" to byteArrayOf(0x28, 0xb5.toByte(), 0x2f, 0xfd.toByte()),
            "assets/x.dat" to byteArrayOf(0xfd.toByte(), 0x37, 0x7a, 0x58, 0x5a, 0),
            "assets/y.dat" to byteArrayOf(0x1f, 0x8b.toByte(), 8),
            "assets/z.dat" to byteArrayOf(0x04, 0x22, 0x4d, 0x18),
            "assets/b.dat" to "BZh9".toByteArray(),
            "assets/m.onnx" to ByteArray(0),
        )
        for ((name, magic) in formats) {
            val s = ids(name, magic + random(8192))
            assertFalse(name, "asset:high_entropy" in s || "asset:hidden_payload" in s)
        }
    }

    @Test fun profileNameWithoutProfileMagicStillChecked() {
        // a payload merely named like an Android Studio profile is still checked
        assertTrue("asset:high_entropy" in ids("assets/dexopt/baseline.prof", random(8192)))
    }
}
