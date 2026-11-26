package com.lam.sscanner.engine.nativelib

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class SoStringScannerTest {
    private fun scan(b: ByteArray, max: Long = Long.MAX_VALUE) = SoStringScanner.scan(ByteArrayInputStream(b), "lib/arm64-v8a/libx.so", max)

    @Test fun findsShellAcrossChunkBoundary() {
        val b = ByteArray(200_000)
        val s = "/system/bin/sh".toByteArray()
        System.arraycopy(s, 0, b, 65534, s.size)
        assertTrue(scan(b).signals.any { it.id == "native:shell" })
    }

    @Test fun suOnlyAsWholeString() {
        val withSu = ByteArray(100) + "su".toByteArray() + ByteArray(1) + "xxxxxxx".toByteArray()
        // "su" is shorter than the 6-char run minimum, so it is matched separately as an exact token
        assertTrue(scan(withSu).signals.any { it.id == "native:shell" })
        assertFalse(scan("result_success_value".toByteArray()).signals.any { it.id == "native:shell" })
    }

    @Test fun rawIpStringCollected() {
        val r = scan(ByteArray(10) + "http://185.12.33.4:8080/up".toByteArray() + ByteArray(10))
        assertTrue(r.strings.any { it.value == "http://185.12.33.4:8080/up" })
    }

    @Test fun truncatedWhenOverBudget() {
        assertTrue(scan(ByteArray(300_000), max = 100_000).truncated)
    }
}
