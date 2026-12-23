package com.lam.sscanner.engine.nativelib

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class SoStringScannerTest {
    private fun scan(b: ByteArray, max: Long = Long.MAX_VALUE) = SoStringScanner.scan(ByteArrayInputStream(b), "lib/arm64-v8a/libx.so", max)

    @Test fun findsShellAcrossChunkBoundary() {
        val b = ByteArray(200_000)
        val s = "/system/xbin/su".toByteArray()
        System.arraycopy(s, 0, b, 65534, s.size)
        assertTrue(scan(b).signals.any { it.id == "native:shell" })
    }

    @Test fun bareSuOrAdbIsNotACommand() {
        // v1.07 flagged the two letters "su" found by chance in big libraries (ONNX, Qt, Chromium)
        for (t in listOf("su", "adb", "/system/bin/sh")) {
            assertFalse(t, scan(ByteArray(100) + t.toByteArray() + ByteArray(1)).signals.any { it.id == "native:shell" })
        }
        assertFalse(scan("result_success_value".toByteArray()).signals.any { it.id == "native:shell" })
    }

    @Test fun commandWordsInsideLongerWordsDoNotCount() {
        // Facebook v1.08 report: "... adapter(%s) which supports only" matched "which su"
        for (t in listOf("Usages requested (%s) are not supported by the adapter(%s) which supports only ",
                "/system/bin/sum", "adb shellfish", "getevents_cache", "/sbin/sudo")) {
            assertFalse(t, scan(ByteArray(10) + t.toByteArray() + ByteArray(10)).signals.any { it.id == "native:shell" })
        }
    }

    @Test fun realRootCommandsFlagged() {
        for (t in listOf("/system/xbin/su", "/system/bin/su", "/sbin/su", "which su", "adb shell input tap", "getevent -lt", "magisk --sqlite")) {
            assertTrue(t, scan(ByteArray(10) + t.toByteArray() + ByteArray(10)).signals.any { it.id == "native:shell" })
        }
    }

    @Test fun rawIpStringCollected() {
        val r = scan(ByteArray(10) + "http://185.12.33.4:8080/up".toByteArray() + ByteArray(10))
        assertTrue(r.strings.any { it.value == "http://185.12.33.4:8080/up" })
    }

    @Test fun truncatedWhenOverBudget() {
        assertTrue(scan(ByteArray(300_000), max = 100_000).truncated)
    }
}
