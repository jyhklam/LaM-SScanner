package com.lam.sscanner.engine.zip

import com.lam.sscanner.engine.io.BudgetExceeded
import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.io.ScanBudget
import com.lam.sscanner.engine.testkit.ZipBuilder
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RawZipInspectorTest {
    private fun inspect(b: ByteArray) = RawZipInspector.inspect(ByteArraySource(b))

    @Test fun cleanZipHasNoTamper() {
        val z = ZipBuilder().add("a.txt", "hello").add("b.bin", ByteArray(100), method = 0).build()
        val r = inspect(z)
        assertNull(r.incomplete)
        assertTrue(r.tamper.toString(), r.tamper.isEmpty())
        assertEquals(listOf("a.txt", "b.bin"), r.entries.map { it.name })
        val s = EntryStreamer(ByteArraySource(z), ScanBudget())
        assertArrayEquals("hello".toByteArray(), s.readAll(r.entries[0], 1000))
        assertEquals(100L, s.storedSlice(r.entries[1])!!.size)
    }

    @Test fun methodMismatchIsTamper() {
        val r = inspect(ZipBuilder().add("AndroidManifest.xml", "x".repeat(50)) { lfhMethod = 0 }.build())
        assertTrue(r.tamper.any { "method" in it })
    }

    @Test fun sizeMismatchIsTamper() {
        val r = inspect(ZipBuilder().add("classes.dex", "y".repeat(50)) { lfhCompressedSize = 3 }.build())
        assertTrue(r.tamper.any { "size" in it })
    }

    @Test fun descriptorFlagAllowsZeroLfhSizes() {
        val r = inspect(ZipBuilder().add("a.txt", "abc") { flags = 8; writeZeroLfhSizes = true }.build())
        assertTrue(r.tamper.toString(), r.tamper.isEmpty())
    }

    @Test fun nameMismatchIsTamper() {
        val r = inspect(ZipBuilder().add("AndroidManifest.xml", "abc") { lfhName = "Other.xml" }.build())
        assertTrue(r.tamper.any { "name" in it })
    }

    @Test fun duplicateNamesIsTamper() {
        val r = inspect(ZipBuilder().add("classes.dex", "a").add("classes.dex", "b").build())
        assertTrue(r.tamper.any { "duplicate" in it })
    }

    @Test fun unknownMethodIsTamper() {
        val r = inspect(ZipBuilder().add("x.bin", "data", method = 0) { lfhMethod = 99 }.build().also {
            // also make CD say 99 so the only contradiction is the unknown method itself
        })
        assertTrue(r.tamper.isNotEmpty())
        val r2 = inspect(ZipBuilder().add("x.bin", "data".toByteArray(), method = 0).build().let { patchCdMethod(it, 99) }.let { patchLfhMethod(it, 99) })
        assertTrue(r2.tamper.toString(), r2.tamper.any { "unknown compression method 99" in it })
    }

    @Test fun truncatedArchiveIsIncompleteNotTamper() {
        val z = ZipBuilder().add("a.txt", "hello").build()
        val r = inspect(z.copyOf(z.size - 30))
        assertNotNull(r.incomplete)
        assertTrue(r.tamper.isEmpty())
    }

    @Test fun garbageIsIncomplete() {
        val r = inspect(ByteArray(5000) { 7 })
        assertNotNull(r.incomplete)
        assertTrue(r.tamper.isEmpty())
    }

    @Test fun zip64EocdLocatorRead() {
        val r = inspect(ZipBuilder().apply { zip64 = true }.add("a.txt", "hi").add("b.txt", "yo").build())
        assertNull(r.incomplete)
        assertEquals(2, r.entries.size)
    }

    @Test(expected = BudgetExceeded::class)
    fun inflateCapThrows() {
        val z = ZipBuilder().add("big", ByteArray(2 shl 20)).build()
        val r = inspect(z)
        EntryStreamer(ByteArraySource(z), ScanBudget()).readAll(r.entries[0], 1 shl 20)
    }

    @Test fun overlappingEntriesIsTamper() {
        val z = ZipBuilder().add("a", "aaaa", method = 0).add("b", "bbbb", method = 0).build()
        // point second CD entry's LFH offset at the first entry
        val r = inspect(patchSecondCdOffset(z, 0))
        assertTrue(r.tamper.toString(), r.tamper.isNotEmpty())
    }

    // --- byte patch helpers ---
    private fun indexOfSig(b: ByteArray, sig: Int, from: Int = 0): Int {
        for (i in from until b.size - 3) {
            val v = (b[i].toInt() and 0xff) or ((b[i + 1].toInt() and 0xff) shl 8) or ((b[i + 2].toInt() and 0xff) shl 16) or ((b[i + 3].toInt() and 0xff) shl 24)
            if (v == sig) return i
        }
        return -1
    }
    private fun patchCdMethod(b: ByteArray, m: Int) = b.copyOf().also { val i = indexOfSig(it, 0x02014b50); it[i + 10] = m.toByte() }
    private fun patchLfhMethod(b: ByteArray, m: Int) = b.copyOf().also { val i = indexOfSig(it, 0x04034b50); it[i + 8] = m.toByte() }
    private fun patchSecondCdOffset(b: ByteArray, off: Int) = b.copyOf().also {
        val first = indexOfSig(it, 0x02014b50); val second = indexOfSig(it, 0x02014b50, first + 4)
        for (k in 0 until 4) it[second + 42 + k] = ((off shr (8 * k)) and 0xff).toByte()
    }
}

class InnerZipEocdTest {
    @Test fun storedInnerZipNearEndIsNotTamper() {
        val inner = ZipBuilder().add("x.txt", "inner").build()
        val outer = ZipBuilder().add("AndroidManifest.xml", "m").add("assets/lib.jar", inner, method = 0).build()
        val r = RawZipInspector.inspect(ByteArraySource(outer))
        assertNull(r.incomplete)
        assertTrue(r.tamper.toString(), r.tamper.isEmpty())
        assertEquals(2, r.entries.size)
    }
}
