package com.lam.sscanner.engine.bundle

import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.io.ScanBudget
import com.lam.sscanner.engine.testkit.ZipBuilder
import com.lam.sscanner.engine.zip.EntryStreamer
import com.lam.sscanner.engine.zip.RawZipInspector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BundleReaderTest {
    @Test fun compressedSplitsShareOneMemoryBudget() {
        val z = ZipBuilder().add("base.apk", ByteArray(600), method = 0)
            .add("split_a.apk", ByteArray(600)).add("split_b.apk", ByteArray(600)).add("split_c.apk", ByteArray(600)).build()
        val src = ByteArraySource(z)
        val refs = BundleReader.splits(src, RawZipInspector.inspect(src), EntryStreamer(src, ScanBudget()), maxInMemory = 1000, maxTotalInMemory = 1300)
        assertEquals(4, refs.size)
        assertNotNull(refs.first { it.name == "base.apk" }.source) // stored: zero-copy, not counted
        val inMemory = refs.filter { it.name.startsWith("split_") }
        assertEquals(2, inMemory.count { it.source != null })
        val skipped = inMemory.single { it.source == null }
        assertTrue(skipped.skippedReason!!, "memory" in skipped.skippedReason!!)
    }

    @Test fun splitReadIntoExactSizedBuffer() {
        val z = ZipBuilder().add("base.apk", ByteArray(10), method = 0).add("split_a.apk", ByteArray(777) { 3 }).build()
        val src = ByteArraySource(z)
        val r = BundleReader.splits(src, RawZipInspector.inspect(src), EntryStreamer(src, ScanBudget())).single { it.name == "split_a.apk" }
        assertEquals(777L, r.source!!.size)
        assertNull(r.skippedReason)
    }
}
