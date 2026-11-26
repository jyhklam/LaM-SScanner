package com.lam.sscanner.engine.io

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class SourcesTest {
    private val ten = ByteArraySource(ByteArray(10) { it.toByte() })

    @Test fun sliceReadsWithinBounds() {
        val s = SliceSource(ten, 2, 5)
        assertEquals(5L, s.size)
        assertArrayEquals(byteArrayOf(2, 3, 4, 5, 6), s.readFully(0, 5))
        assertArrayEquals(byteArrayOf(5, 6), s.readFully(3, 2))
    }

    @Test(expected = TruncatedException::class)
    fun sliceRejectsOutOfRange() { SliceSource(ten, 8, 100) }

    @Test(expected = TruncatedException::class)
    fun readFullyPastEndThrows() { ten.readFully(8, 5) }

    @Test fun littleEndianReaders() {
        val s = ByteArraySource(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
        assertEquals(0x0201, s.u16(0))
        assertEquals(0x04030201L, s.u32(0))
        assertEquals(0x0807060504030201L, s.u64(0))
    }

    @Test fun sha256OfAbc() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            Hashing.sha256Hex(ByteArraySource("abc".toByteArray()))
        )
    }

    @Test(expected = BudgetExceeded::class)
    fun budgetThrowsWhenExceeded() {
        val b = ScanBudget(maxInflateBytes = 100)
        b.chargeInflate(60); b.chargeInflate(60)
    }

    @Test(expected = BudgetExceeded::class)
    fun budgetThrowsAfterDeadline() {
        var now = 0L
        val b = ScanBudget(deadlineMillis = 10, clock = { now })
        now = 11; b.checkTime()
    }
}
