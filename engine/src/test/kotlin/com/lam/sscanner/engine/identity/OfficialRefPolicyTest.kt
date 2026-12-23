package com.lam.sscanner.engine.identity

import org.junit.Assert.assertEquals
import org.junit.Test

class OfficialRefPolicyTest {
    private val a = "aa".repeat(32)
    private val b = "bb".repeat(32)
    private fun ref(signers: Set<String>, lineage: List<String> = emptyList(), first: Long = 10, last: Long = 10, vc: Long = 1) =
        OfficialRef("com.maybank2u.life", "maybank", signers, lineage, "MAE", vc, first, last)

    @Test fun newRef() {
        val o = ref(setOf(a))
        assertEquals(o, OfficialRefPolicy.merge(null, o))
    }

    @Test fun sameKeyUpdatesLastSeen() {
        val m = OfficialRefPolicy.merge(ref(setOf(a)), ref(setOf(a), first = 50, last = 50, vc = 2))
        assertEquals(10L, m.firstSeen); assertEquals(50L, m.lastSeen); assertEquals(2L, m.versionCode)
    }

    @Test fun rotatedKeyAccepted() {
        val m = OfficialRefPolicy.merge(ref(setOf(a)), ref(setOf(b), lineage = listOf(a, b), first = 50, last = 50))
        assertEquals(setOf(b), m.signers); assertEquals(10L, m.firstSeen)
    }

    @Test fun unexplainedKeyChangeKeepsOld() {
        val m = OfficialRefPolicy.merge(ref(setOf(a)), ref(setOf(b), first = 50, last = 50, vc = 9))
        assertEquals(setOf(a), m.signers); assertEquals(50L, m.lastSeen); assertEquals(1L, m.versionCode)
    }
}
