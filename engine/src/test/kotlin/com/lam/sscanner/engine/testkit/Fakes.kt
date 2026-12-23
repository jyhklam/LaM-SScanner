package com.lam.sscanner.engine.testkit

import com.lam.sscanner.engine.dex.DexClass
import com.lam.sscanner.engine.dex.DexReader
import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.sign.CertInfo
import com.lam.sscanner.engine.sign.SignatureVerifier
import com.lam.sscanner.engine.sign.SignerSummary

/** Returns the given classes for any DEX whose bytes start with [marker] (lets tests pick which dex holds what). */
class FakeDexReader(private val byMarker: Map<String, List<DexClass>> = emptyMap()) : DexReader {
    var reads = 0
    override fun read(dexBytes: ByteArray, visit: (DexClass) -> Unit) {
        reads++
        val text = String(dexBytes, Charsets.ISO_8859_1)
        byMarker.forEach { (m, classes) -> if (text.startsWith(m)) classes.forEach(visit) }
    }
}

class FakeVerifier(private val sha: String = "aa".repeat(32), private val v1: Boolean = false, private val notBefore: Long = 0) : SignatureVerifier {
    override fun verify(src: RandomAccessSource, minSdk: Int) =
        SignerSummary(true, v1, !v1, false, false, listOf(CertInfo(sha, "CN=Dev", "CN=Dev", notBefore, notBefore + 1)), emptyList(), false, emptyList())
}
