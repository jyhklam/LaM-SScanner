package com.lam.sscanner.engine.sign

import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal

/** The signer set the user trusts for a package: the installed app's certs (and lineage) or a user-marked signer. */
data class TrustedSigners(val current: Set<String>, val lineage: List<String>)

fun interface SignatureVerifier {
    fun verify(src: RandomAccessSource, minSdk: Int): SignerSummary
}

object SignerBaseline {
    fun compare(s: SignerSummary, trusted: TrustedSigners?): BaselineResult {
        if (trusted == null || trusted.current.isEmpty()) return BaselineResult.NO_BASELINE
        val scanned = s.signers.map { it.sha256.lowercase() }.toSet()
        if (scanned.isEmpty()) return BaselineResult.NO_BASELINE
        val current = trusted.current.map { it.lowercase() }.toSet()
        if (scanned == current) return BaselineResult.MATCH
        // Rotation (APK Signature Scheme v3): single signer whose lineage links to the trusted one, either direction.
        if (scanned.size == 1 && current.size == 1) {
            val newCert = scanned.single(); val old = current.single()
            val scannedLineage = s.lineage.map { it.lowercase() }
            val trustedLineage = trusted.lineage.map { it.lowercase() }
            if (old in scannedLineage && newCert in scannedLineage) return BaselineResult.ROTATED_OK
            if (newCert in trustedLineage && old in trustedLineage) return BaselineResult.ROTATED_OK
        }
        return BaselineResult.MISMATCH
    }

    fun signals(s: SignerSummary): List<Signal> {
        val out = mutableListOf<Signal>()
        if (s.v1 && !s.v2 && !s.v3) out += Signal("sign:v1_only", Origin.SIGNATURE, "only the old v1 (JAR) signature is present")
        s.signers.firstOrNull { it.subject.contains("CN=Android Debug") }?.let {
            out += Signal("sign:debug_key", Origin.SIGNATURE, "signed with the public Android debug key")
        }
        if (s.baseline == BaselineResult.MISMATCH) {
            out += Signal("sign:mismatch", Origin.SIGNATURE, "signer ${s.signers.firstOrNull()?.sha256?.take(16) ?: "?"}… differs from the trusted signer")
        }
        return out
    }
}
