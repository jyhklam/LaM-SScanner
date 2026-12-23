package com.lam.sscanner.engine.identity

import com.lam.sscanner.engine.sign.BaselineResult
import com.lam.sscanner.engine.sign.CertInfo
import com.lam.sscanner.engine.sign.SignerBaseline
import com.lam.sscanner.engine.sign.SignerSummary
import com.lam.sscanner.engine.sign.TrustedSigners

/** The genuine copy of an app as last seen from a reference store on this phone (spec 5.3). */
data class OfficialRef(
    val packageName: String,
    val brandId: String?,
    val signers: Set<String>,
    val lineage: List<String>,
    val label: String,
    val versionCode: Long,
    val firstSeen: Long,
    val lastSeen: Long,
) {
    val trusted: TrustedSigners get() = TrustedSigners(signers, lineage)
}

object OfficialRefPolicy {
    /** A key change the signing lineage doesn't explain keeps the old reference (so the next scan shows Critical). */
    fun merge(existing: OfficialRef?, observed: OfficialRef): OfficialRef {
        if (existing == null || existing.signers.isEmpty()) return observed
        val asSummary = SignerSummary(true, false, true, false, false,
            observed.signers.map { CertInfo(it, "", "", 0, 0) }, observed.lineage, false, emptyList())
        return when (SignerBaseline.compare(asSummary, existing.trusted)) {
            BaselineResult.MATCH, BaselineResult.ROTATED_OK, BaselineResult.NO_BASELINE ->
                observed.copy(firstSeen = existing.firstSeen, brandId = observed.brandId ?: existing.brandId)
            BaselineResult.MISMATCH -> existing.copy(lastSeen = observed.lastSeen)
        }
    }
}
