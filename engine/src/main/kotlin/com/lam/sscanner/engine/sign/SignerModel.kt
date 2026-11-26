package com.lam.sscanner.engine.sign

data class CertInfo(val sha256: String, val subject: String, val issuer: String, val notBefore: Long, val notAfter: Long)

enum class BaselineResult { MATCH, ROTATED_OK, MISMATCH, NO_BASELINE }

data class SignerSummary(
    val verified: Boolean,
    val v1: Boolean,
    val v2: Boolean,
    val v3: Boolean,
    val v4: Boolean,
    val signers: List<CertInfo>,
    val lineage: List<String>,
    val debugKey: Boolean,
    val errors: List<String>,
    val baseline: BaselineResult = BaselineResult.NO_BASELINE,
)
