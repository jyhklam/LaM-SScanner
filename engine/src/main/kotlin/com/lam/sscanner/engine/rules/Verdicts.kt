package com.lam.sscanner.engine.rules

import com.lam.sscanner.engine.report.Coverage
import com.lam.sscanner.engine.report.Severity
import com.lam.sscanner.engine.report.Tier

object Verdicts {
    const val NO_INDICATORS = "No suspicious indicators found"
    const val SCAN_INCOMPLETE = "Scan incomplete"

    fun headline(score: ScoreResult, coverage: Coverage): String = when (score.tier) {
        Tier.HIGH, Tier.CAUTION -> score.tier.label
        Tier.LOW -> {
            val onlyLow = score.findings.filter { it.awarded > 0 }.all { it.severity == Severity.LOW }
            if (coverage.complete && onlyLow) NO_INDICATORS else Tier.LOW.label
        }
    }

    /** Quarantine (M2) relies only on verified findings: coverage gaps alone never qualify. */
    fun quarantineEligible(score: ScoreResult): Boolean = score.score >= 60
}
