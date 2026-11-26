package com.lam.sscanner.engine.rules

import com.lam.sscanner.engine.report.Finding
import com.lam.sscanner.engine.report.Signal
import com.lam.sscanner.engine.report.Tier

data class ScoreResult(val score: Int, val tier: Tier, val findings: List<Finding>, val info: List<Finding>)

object Scorer {
    fun score(signals: Collection<Signal>, rules: RuleSet, expected: Set<String> = emptySet()): ScoreResult {
        val fired = rules.rules.mapNotNull { r -> evaluate(r, signals)?.let { r to it } }
            .sortedByDescending { it.first.points }
        val suppressedBy = mutableMapOf<String, String>()
        val firedIds = fired.map { it.first.id }.toSet()
        for ((r, _) in fired) {
            if (r.id in suppressedBy) continue
            for (s in r.suppresses) if (s in firedIds && s !in suppressedBy) suppressedBy[s] = r.id
        }
        val findings = fired.map { (r, ev) ->
            val pts = if (r.kind == RuleKind.PER_MATCH) {
                minOf(r.cap ?: Int.MAX_VALUE, r.points * ev.map { it.id }.distinct().size)
            } else r.points
            val sup = when {
                r.id in expected -> "EXPECTED"
                else -> suppressedBy[r.id]
            }
            Finding(r.id, r.severity, pts, if (sup == null) pts else 0, sup, r.title, r.why, r.next, ev)
        }.sortedByDescending { it.points }
        val info = rules.info.mapNotNull { r ->
            evaluate(r, signals)?.let { Finding(r.id, r.severity, 0, 0, null, r.title, r.why, r.next, it) }
        }
        val total = findings.sumOf { it.awarded }.coerceIn(0, 100)
        return ScoreResult(total, tierOf(total), findings, info)
    }

    fun tierOf(score: Int): Tier = when {
        score >= 60 -> Tier.HIGH
        score >= 25 -> Tier.CAUTION
        else -> Tier.LOW
    }

    /** Returns matched evidence if the rule fires, else null. */
    private fun evaluate(r: Rule, signals: Collection<Signal>): List<Signal>? {
        val matched = mutableListOf<Signal>()
        return if (eval(r.condition, signals, matched)) matched.distinctBy { it.id to it.evidence } else null
    }

    private fun eval(c: Cond, signals: Collection<Signal>, out: MutableList<Signal>): Boolean = when (c) {
        is Cond.Atom -> {
            val hits = signals.filter { matches(c.pattern, it.id) }
            out += hits
            hits.isNotEmpty()
        }
        is Cond.All -> {
            val tmp = mutableListOf<Signal>()
            val ok = c.of.all { eval(it, signals, tmp) }
            if (ok) out += tmp
            ok
        }
        is Cond.AnyOf -> {
            val tmp = mutableListOf<Signal>()
            var any = false
            for (sub in c.of) if (eval(sub, signals, tmp)) any = true
            if (any) out += tmp
            any
        }
    }

    private fun matches(pattern: String, id: String) =
        if (pattern.endsWith("*")) id.startsWith(pattern.dropLast(1)) else id == pattern
}
