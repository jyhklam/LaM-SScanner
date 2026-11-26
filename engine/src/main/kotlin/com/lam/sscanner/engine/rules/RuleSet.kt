package com.lam.sscanner.engine.rules

import com.lam.sscanner.engine.report.Severity
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

sealed interface Cond {
    data class Atom(val pattern: String) : Cond
    data class All(val of: List<Cond>) : Cond
    data class AnyOf(val of: List<Cond>) : Cond
}

enum class RuleKind { SINGLE, COMBO, PER_MATCH }

data class Rule(
    val id: String,
    val points: Int,
    val severity: Severity,
    val kind: RuleKind,
    val cap: Int?,
    val condition: Cond,
    val suppresses: List<String>,
    val title: String,
    val why: String,
    val next: String,
)

class RuleSet(val rules: List<Rule>, val info: List<Rule>) {
    companion object {
        fun parse(json: String): RuleSet {
            val root = Json.parseToJsonElement(json).jsonObject
            val rules = root["rules"]?.jsonArray.orEmpty().map { rule(it.jsonObject, info = false) }
            val info = root["info"]?.jsonArray.orEmpty().map { rule(it.jsonObject, info = true) }
            return RuleSet(rules, info)
        }

        private fun rule(o: JsonObject, info: Boolean) = Rule(
            id = o.str("id"),
            points = if (info) 0 else o["points"]!!.jsonPrimitive.int,
            severity = if (info) Severity.INFO else Severity.valueOf(o.str("severity")),
            kind = when (o["kind"]?.jsonPrimitive?.content ?: "single") {
                "combo" -> RuleKind.COMBO
                "perMatch" -> RuleKind.PER_MATCH
                else -> RuleKind.SINGLE
            },
            cap = o["cap"]?.jsonPrimitive?.int,
            condition = cond(o["when"]!!),
            suppresses = o["suppresses"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty(),
            title = o.str("title"),
            why = o.str("why"),
            next = o["next"]?.jsonPrimitive?.content ?: "",
        )

        private fun cond(e: JsonElement): Cond = when (e) {
            is JsonPrimitive -> Cond.Atom(e.content)
            is JsonArray -> Cond.All(e.map(::cond))
            is JsonObject -> when {
                "all" in e -> Cond.All(e["all"]!!.jsonArray.map(::cond))
                "any" in e -> Cond.AnyOf(e["any"]!!.jsonArray.map(::cond))
                else -> error("condition needs 'all' or 'any'")
            }
        }

        private fun JsonObject.str(k: String) = this[k]?.jsonPrimitive?.content ?: error("missing '$k'")
    }
}
