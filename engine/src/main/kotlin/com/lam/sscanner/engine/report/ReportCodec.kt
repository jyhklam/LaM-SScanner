package com.lam.sscanner.engine.report

import com.lam.sscanner.engine.endpoints.Endpoint
import com.lam.sscanner.engine.endpoints.EndpointKind
import com.lam.sscanner.engine.endpoints.EndpointSet
import com.lam.sscanner.engine.identity.InstallSource
import com.lam.sscanner.engine.rules.ScoreResult
import com.lam.sscanner.engine.sign.BaselineResult
import com.lam.sscanner.engine.sign.CertInfo
import com.lam.sscanner.engine.sign.SignerSummary
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put

/** Stores a full ScanReport as JSON (Room column) without the serialization compiler plugin. */
object ReportCodec {
    fun encode(r: ScanReport): String = buildJsonObject {
        put("v", 1)
        put("target", buildJsonObject {
            put("kind", r.target.kind.name); put("name", r.target.displayName)
            put("sha256", r.target.sha256); put("size", r.target.sizeBytes); put("source", r.target.source)
        })
        put("score", r.score.score); put("tier", r.score.tier.name)
        put("findings", JsonArray(r.score.findings.map(::finding)))
        put("info", JsonArray(r.score.info.map(::finding)))
        put("coverage", JsonArray(r.coverage.checks.map {
            buildJsonObject { put("id", it.id); put("state", it.state.name); put("reason", it.reason) }
        }))
        put("headline", r.headline)
        put("pkg", r.packageName); put("versionName", r.versionName); put("versionCode", r.versionCode)
        put("signer", r.signer?.let(::signer) ?: JsonNull)
        put("endpoints", r.endpoints?.let { e ->
            buildJsonObject { put("fp", JsonArray(e.firstParty.map(::endpoint))); put("tp", JsonArray(e.thirdParty.map(::endpoint))) }
        } ?: JsonNull)
        put("notes", JsonArray(r.notes.map(::JsonPrimitive)))
        put("at", r.scannedAt)
        put("label", r.appLabel)
        put("inst", r.installSource?.let { i -> buildJsonObject { put("i", i.installer); put("n", i.initiator); put("l", i.initiatorLabel); put("s", i.initiatorIsSystem) } } ?: JsonNull)
    }.toString()

    fun decode(s: String): ScanReport {
        val o = Json.parseToJsonElement(s).jsonObject
        val t = o.obj("target")
        val findings = o.arr("findings").map { finding(it.jsonObject) }
        val info = o.arr("info").map { finding(it.jsonObject) }
        val score = o["score"]!!.jsonPrimitive.int
        return ScanReport(
            target = TargetInfo(TargetKind.valueOf(t.s("kind")!!), t.s("name")!!, t.s("sha256"), t.l("size")!!, t.s("source")!!),
            score = ScoreResult(score, Tier.valueOf(o.s("tier")!!), findings, info),
            coverage = Coverage(o.arr("coverage").map {
                val c = it.jsonObject
                CheckResult(c.s("id")!!, CheckState.valueOf(c.s("state")!!), c.s("reason"))
            }),
            headline = o.s("headline")!!,
            packageName = o.s("pkg"), versionName = o.s("versionName"), versionCode = o.l("versionCode"),
            signer = (o["signer"] as? JsonObject)?.let(::signer),
            endpoints = (o["endpoints"] as? JsonObject)?.let { e ->
                EndpointSet(e.arr("fp").map { endpoint(it.jsonObject) }, e.arr("tp").map { endpoint(it.jsonObject) })
            },
            notes = o.arr("notes").map { it.jsonPrimitive.content },
            scannedAt = o.l("at")!!,
            appLabel = o.s("label"),
            installSource = (o["inst"] as? JsonObject)?.let { InstallSource(it.s("i"), it.s("n"), it.s("l"), (it["s"] as? JsonPrimitive)?.booleanOrNull ?: false) },
        )
    }

    private fun finding(f: Finding) = buildJsonObject {
        put("rule", f.ruleId); put("sev", f.severity.name); put("pts", f.points); put("aw", f.awarded)
        put("sup", f.suppressedBy); put("title", f.title); put("why", f.why); put("next", f.next)
        put("ev", JsonArray(f.evidence.map { buildJsonObject { put("id", it.id); put("o", it.origin.name); put("e", it.evidence) } }))
    }

    private fun finding(o: JsonObject) = Finding(
        o.s("rule")!!, Severity.valueOf(o.s("sev")!!), o["pts"]!!.jsonPrimitive.int, o["aw"]!!.jsonPrimitive.int,
        o.s("sup"), o.s("title")!!, o.s("why")!!, o.s("next")!!,
        o.arr("ev").map { val e = it.jsonObject; Signal(e.s("id")!!, Origin.valueOf(e.s("o")!!), e.s("e")!!) },
    )

    private fun signer(s: SignerSummary) = buildJsonObject {
        put("verified", s.verified); put("v1", s.v1); put("v2", s.v2); put("v3", s.v3); put("v4", s.v4)
        put("certs", JsonArray(s.signers.map {
            buildJsonObject {
                put("sha", it.sha256); put("sub", it.subject); put("iss", it.issuer); put("nb", it.notBefore); put("na", it.notAfter)
            }
        }))
        put("lineage", JsonArray(s.lineage.map(::JsonPrimitive)))
        put("debug", s.debugKey)
        put("errors", JsonArray(s.errors.map(::JsonPrimitive)))
        put("baseline", s.baseline.name)
    }

    private fun signer(o: JsonObject) = SignerSummary(
        o.b("verified"), o.b("v1"), o.b("v2"), o.b("v3"), o.b("v4"),
        o.arr("certs").map { val c = it.jsonObject; CertInfo(c.s("sha")!!, c.s("sub")!!, c.s("iss")!!, c.l("nb")!!, c.l("na")!!) },
        o.arr("lineage").map { it.jsonPrimitive.content }, o.b("debug"),
        o.arr("errors").map { it.jsonPrimitive.content }, BaselineResult.valueOf(o.s("baseline")!!),
    )

    private fun endpoint(e: Endpoint) = buildJsonObject {
        put("v", e.value); put("h", e.host); put("k", e.kind.name); put("o", e.origin.name)
    }

    private fun endpoint(o: JsonObject) = Endpoint(o.s("v")!!, o.s("h"), EndpointKind.valueOf(o.s("k")!!), Origin.valueOf(o.s("o")!!))

    private fun JsonObject.s(k: String): String? = (this[k] as? JsonPrimitive)?.takeUnless { it is JsonNull }?.content
    private fun JsonObject.l(k: String): Long? = (this[k] as? JsonPrimitive)?.takeUnless { it is JsonNull }?.long
    private fun JsonObject.b(k: String): Boolean = this[k]!!.jsonPrimitive.boolean
    private fun JsonObject.obj(k: String): JsonObject = this[k]!!.jsonObject
    private fun JsonObject.arr(k: String): List<JsonElement> = (this[k] as? JsonArray) ?: emptyList()
}
