package com.lam.sscanner.engine.dex

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class DexRules(
    val apiMap: Map<MethodRef, String>,
    val ownerOnly: Map<String, List<String>>,
    val knownLibraryPrefixes: List<String>,
    val trackers: Map<String, String>,
    val startupRedirects: Set<String>,
    val developerSettings: Set<String>,
) {
    fun signalsFor(ref: MethodRef): List<String> {
        val exact = apiMap[ref]
        val owner = ownerOnly[ref.owner].orEmpty()
        return if (exact == null) owner else owner + exact
    }

    companion object {
        fun load(read: (String) -> String): DexRules {
            val api = HashMap<MethodRef, String>()
            val owners = HashMap<String, MutableList<String>>()
            Json.parseToJsonElement(read("rules/apk_signals.json")).jsonObject["methods"]!!.jsonArray.forEach {
                val o = it.jsonObject
                val owner = o["owner"]!!.jsonPrimitive.content
                val name = o["name"]!!.jsonPrimitive.content
                val sig = o["signal"]!!.jsonPrimitive.content
                if (name == "*") owners.getOrPut(owner) { mutableListOf() } += sig else api[MethodRef(owner, name)] = sig
            }
            val libs = Json.parseToJsonElement(read("rules/known_libraries.json")).jsonObject["prefixes"]!!.jsonArray.map { it.jsonPrimitive.content }
            val trackers = LinkedHashMap<String, String>()
            Json.parseToJsonElement(read("rules/trackers_min.json")).jsonObject["trackers"]!!.jsonObject.forEach { (id, arr) ->
                arr.jsonArray.forEach { trackers[it.jsonPrimitive.content] = id }
            }
            val settings = Json.parseToJsonElement(read("rules/settings_redirects.json")).jsonObject
            return DexRules(
                api, owners, libs, trackers,
                settings["startupRedirects"]!!.jsonArray.map { it.jsonPrimitive.content }.toSet(),
                settings["developerSettings"]!!.jsonArray.map { it.jsonPrimitive.content }.toSet(),
            )
        }
    }
}
