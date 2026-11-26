package com.lam.sscanner.engine.link

/** Maps look-alike characters to their ASCII "skeleton" (Cyrillic/Greek homoglyphs, rn→m, vv→w, 0→o, 1→l). */
class Confusables(map: Map<String, String>) {
    private val multi = map.filterKeys { it.length > 1 }
    private val single = map.filterKeys { it.length == 1 }.mapKeys { it.key[0] }

    fun skeleton(s: String): String {
        var out = buildString { s.lowercase().forEach { append(single[it] ?: it.toString()) } }
        for ((k, v) in multi) out = out.replace(k, v)
        return out
    }
}
