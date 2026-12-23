package com.lam.sscanner.engine.identity

import com.lam.sscanner.engine.link.Confusables
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

data class AppBrand(
    val id: String,
    val name: String,
    val appKeywords: List<String>,
    val appPackages: Set<String>,
    val packageFamilies: List<String>,
) {
    fun inFamily(pkg: String): Boolean = packageFamilies.any { pkg == it || pkg.startsWith("$it.") }
}

/**
 * [via] is "name" or "package"; [fileNameAgrees] adds weight, never claims on its own.
 * [strong]: the name is little more than the brand (fakes copy the name), or the package uses it. A weak claim
 * (a longer name that starts with a brand word, e.g. a quiz or calculator) is never called fake.
 */
data class BrandClaim(val brand: AppBrand, val via: String, val matched: String, val fileNameAgrees: Boolean = false, val strong: Boolean = true)

/** Which known brand an app claims to be, from its name and package (spec §5.1, §5.5 guards). */
class BrandCatalog(val brands: List<AppBrand>, private val confusables: Confusables) {
    private class Kw(val brand: AppBrand, val words: List<String>, val exact: Boolean)

    private val keywords: List<Kw> = brands.flatMap { b ->
        b.appKeywords.map { k -> Kw(b, words(k.removePrefix("=")), k.startsWith("=")) }.filter { it.words.isNotEmpty() }
    }

    fun claim(label: String?, packageName: String?, fileName: String?): BrandClaim? {
        val c = label?.let { l -> val ws = words(l); matchName(ws)?.let { (b, kwWords) -> BrandClaim(b, "name", l, strong = ws.size <= kwWords + 1) } }
            ?: packageName?.let { p -> byPackage(p)?.let { BrandClaim(it, "package", p) } }
            ?: return null
        val fileBrand = fileName?.takeIf { isApkName(it) }?.let { matchName(words(it.substringBeforeLast('.')))?.first }
        return if (fileBrand?.id == c.brand.id) c.copy(fileNameAgrees = true) else c
    }

    private fun byPackage(pkg: String): AppBrand? =
        brands.firstOrNull { it.inFamily(pkg) } ?: match(words(pkg), allowExact = false)

    /** App names must START with the brand keyword ("Kod Pos Malaysia" or "Kalkulator KWSP" claim nothing). */
    private fun matchName(ws: List<String>): Pair<AppBrand, Int>? {
        if (ws.isEmpty()) return null
        return keywords.firstOrNull { k ->
            when {
                k.exact -> ws == k.words
                k.words.size > 1 -> ws.size >= k.words.size && k.words.indices.all { j -> ws[j] == k.words[j] }
                else -> wordMatches(ws[0], k.words[0])
            }
        }?.let { it.brand to it.words.size }
    }

    /** Packages: any segment may carry the brand (com.fake.maybank.update). */
    private fun match(ws: List<String>, allowExact: Boolean = true): AppBrand? {
        if (ws.isEmpty()) return null
        return keywords.firstOrNull { k ->
            when {
                k.exact -> allowExact && ws == k.words
                k.words.size > 1 -> (0..ws.size - k.words.size).any { i -> k.words.indices.all { j -> ws[i + j] == k.words[j] } }
                else -> ws.any { w -> wordMatches(w, k.words[0]) }
            }
        }?.brand
    }

    /** Whole word; keywords of 6+ characters also match a word that starts with them ("maybank2u", not "mytaxi"). */
    private fun wordMatches(w: String, kw: String) = w == kw || (kw.length >= 6 && w.startsWith(kw))

    private fun words(s: String): List<String> =
        confusables.skeleton(s).split(Regex("[^\\p{L}\\p{N}]+")).filter { it.isNotEmpty() }

    private fun isApkName(n: String) = n.substringAfterLast('.', "").lowercase() in setOf("apk", "apks", "xapk", "apkm")

    companion object {
        fun fromResources(): BrandCatalog {
            fun res(p: String) = BrandCatalog::class.java.getResourceAsStream(p)!!.use { it.readBytes().toString(Charsets.UTF_8) }
            val names = Json.parseToJsonElement(res("/link/official_hosts.json")).jsonObject["brands"]!!.jsonArray
                .associate { val o = it.jsonObject; o.str("id") to o.str("name") }
            val brands = Json.parseToJsonElement(res("/identity/app_brands.json")).jsonObject["brands"]!!.jsonArray.map {
                val o = it.jsonObject
                val id = o.str("id")
                AppBrand(id, names[id] ?: id, o.list("appKeywords"), o.list("appPackages").toSet(), o.list("packageFamilies"))
            }
            val conf = Json.parseToJsonElement(res("/link/confusables_min.json")).jsonObject["map"]!!.jsonObject
                .mapValues { it.value.jsonPrimitive.content }
            return BrandCatalog(brands, Confusables(conf))
        }

        private fun JsonObject.str(k: String) = this[k]!!.jsonPrimitive.content
        private fun JsonObject.list(k: String) = (this[k] as? JsonArray)?.map { it.jsonPrimitive.content } ?: emptyList()
    }
}
