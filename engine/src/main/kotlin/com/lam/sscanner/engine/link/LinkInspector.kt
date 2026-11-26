package com.lam.sscanner.engine.link

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.IDN

/**
 * Offline link check. Never resolves DNS, opens connections or follows redirects — only string analysis.
 * A clean result describes the destination only; it never vouches for the sender or the page content.
 */
class LinkInspector(
    private val psl: PublicSuffixList,
    private val brands: List<OfficialBrand>,
    private val shorteners: Set<String>,
    private val confusables: Confusables,
    private val suspiciousTlds: Set<String>,
) {
    companion object {
        const val MAX_URL = 8192
        val CHECKS = listOf("real owner", "lookalike letters", "brand names", "login in address", "raw IP", "APK download", "short link")
        private val IPV4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
        private val HOST_CHARS = Regex("""^[\p{L}\p{N}.\-_]+$""")
        private val NUMERIC_LABEL = Regex("""^(0x[0-9a-f]*|[0-9]+)$""", RegexOption.IGNORE_CASE)

        fun fromResources(): LinkInspector {
            fun res(p: String) = LinkInspector::class.java.getResource(p)!!.readText()
            val brands = Json.parseToJsonElement(res("/link/official_hosts.json")).jsonObject["brands"]!!.jsonArray.map {
                val o = it.jsonObject
                fun list(k: String) = o[k]!!.jsonArray.map { e -> e.jsonPrimitive.content }
                fun opt(k: String) = o[k]?.takeUnless { e -> e is JsonNull }?.jsonPrimitive?.content
                OfficialBrand(o["id"]!!.jsonPrimitive.content, o["name"]!!.jsonPrimitive.content, list("domains"), list("keywords"), opt("appPackage"), opt("officialUrl"))
            }
            val sh = Json.parseToJsonElement(res("/link/shorteners.json")).jsonObject
            val conf = Json.parseToJsonElement(res("/link/confusables_min.json")).jsonObject["map"]!!.jsonObject
                .mapValues { it.value.jsonPrimitive.content }
            return LinkInspector(
                PublicSuffixList.fromResource(), brands,
                sh["shorteners"]!!.jsonArray.map { it.jsonPrimitive.content }.toSet(),
                Confusables(conf),
                sh["suspiciousTlds"]!!.jsonArray.map { it.jsonPrimitive.content }.toSet(),
            )
        }
    }

    val allBrands: List<OfficialBrand> get() = brands

    fun inspect(url: String): LinkResult {
        val trimmed = url.trim()
        val scheme = trimmed.substringBefore(':', "").lowercase().takeIf { it.isNotEmpty() && ':' in trimmed }
        fun unsupported(reason: LinkReason, stored: String) = LinkResult(
            scheme, null, null, null, LinkVerdict.UNSUPPORTED, listOf(reason), listOf("parse"), null, false, stored, false, trimmed,
        )
        if (trimmed.length > MAX_URL) return unsupported(LinkReason.MALFORMED, (scheme ?: "link") + ":…")
        if (scheme != "http" && scheme != "https") return unsupported(LinkReason.UNSUPPORTED_SCHEME, (scheme ?: "link") + ":…")
        if (!trimmed.substring(scheme.length).startsWith("://")) return unsupported(LinkReason.MALFORMED, "$scheme:…")

        val rest = trimmed.substring(scheme.length + 3)
        // browsers treat a backslash like '/' in http(s) URLs, so it also ends the host
        val authEnd = rest.indexOfFirst { it == '/' || it == '?' || it == '#' || it == '\\' }.let { if (it < 0) rest.length else it }
        val authority = rest.substring(0, authEnd)
        val pathAndMore = rest.substring(authEnd)
        val path = pathAndMore.substringBefore('?').substringBefore('#')
        val reasons = LinkedHashSet<LinkReason>()
        if ('@' in authority) reasons += LinkReason.EMBEDDED_CREDENTIALS
        val hostPort = authority.substringAfterLast('@')
        val rawHost = (if (hostPort.startsWith("[")) hostPort.substringBefore(']') + "]" else hostPort.substringBefore(':')).lowercase().trimEnd('.')
        if (rawHost.isEmpty()) return unsupported(LinkReason.MALFORMED, "$scheme:…")

        val isIpv6 = rawHost.startsWith("[")
        if (!isIpv6 && !HOST_CHARS.matches(rawHost)) return unsupported(LinkReason.MALFORMED, "$scheme:…")
        val ascii = if (isIpv6) rawHost else try { IDN.toASCII(rawHost, IDN.ALLOW_UNASSIGNED).lowercase() } catch (e: Exception) {
            return unsupported(LinkReason.MALFORMED, "$scheme:…")
        }
        val unicode = if (isIpv6) rawHost else try { IDN.toUnicode(ascii, IDN.ALLOW_UNASSIGNED) } catch (e: Exception) { rawHost }
        // WHATWG: a host whose last label is numeric (decimal/hex/octal) is parsed as an IPv4 address, e.g. 3232235777 or 0x7f.1
        val lastLabel = ascii.substringAfterLast('.')
        val numericHost = NUMERIC_LABEL.matches(lastLabel)
        val isIp = isIpv6 || IPV4.matches(ascii) || numericHost
        if (!isIp && '.' !in ascii) return unsupported(LinkReason.MALFORMED, "$scheme:…")
        val registrable = if (isIp) ascii else psl.registrableDomain(ascii) ?: ascii

        if (scheme == "http") reasons += LinkReason.PLAIN_HTTP
        if (isIp) reasons += LinkReason.RAW_IP
        if (!isIp && ascii.split('.').any { it.startsWith("xn--") }) reasons += LinkReason.PUNYCODE
        if (!isIp && unicode.split('.').any(::mixedScript)) reasons += LinkReason.MIXED_SCRIPT
        val tld = ascii.substringAfterLast('.')
        if (!isIp && tld in suspiciousTlds) reasons += LinkReason.SUSPICIOUS_TLD
        val lowerPath = path.lowercase()
        if (lowerPath.endsWith(".apk") || lowerPath.endsWith(".xapk") || lowerPath.endsWith(".apks")) reasons += LinkReason.APK_DOWNLOAD
        if (registrable in shorteners) reasons += LinkReason.SHORTENER

        val official = brands.firstOrNull { registrable in it.domains }
        var brand: OfficialBrand? = official
        if (official == null && !isIp) {
            val tokens = unicode.split('.', '-', '_').filter { it.isNotEmpty() }
            for (t in tokens) {
                val raw = brandFor(t)
                if (raw != null) { reasons += LinkReason.BRAND_IMPERSONATION; brand = brand ?: raw; continue }
                val skel = brandFor(confusables.skeleton(t))
                if (skel != null) { reasons += LinkReason.LOOKALIKE_CHARACTERS; brand = brand ?: skel }
            }
        }

        val ordered = reasons.sortedBy { it.ordinal }
        val verdict = when {
            ordered.any { it != LinkReason.SHORTENER } -> LinkVerdict.SUSPICIOUS_LINK
            LinkReason.SHORTENER in reasons -> LinkVerdict.DESTINATION_UNKNOWN
            else -> LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE
        }
        val stored = "$scheme://$ascii" + if (path.isNotEmpty() && path != "/" || pathAndMore.length > 1) "/…" else ""
        return LinkResult(scheme, ascii, unicode, registrable, verdict, ordered, CHECKS, brand, official != null, stored, true, trimmed)
    }

    private fun brandFor(token: String): OfficialBrand? {
        val t = token.lowercase()
        return brands.firstOrNull { b ->
            b.keywords.any { k -> t == k || (k.length >= 5 && t.startsWith(k)) }
        }
    }

    private fun mixedScript(label: String): Boolean {
        var latin = false; var other = false
        for (ch in label) {
            if (!ch.isLetter()) continue
            when (Character.UnicodeScript.of(ch.code)) {
                Character.UnicodeScript.LATIN -> latin = true
                Character.UnicodeScript.CYRILLIC, Character.UnicodeScript.GREEK, Character.UnicodeScript.ARMENIAN -> other = true
                else -> {}
            }
        }
        return latin && other
    }
}
