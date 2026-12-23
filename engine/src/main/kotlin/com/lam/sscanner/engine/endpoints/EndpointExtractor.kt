package com.lam.sscanner.engine.endpoints

import com.lam.sscanner.engine.dex.StringHit
import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal

/** Builds the deduplicated endpoint list (first-party vs SDK) and the hosts-format export. */
object EndpointExtractor {
    const val MAX = 2000
    private val IPV4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d{1,5})?$""")
    private val LABEL = Regex("""^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$""")
    private val IGNORED_HOSTS = setOf(
        "schemas.android.com", "www.w3.org", "w3.org", "xmlpull.org", "ns.adobe.com", "www.apache.org", "apache.org",
        "xml.org", "schemas.xmlsoap.org", "purl.org", "localhost", "example.com", "www.example.com",
    )
    /** Public DNS resolvers and cloud platform addresses: real apps use these, they are not hidden servers. */
    private val WELL_KNOWN_IPS = setOf(
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
        "94.140.14.14", "94.140.15.15", "223.5.5.5", "223.6.6.6", "114.114.114.114", "119.29.29.29", "180.76.76.76",
        "168.63.129.16",
    )
    /** First labels that mark a Java/Kotlin package name rather than a host (e.g. com.example.app). */
    private val PACKAGE_ROOTS = setOf("com", "org", "net", "io", "de", "uk", "me", "co", "edu", "gov", "android", "androidx", "kotlin", "kotlinx", "java", "javax", "dalvik", "cn", "ru", "jp")

    /**
     * @param registrable returns the registrable domain for an ASCII host (Public Suffix List), or null if the host
     *   isn't a real domain. When null, bare domains (without a scheme) are skipped.
     */
    fun extract(hits: List<StringHit>, registrable: ((String) -> String?)?): Pair<EndpointSet, List<Signal>> {
        val seen = LinkedHashMap<String, Endpoint>()
        val signals = LinkedHashMap<String, Signal>()
        for (h in hits) {
            if (seen.size >= MAX) break
            val e = classify(h, registrable) ?: continue
            seen.putIfAbsent("${e.kind}|${e.value}", e)
            when {
                e.kind == EndpointKind.WEBHOOK -> signals.putIfAbsent("endpoint:webhook", Signal("endpoint:webhook", e.origin, e.value))
                // A bare number like "1.3.5.7" is usually a version or a DNS list entry: only an address used as a
                // server (with a scheme or a port) counts, and well-known public services never do.
                e.host != null && isIp(e.host) && (e.value.contains("://") || e.value.contains(':')) && e.host !in WELL_KNOWN_IPS ->
                    signals.putIfAbsent("endpoint:raw_ip", Signal("endpoint:raw_ip", e.origin, e.value))
            }
        }
        val all = seen.values.toList()
        return EndpointSet(all.filter { it.origin == Origin.FIRST_PARTY }, all.filter { it.origin != Origin.FIRST_PARTY }) to signals.values.toList()
    }

    private fun classify(h: StringHit, registrable: ((String) -> String?)?): Endpoint? {
        val s = h.value.trim()
        if (s.contains("://")) {
            val afterScheme = s.substringAfter("://")
            val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
            val host = authority.substringAfterLast('@').let { a -> if (a.startsWith("[")) a else a.substringBefore(':') }.lowercase()
            val path = afterScheme.removePrefix(authority)
            if (host.isEmpty() || host in IGNORED_HOSTS || !validHost(host)) return null
            if (isIpLike(host)) return if (publicIp(host)) Endpoint(s, host, EndpointKind.IP, h.origin) else null
            val kind = if (isWebhook(host, path)) EndpointKind.WEBHOOK else EndpointKind.URL
            return Endpoint(s, host, kind, h.origin)
        }
        if (IPV4.matches(s)) {
            val host = s.substringBefore(':')
            return if (publicIp(host)) Endpoint(s, host, EndpointKind.IP, h.origin) else null
        }
        if (registrable == null) return null
        val host = s.substringBefore('/').lowercase()
        if ('/' !in s && host.substringBefore('.') in PACKAGE_ROOTS) return null
        if (host in IGNORED_HOSTS || !validHost(host) || isIpLike(host)) return null
        registrable(host) ?: return null
        return Endpoint(host, host, if (isWebhook(host, s.removePrefix(host))) EndpointKind.WEBHOOK else EndpointKind.DOMAIN, h.origin)
    }

    private fun validHost(h: String) = h.length <= 253 && (isIpLike(h) || (h.contains('.') && h.split('.').all { LABEL.matches(it) }))

    private fun isWebhook(host: String, path: String) =
        (host == "api.telegram.org" && path.startsWith("/bot")) ||
            ((host == "discord.com" || host == "discordapp.com") && path.startsWith("/api/webhooks")) ||
            host.endsWith(".firebaseio.com")

    private fun isIpLike(h: String) = IPV4.matches(h)
    private fun isIp(h: String) = IPV4.matches(h)

    fun publicIp(h: String): Boolean {
        val m = IPV4.matchEntire(h) ?: return false
        val o = (1..4).map { m.groupValues[it].toInt() }
        if (o.any { it > 255 }) return false
        val (a, b) = o[0] to o[1]
        return !(a == 0 || a == 10 || a == 127 || a >= 224 || (a == 169 && b == 254) || (a == 172 && b in 16..31) ||
            (a == 192 && b == 168) || (a == 100 && b in 64..127))
    }

    fun hostsFile(set: EndpointSet): String {
        val hosts = set.all.filter { it.kind != EndpointKind.IP }.mapNotNull { it.host }.distinct().sorted()
        val ips = set.all.filter { it.kind == EndpointKind.IP }.mapNotNull { it.host }.distinct().sorted()
        return buildString {
            appendLine("# LaM-SScanner export — ${hosts.size} hosts")
            hosts.forEach { appendLine("0.0.0.0 $it") }
            if (ips.isNotEmpty()) {
                appendLine("# IPs (hosts files can't block these; add them to your firewall):")
                ips.forEach { appendLine("# $it") }
            }
        }
    }
}
