package com.lam.sscanner.engine.identity

import com.lam.sscanner.engine.endpoints.EndpointSet
import com.lam.sscanner.engine.link.OfficialBrand
import com.lam.sscanner.engine.report.Signal

/**
 * Web addresses inside an app that dress up as a Malaysian bank, e-wallet, courier or government site, e.g.
 * "maybank2u-secure-login.com" or "tngdigital-verify.top". Two things must both be true: a distinctive brand word,
 * and a lure (a word like "login" or "verify", or a throwaway domain ending like .top). Plain brand sites in other
 * countries or on other domains ("maybank2u.com.sg", "hongleongconnect.my") never count.
 */
object FakeSiteCheck {
    /** Distinctive words only: short or ordinary ones ("pos", "boost", "hasil", "cimb") appear in genuine host names. */
    private val BRAND_WORDS = linkedMapOf(
        "maybank2u" to "Maybank", "maybank" to "Maybank", "cimbclicks" to "CIMB", "publicbank" to "Public Bank", "pbebank" to "Public Bank",
        "rhbnow" to "RHB", "hongleong" to "Hong Leong Bank", "hlbconnect" to "Hong Leong Bank", "ambank" to "AmBank", "amonline" to "AmBank",
        "bankislam" to "Bank Islam", "mybsn" to "BSN", "touchngo" to "Touch 'n Go", "tngdigital" to "Touch 'n Go", "poslaju" to "Pos Laju",
        "posmalaysia" to "Pos Malaysia", "jtexpress" to "J&T Express", "ninjavan" to "Ninja Van", "gdexpress" to "GDEX", "lhdn" to "LHDN",
        "kwsp" to "KWSP", "banknegara" to "Bank Negara", "mysikap" to "JPJ",
    )
    private val LURE_WORDS = setOf("login", "signin", "logon", "secure", "security", "verify", "verification", "validate", "update", "auth",
        "account", "otp", "reward", "rewards", "claim", "bonus", "refund", "unlock", "confirm", "support", "helpdesk", "gift", "redeem")
    private val THROWAWAY_TLDS = setOf("top", "xyz", "icu", "cyou", "sbs", "cfd", "buzz", "click", "rest", "monster", "vip", "live",
        "shop", "online", "site", "store", "fun", "life", "lol", "work", "bond", "pw", "tk", "ml", "ga", "cf", "gq", "zip", "mov")
    private const val MAX_EVIDENCE = 3

    @Suppress("UNUSED_PARAMETER")
    fun signals(endpoints: EndpointSet, pkg: String?, brands: List<OfficialBrand>, registrable: ((String) -> String?)?): List<Signal> {
        val officialDomains = brands.flatMap { it.domains }.toSet()
        val hits = LinkedHashMap<String, Signal>()
        for (e in endpoints.all) {
            val host = e.host?.lowercase()?.trimEnd('.') ?: continue
            if (host in hits) continue
            if (officialDomains.any { host == it || host.endsWith(".$it") }) continue
            val labels = host.split('.')
            val words = labels.flatMap { it.split('-', '_') }.filter { it.isNotEmpty() }
            val brand = BRAND_WORDS.entries.firstOrNull { (w, _) -> words.any { it == w || (w.length >= 7 && it.contains(w)) } }?.value ?: continue
            val lure = words.any { w -> w in LURE_WORDS || LURE_WORDS.any { l -> l.length >= 5 && w.contains(l) && w != l && w.length > l.length } } ||
                labels.last() in THROWAWAY_TLDS
            if (!lure) continue
            hits[host] = Signal("endpoint:fake_brand_site", e.origin, "$host looks like $brand but isn't its website")
            if (hits.size >= MAX_EVIDENCE) break
        }
        return hits.values.toList()
    }
}
