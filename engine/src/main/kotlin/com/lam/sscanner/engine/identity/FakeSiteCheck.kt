package com.lam.sscanner.engine.identity

import com.lam.sscanner.engine.endpoints.EndpointSet
import com.lam.sscanner.engine.link.OfficialBrand
import com.lam.sscanner.engine.report.Signal

/**
 * Web addresses inside an app that use a Malaysian bank, e-wallet, courier or government name but aren't that
 * organisation's site, e.g. "maybank2u-secure-login.com" inside a "parcel tracking" app.
 */
object FakeSiteCheck {
    /** Banks, e-wallets, couriers and government. Shops and global tech brands are left out: their names are everywhere. */
    private val CHECKED = setOf("maybank", "cimb", "publicbank", "rhb", "hongleong", "ambank", "bankislam", "bsn", "tng", "boost",
        "pos", "jnt", "ninjavan", "gdex", "spx", "lhdn", "kwsp", "pdrm", "jpj", "bnm")
    /** Brand words shorter than this ("pos", "tng", "rhb") also appear in normal host names. */
    private const val MIN_WORD = 4
    private const val MAX_SIGNALS_EVIDENCE = 3

    fun signals(endpoints: EndpointSet, pkg: String?, brands: List<OfficialBrand>, registrable: ((String) -> String?)?): List<Signal> {
        val own = pkg?.let(SharedKeyCheck::developerOf)
        val checked = brands.filter { it.id in CHECKED && (own == null || it.appPackage == null || SharedKeyCheck.developerOf(it.appPackage) != own) }
        val hits = LinkedHashMap<String, Signal>()
        for (e in endpoints.all) {
            val host = e.host?.lowercase() ?: continue
            if (host in hits) continue
            val reg = registrable?.invoke(host) ?: host
            val words = host.split('.', '-', '_').filter { it.isNotEmpty() }
            val b = checked.firstOrNull { brand ->
                val official = brand.domains.any { d -> reg == d || host == d || host.endsWith(".$d") }
                !official && brand.keywords.any { k -> k.length >= MIN_WORD && words.any { w -> w == k || (k.length >= 7 && w.contains(k)) } }
            } ?: continue
            hits[host] = Signal("endpoint:fake_brand_site", e.origin, "$host looks like ${b.name} but isn't its website")
            if (hits.size >= MAX_SIGNALS_EVIDENCE) break
        }
        return hits.values.toList()
    }
}
