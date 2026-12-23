package com.lam.sscanner.engine.identity

import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal

/** Same signing key as an app from a different developer: the usual mark of re-packed (e.g. cracked) apps. */
object SharedKeyCheck {
    /** "com.tbig.playerpro" → "com.tbig": the developer part of a package name. */
    fun developerOf(pkg: String): String = pkg.split('.').take(2).joinToString(".")

    fun signals(pkg: String, sameKeyApps: Set<String>): List<Signal> {
        val others = sameKeyApps.filter { it != pkg && developerOf(it) != developerOf(pkg) }.sorted()
        if (others.isEmpty()) return emptyList()
        val shown = others.take(5).joinToString(", ") + if (others.size > 5) " and ${others.size - 5} more" else ""
        return listOf(Signal("sign:shared_other_dev", Origin.SIGNATURE, "same signing key as $shown on this phone"))
    }
}
