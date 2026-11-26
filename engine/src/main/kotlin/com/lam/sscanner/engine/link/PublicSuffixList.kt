package com.lam.sscanner.engine.link

import java.net.IDN

/** Public Suffix List matcher (ICANN + private sections, wildcards and exceptions). Pure string work. */
class PublicSuffixList(text: String) {
    private val rules = HashSet<String>()
    private val exceptions = HashSet<String>()

    init {
        text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("//") }.forEach { raw ->
            val line = raw.substringBefore(' ')
            val exc = line.startsWith("!")
            val body = line.removePrefix("!")
            val ascii = try {
                body.split('.').joinToString(".") { if (it == "*") it else IDN.toASCII(it, IDN.ALLOW_UNASSIGNED).lowercase() }
            } catch (e: Exception) { return@forEach }
            if (exc) exceptions += ascii else rules += ascii
        }
    }

    fun publicSuffix(asciiHost: String): String {
        val labels = asciiHost.lowercase().trimEnd('.').split('.')
        for (i in labels.indices) {
            val cand = labels.subList(i, labels.size).joinToString(".")
            if (cand in exceptions) return labels.subList(i + 1, labels.size).joinToString(".")
            if (cand in rules) return cand
            if (i + 1 < labels.size && "*." + labels.subList(i + 1, labels.size).joinToString(".") in rules) return cand
        }
        return labels.last()
    }

    /** The domain someone registered (e.g. `maybank2u.com.my`), or null if the host is itself a public suffix. */
    fun registrableDomain(asciiHost: String): String? {
        val host = asciiHost.lowercase().trimEnd('.')
        if (host.isEmpty()) return null
        val suffix = publicSuffix(host)
        if (host == suffix) return null
        val rest = host.removeSuffix(".$suffix")
        return rest.substringAfterLast('.') + "." + suffix
    }

    companion object {
        fun fromResource(): PublicSuffixList =
            PublicSuffixList(PublicSuffixList::class.java.getResource("/psl/public_suffix_list.dat")!!.readText())
    }
}
