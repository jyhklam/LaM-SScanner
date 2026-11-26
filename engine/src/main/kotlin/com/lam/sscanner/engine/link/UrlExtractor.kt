package com.lam.sscanner.engine.link

/** Pulls links out of shared message text. Bounded: 100 000 chars of input, at most [max] links. */
object UrlExtractor {
    private const val MAX_INPUT = 100_000
    private val URL = Regex(
        """(?i)(?:\b[a-z][a-z0-9+.\-]{1,20}://\S+|\b(?:intent|javascript|market|tg|whatsapp|sms|smsto|mailto|tel|data):\S+|\bwww\.[^\s/]+\S*)"""
    )
    private const val TRAILING = ").,;:!?'\"»>]}”’"

    fun extract(text: String, max: Int = 20): List<String> {
        val input = if (text.length > MAX_INPUT) text.substring(0, MAX_INPUT) else text
        val out = LinkedHashSet<String>()
        for (m in URL.findAll(input)) {
            var u = m.value
            while (u.isNotEmpty() && u.last() in TRAILING) u = u.dropLast(1)
            if (u.isEmpty()) continue
            if (u.startsWith("www.", ignoreCase = true)) u = "https://$u" // browsers upgrade bare www. hosts; don't blame the site for our prefix
            out += u
            if (out.size >= max) break
        }
        return out.toList()
    }
}
