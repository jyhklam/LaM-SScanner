package com.lam.sscanner.engine.axml

sealed interface ArscLookup {
    data class Found(val value: String) : ArscLookup
    data class NotFound(val reason: String) : ArscLookup
}

/**
 * Looks up one string resource (the app's name) in resources.arsc. Every offset is checked against the
 * array; anything malformed is "not found", never an exception. Order: default configuration, then
 * English, then the first configuration that has the entry.
 */
object ArscStrings {
    const val MAX_BYTES = 32 shl 20
    private const val MAX_REF_HOPS = 2
    private const val MAX_CHUNKS = 100_000
    private const val MALFORMED = "resources table is malformed"

    fun resolve(arsc: ByteArray, resId: Int): ArscLookup =
        try { Table(arsc).resolve(resId, 0) } catch (e: Malformed) { ArscLookup.NotFound(MALFORMED) } catch (e: RuntimeException) { ArscLookup.NotFound(MALFORMED) }

    private class Malformed : RuntimeException()

    private class Candidate(val isDefault: Boolean, val lang: String, val type: Int, val data: Int)

    private class Table(val b: ByteArray) {
        private var globalPool = -1
        private val packages = mutableMapOf<Int, Int>() // package id -> chunk offset

        init {
            if (u16(0) != 0x0002) throw Malformed()
            val end = chunkEnd(0, b.size)
            forEachChunk(u16(2), end) { off, type ->
                when (type) {
                    0x0001 -> if (globalPool < 0) globalPool = off
                    0x0200 -> packages.getOrPut(u32(off + 8)) { off }
                }
            }
        }

        fun resolve(resId: Int, hops: Int): ArscLookup {
            val pkgOff = packages[resId ushr 24] ?: return ArscLookup.NotFound("app name not found in resources")
            val typeId = (resId ushr 16) and 0xff
            val index = resId and 0xffff
            val found = mutableListOf<Candidate>()
            forEachChunk(pkgOff + u16(pkgOff + 2), chunkEnd(pkgOff, b.size)) { off, type ->
                if (type == 0x0201 && u8(off + 8) == typeId) entry(off, index)?.let(found::add)
            }
            val pick = found.firstOrNull { it.isDefault } ?: found.firstOrNull { it.lang == "en" } ?: found.firstOrNull()
                ?: return ArscLookup.NotFound("app name not found in resources")
            return when (pick.type) {
                0x03 -> if (globalPool < 0) throw Malformed() else ArscLookup.Found(string(globalPool, pick.data))
                0x01 -> if (hops >= MAX_REF_HOPS) ArscLookup.NotFound("app name points to itself") else resolve(pick.data, hops + 1)
                else -> ArscLookup.NotFound("app name isn't text")
            }
        }

        private fun entry(off: Int, index: Int): Candidate? {
            val hs = u16(off + 2)
            val end = chunkEnd(off, b.size)
            val flags = u8(off + 9)
            val count = u32(off + 12)
            val entriesStart = u32(off + 16)
            if (count < 0 || entriesStart < 0 || entriesStart > end - off) throw Malformed()
            // the offset table must sit between the header and the entries; this also bounds every loop below
            val tableBytes = if (flags and 0x02 != 0 && flags and 0x01 == 0) 2L * count else 4L * count
            if (hs + tableBytes > entriesStart) throw Malformed()
            val cfg = off + 20
            val cfgSize = u32(cfg)
            if (cfgSize < 4 || cfgSize > hs - 20) throw Malformed()
            var isDefault = true
            for (i in 4 until cfgSize) if (u8(cfg + i) != 0) { isDefault = false; break }
            val lang = if (cfgSize >= 10) String(charArrayOf(u8(cfg + 8).toChar(), u8(cfg + 9).toChar())) else ""
            val rel: Int = when {
                flags and 0x01 != 0 -> { // sparse: (u16 index, u16 offset/4) pairs
                    var r = -1
                    for (i in 0 until count) { val p = off + hs + 4 * i; if (u16(p) == index) { r = u16(p + 2) * 4; break } }
                    r
                }
                flags and 0x02 != 0 -> { if (index >= count) return null; val v = u16(off + hs + 2 * index); if (v == 0xffff) -1 else v * 4 }
                else -> { if (index >= count) return null; u32(off + hs + 4 * index) }
            }
            if (rel == -1) return null
            if (rel < 0) throw Malformed()
            val e = off + entriesStart + rel
            if (e < off || e + 8 > end) throw Malformed()
            val eFlags = u16(e + 2)
            return when {
                eFlags and 0x0008 != 0 -> Candidate(isDefault, lang, eFlags ushr 8, u32(e + 4)) // compact entry
                eFlags and 0x0001 != 0 -> null // complex (bag), not a plain string
                else -> {
                    val v = e + u16(e)
                    if (v + 8 > end) throw Malformed()
                    Candidate(isDefault, lang, u8(v + 3), u32(v + 4))
                }
            }
        }

        private fun string(pool: Int, idx: Int): String {
            val hs = u16(pool + 2)
            val end = chunkEnd(pool, b.size)
            val count = u32(pool + 8)
            val utf8 = u32(pool + 16) and 0x100 != 0
            val start = u32(pool + 20)
            if (idx < 0 || idx >= count || start < 0) throw Malformed()
            val rel = u32(pool + hs + 4 * idx)
            if (rel < 0) throw Malformed()
            var p = pool + start + rel
            if (p < pool || p >= end) throw Malformed()
            val s = if (utf8) {
                p += if (u8(p) and 0x80 != 0) 2 else 1 // character count
                var n = u8(p); p++
                if (n and 0x80 != 0) { n = ((n and 0x7f) shl 8) or u8(p); p++ }
                if (p + n > end) throw Malformed()
                String(b, p, n, Charsets.UTF_8)
            } else {
                var n = u16(p); p += 2
                if (n and 0x8000 != 0) { n = ((n and 0x7fff) shl 16) or u16(p); p += 2 }
                if (n < 0 || p.toLong() + 2L * n > end) throw Malformed()
                String(b, p, 2 * n, Charsets.UTF_16LE)
            }
            return s.take(200)
        }

        private inline fun forEachChunk(from: Int, end: Int, visit: (Int, Int) -> Unit) {
            var off = from
            var n = 0
            while (off + 8 <= end) {
                if (++n > MAX_CHUNKS) throw Malformed()
                val next = chunkEnd(off, end)
                visit(off, u16(off))
                off = next
            }
        }

        private fun chunkEnd(off: Int, limit: Int): Int {
            val hs = u16(off + 2)
            val size = u32(off + 4)
            if (hs < 8 || size < hs || size > limit - off) throw Malformed()
            return off + size
        }

        fun u8(o: Int): Int { if (o < 0 || o >= b.size) throw Malformed(); return b[o].toInt() and 0xff }
        fun u16(o: Int): Int = u8(o) or (u8(o + 1) shl 8)
        fun u32(o: Int): Int = u16(o) or (u16(o + 2) shl 16)
    }
}
