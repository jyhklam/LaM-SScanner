package com.lam.sscanner.engine.zip

import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.io.TruncatedException
import com.lam.sscanner.engine.io.readFully
import com.lam.sscanner.engine.io.u16
import com.lam.sscanner.engine.io.u32
import com.lam.sscanner.engine.io.u64

/** Reads ZIP structures directly (no java.util.zip.ZipFile) and cross-checks LFH vs CDFH. */
object RawZipInspector {
    private const val EOCD = 0x06054b50L
    private const val CDFH = 0x02014b50L
    private const val LFH = 0x04034b50L
    private const val Z64_LOC = 0x07064b50L
    private const val Z64_EOCD = 0x06064b50L
    private const val MAX_TAIL = 22 + 65535

    fun inspect(src: RandomAccessSource, maxEntries: Int = 200_000): ZipInspection {
        val tamper = mutableListOf<String>()
        val entries = mutableListOf<ZipEntryInfo>()
        return try {
            val eocds = findEocds(src)
            if (eocds.isEmpty()) return ZipInspection(emptyList(), emptyList(), "no end-of-central-directory record (not a complete ZIP)")
            val eocd = eocds.first()
            if (eocds.size > 1) tamper += "multiple end-of-central-directory records (${eocds.size})"

            var count = src.u16(eocd + 10).toLong()
            var cdSize = src.u32(eocd + 12)
            var cdOffset = src.u32(eocd + 16)
            if (count == 0xffffL || cdSize == 0xffffffffL || cdOffset == 0xffffffffL) {
                val loc = eocd - 20
                if (loc < 0 || src.u32(loc) != Z64_LOC) return ZipInspection(emptyList(), tamper, "ZIP64 locator missing")
                val rec = src.u64(loc + 8)
                if (rec < 0 || rec + 56 > src.size || src.u32(rec) != Z64_EOCD) return ZipInspection(emptyList(), tamper, "ZIP64 record missing")
                count = src.u64(rec + 32); cdSize = src.u64(rec + 40); cdOffset = src.u64(rec + 48)
            }
            if (count > maxEntries) return ZipInspection(emptyList(), tamper, "too many entries ($count)")
            if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > src.size) {
                return ZipInspection(emptyList(), tamper, "central directory lies outside the file")
            }

            var p = cdOffset
            val seen = HashSet<String>()
            for (i in 0 until count) {
                if (src.u32(p) != CDFH) return ZipInspection(entries, tamper, "central directory entry $i is damaged")
                val flags = src.u16(p + 8)
                val method = src.u16(p + 10)
                val crc = src.u32(p + 16)
                var csize = src.u32(p + 20)
                var usize = src.u32(p + 24)
                val nameLen = src.u16(p + 28)
                val extraLen = src.u16(p + 30)
                val commentLen = src.u16(p + 32)
                var lfhOff = src.u32(p + 42)
                val name = String(src.readFully(p + 46, nameLen), Charsets.UTF_8)
                if (csize == 0xffffffffL || usize == 0xffffffffL || lfhOff == 0xffffffffL) {
                    val z = zip64Extra(src.readFully(p + 46 + nameLen, extraLen), usize, csize, lfhOff)
                    usize = z[0]; csize = z[1]; lfhOff = z[2]
                }
                p += 46L + nameLen + extraLen + commentLen

                if (!seen.add(name)) tamper += "duplicate entry name '$name'"
                if (method != 0 && method != 8) tamper += "unknown compression method $method on '$name'"

                if (lfhOff < 0 || lfhOff + 30 > src.size || src.u32(lfhOff) != LFH) {
                    return ZipInspection(entries, tamper, "local header missing for '$name'")
                }
                val lMethod = src.u16(lfhOff + 8)
                val lCsize = src.u32(lfhOff + 18)
                val lUsize = src.u32(lfhOff + 22)
                val lNameLen = src.u16(lfhOff + 26)
                val lExtraLen = src.u16(lfhOff + 28)
                val lName = String(src.readFully(lfhOff + 30, lNameLen), Charsets.UTF_8)
                if (lMethod != method) tamper += "compression method differs for '$name' (local $lMethod, central $method)"
                if (lName != name) tamper += "entry name differs (local '$lName', central '$name')"
                if (flags and 0x8 == 0 && lCsize != 0xffffffffL && (lCsize != csize || lUsize != usize)) {
                    tamper += "size differs for '$name' (local $lCsize/$lUsize, central $csize/$usize)"
                }
                val dataOffset = lfhOff + 30 + lNameLen + lExtraLen
                if (dataOffset + csize > src.size) return ZipInspection(entries, tamper, "data for '$name' runs past end of file")
                entries += ZipEntryInfo(name, method, csize, usize, lfhOff, dataOffset, flags, crc)
            }

            val sorted = entries.sortedBy { it.lfhOffset }
            for (k in 1 until sorted.size) {
                val prev = sorted[k - 1]
                if (sorted[k].lfhOffset < prev.dataOffset + prev.compressedSize) {
                    tamper += "entries overlap ('${prev.name}' and '${sorted[k].name}')"
                }
            }
            ZipInspection(entries, tamper.distinct(), null)
        } catch (e: TruncatedException) {
            ZipInspection(entries, tamper.distinct(), "archive ends unexpectedly (${e.message})")
        }
    }

    /** Offsets of EOCD records that parse consistently, nearest to the end first. */
    private fun findEocds(src: RandomAccessSource): List<Long> {
        if (src.size < 22) return emptyList()
        val tailLen = minOf(src.size, MAX_TAIL.toLong()).toInt()
        val start = src.size - tailLen
        val tail = src.readFully(start, tailLen)
        val found = mutableListOf<Long>()
        for (i in tailLen - 22 downTo 0) {
            if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4b.toByte() && tail[i + 2] == 5.toByte() && tail[i + 3] == 6.toByte()) {
                val pos = start + i
                val commentLen = src.u16(pos + 20)
                if (pos + 22 + commentLen > src.size) continue
                val cdSize = src.u32(pos + 12); val cdOff = src.u32(pos + 16)
                val z64 = cdOff == 0xffffffffL || cdSize == 0xffffffffL
                // A genuine EOCD sits right after its central directory, which starts with a CDFH signature.
                // EOCDs of STORED inner zips/jars don't satisfy this, so they are not counted.
                val empty = cdSize == 0L && cdOff == pos
                val consistent = cdOff + cdSize == pos && cdOff + 4 <= src.size && (empty || src.u32(cdOff) == CDFH)
                if (z64 || consistent) found += pos
            }
        }
        return found
    }

    private fun zip64Extra(extra: ByteArray, usize: Long, csize: Long, off: Long): LongArray {
        val out = longArrayOf(usize, csize, off)
        var i = 0
        while (i + 4 <= extra.size) {
            val id = (extra[i].toInt() and 0xff) or ((extra[i + 1].toInt() and 0xff) shl 8)
            val len = (extra[i + 2].toInt() and 0xff) or ((extra[i + 3].toInt() and 0xff) shl 8)
            if (id == 1) {
                var q = i + 4
                fun next(): Long { val v = com.lam.sscanner.engine.io.le(extra, q, 8); q += 8; return v }
                if (usize == 0xffffffffL && q + 8 <= extra.size) out[0] = next()
                if (csize == 0xffffffffL && q + 8 <= extra.size) out[1] = next()
                if (off == 0xffffffffL && q + 8 <= extra.size) out[2] = next()
                break
            }
            i += 4 + len
        }
        return out
    }
}
