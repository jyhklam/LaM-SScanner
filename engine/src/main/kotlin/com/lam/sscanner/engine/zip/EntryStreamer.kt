package com.lam.sscanner.engine.zip

import com.lam.sscanner.engine.io.BudgetExceeded
import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.io.ScanBudget
import com.lam.sscanner.engine.io.SliceSource
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

/** Streams entry contents straight from the archive bytes — nothing is extracted to disk. */
class EntryStreamer(private val src: RandomAccessSource, private val budget: ScanBudget) {

    /** STORED (or unknown-method, which Android treats as stored) entries as a zero-copy view. */
    fun storedSlice(e: ZipEntryInfo): RandomAccessSource? =
        if (e.method == 8) null else SliceSource(src, e.dataOffset, e.compressedSize)

    fun open(e: ZipEntryInfo, maxBytes: Long): InputStream {
        val raw = SourceStream(SliceSource(src, e.dataOffset, e.compressedSize))
        val inflater = if (e.method == 8) Inflater(true) else null
        val body = if (inflater != null) InflaterInputStream(raw, inflater, 65536) else raw
        return CappedStream(body, maxBytes, e.name, budget, charge = e.method == 8, inflater = inflater)
    }

    fun readAll(e: ZipEntryInfo, maxBytes: Int): ByteArray {
        if (e.method != 8 && e.compressedSize > maxBytes) throw BudgetExceeded("'${e.name}' is larger than $maxBytes bytes")
        open(e, maxBytes.toLong()).use { s ->
            val out = ByteArrayOutputStream(minOf(maxOf(e.uncompressedSize, 0L), maxBytes.toLong()).toInt())
            val buf = ByteArray(65536)
            while (true) { val n = s.read(buf); if (n < 0) break; out.write(buf, 0, n) }
            return out.toByteArray()
        }
    }

    private class SourceStream(private val s: RandomAccessSource) : InputStream() {
        private var pos = 0L
        override fun read(): Int { val b = ByteArray(1); return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xff }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (pos >= s.size) return -1
            val n = s.read(pos, b, off, minOf(len.toLong(), s.size - pos).toInt())
            if (n > 0) pos += n
            return n
        }
    }

    private class CappedStream(
        private val inner: InputStream, private val max: Long, private val name: String,
        private val budget: ScanBudget, private val charge: Boolean, private val inflater: Inflater?,
    ) : InputStream() {
        private var total = 0L
        override fun read(): Int { val b = ByteArray(1); return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xff }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val n = try { inner.read(b, off, len) } catch (e: java.util.zip.ZipException) {
                throw java.io.IOException("'$name' could not be decompressed: ${e.message}")
            }
            if (n > 0) {
                total += n
                if (total > max) throw BudgetExceeded("'$name' expands beyond ${max shr 20} MB limit")
                if (charge) budget.chargeInflate(n.toLong())
            }
            return n
        }
        // InflaterInputStream doesn't end() an Inflater it was given, so release zlib's native memory here
        override fun close() { try { inner.close() } finally { inflater?.end() } }
    }
}
