package com.lam.sscanner.engine.testkit

import java.io.ByteArrayOutputStream
import java.util.zip.CRC32
import java.util.zip.Deflater

/** Writes ZIP files byte by byte so tests can forge header contradictions (BadPack). */
class ZipBuilder {
    class Entry(
        val name: String,
        val data: ByteArray,
        val method: Int = 8,
        var lfhMethod: Int? = null,
        var lfhCompressedSize: Long? = null,
        var lfhName: String? = null,
        var flags: Int = 0,
        var writeZeroLfhSizes: Boolean = false,
        var fakeUncompressedSize: Long? = null,
    )

    private val entries = mutableListOf<Entry>()
    var zip64 = false

    fun add(name: String, data: ByteArray, method: Int = 8, cfg: Entry.() -> Unit = {}): ZipBuilder {
        entries += Entry(name, data, method).apply(cfg); return this
    }

    fun add(name: String, text: String, method: Int = 8, cfg: Entry.() -> Unit = {}) = add(name, text.toByteArray(), method, cfg)

    fun build(): ByteArray {
        val out = ByteArrayOutputStream()
        val cd = ByteArrayOutputStream()
        for (e in entries) {
            val crc = CRC32().apply { update(e.data) }.value
            val payload = if (e.method == 8) deflate(e.data) else e.data
            val offset = out.size().toLong()
            val lname = (e.lfhName ?: e.name).toByteArray()
            out.u32(0x04034b50); out.u16(20); out.u16(e.flags); out.u16(e.lfhMethod ?: e.method); out.u16(0); out.u16(0)
            if (e.writeZeroLfhSizes) { out.u32(0); out.u32(0); out.u32(0) } else {
                out.u32(crc); out.u32(e.lfhCompressedSize ?: payload.size.toLong()); out.u32(e.fakeUncompressedSize ?: e.data.size.toLong())
            }
            out.u16(lname.size); out.u16(0); out.write(lname); out.write(payload)
            val cname = e.name.toByteArray()
            cd.u32(0x02014b50); cd.u16(20); cd.u16(20); cd.u16(e.flags); cd.u16(e.method); cd.u16(0); cd.u16(0)
            cd.u32(crc); cd.u32(payload.size.toLong()); cd.u32(e.fakeUncompressedSize ?: e.data.size.toLong())
            cd.u16(cname.size); cd.u16(0); cd.u16(0); cd.u16(0); cd.u16(0); cd.u32(0); cd.u32(offset); cd.write(cname)
        }
        val cdOffset = out.size().toLong()
        val cdBytes = cd.toByteArray()
        out.write(cdBytes)
        if (zip64) {
            val z64 = out.size().toLong()
            out.u32(0x06064b50); out.u64(44); out.u16(45); out.u16(45); out.u32(0); out.u32(0)
            out.u64(entries.size.toLong()); out.u64(entries.size.toLong()); out.u64(cdBytes.size.toLong()); out.u64(cdOffset)
            out.u32(0x07064b50); out.u32(0); out.u64(z64); out.u32(1)
            out.u32(0x06054b50); out.u16(0); out.u16(0); out.u16(0xffff); out.u16(0xffff)
            out.u32(0xffffffffL); out.u32(0xffffffffL); out.u16(0)
        } else {
            out.u32(0x06054b50); out.u16(0); out.u16(0); out.u16(entries.size); out.u16(entries.size)
            out.u32(cdBytes.size.toLong()); out.u32(cdOffset); out.u16(0)
        }
        return out.toByteArray()
    }

    companion object {
        fun deflate(b: ByteArray): ByteArray {
            val d = Deflater(Deflater.DEFAULT_COMPRESSION, true); d.setInput(b); d.finish()
            val o = ByteArrayOutputStream(); val buf = ByteArray(8192)
            while (!d.finished()) o.write(buf, 0, d.deflate(buf))
            d.end(); return o.toByteArray()
        }
    }
}

fun ByteArrayOutputStream.u16(v: Int) { write(v and 0xff); write((v shr 8) and 0xff) }
fun ByteArrayOutputStream.u32(v: Long) { for (i in 0 until 4) write(((v shr (8 * i)) and 0xff).toInt()) }
fun ByteArrayOutputStream.u32(v: Int) = u32(v.toLong())
fun ByteArrayOutputStream.u64(v: Long) { for (i in 0 until 8) write(((v shr (8 * i)) and 0xff).toInt()) }
