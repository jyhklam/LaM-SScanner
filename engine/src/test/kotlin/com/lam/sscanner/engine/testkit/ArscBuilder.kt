package com.lam.sscanner.engine.testkit

import java.io.ByteArrayOutputStream

/** Builds a minimal resources.arsc (one package 0x7f) holding string or reference values, per language. */
class ArscBuilder(private val utf16: Boolean = false) {
    private class E(val resId: Int, val value: String?, val ref: Int?, val lang: String?)
    private val entries = mutableListOf<E>()

    /** [lang] null = default configuration. */
    fun string(resId: Int, value: String, lang: String? = null) = apply { entries += E(resId, value, null, lang) }
    fun ref(resId: Int, target: Int, lang: String? = null) = apply { entries += E(resId, null, target, lang) }

    fun build(): ByteArray {
        val strings = entries.mapNotNull { it.value }.distinct()
        val typeIds = entries.map { (it.resId ushr 16) and 0xff }.distinct().sorted()
        val keys = entries.map { Integer.toHexString(it.resId) }.distinct()
        val typePool = pool((1..typeIds.max()).map { "t$it" }, false)
        val keyPool = pool(keys, false)
        val body = Le()
        for (t in typeIds) {
            val inType = entries.filter { (it.resId ushr 16) and 0xff == t }
            val count = inType.maxOf { it.resId and 0xffff } + 1
            body.chunk(0x0202, 16) { u8(t); u8(0); u16(0); u32(count); repeat(count) { u32(0) } }
            for (lang in inType.map { it.lang }.distinct()) {
                val es = inType.filter { it.lang == lang }
                val hs = 20 + 64
                val entriesStart = hs + 4 * count
                val data = Le()
                val offsets = IntArray(count) { -1 }
                for (e in es) {
                    offsets[e.resId and 0xffff] = data.size()
                    data.u16(8); data.u16(0); data.u32(keys.indexOf(Integer.toHexString(e.resId)))
                    data.u16(8); data.u8(0)
                    if (e.value != null) { data.u8(0x03); data.u32(strings.indexOf(e.value)) } else { data.u8(0x01); data.u32(e.ref!!) }
                }
                body.chunk(0x0201, hs) {
                    u8(t); u8(0); u16(0); u32(count); u32(entriesStart)
                    val cfg = ByteArray(64); cfg[0] = 64
                    if (lang != null) { cfg[8] = lang[0].code.toByte(); cfg[9] = lang[1].code.toByte() }
                    write(cfg)
                    offsets.forEach { u32(it) }
                    write(data.toByteArray())
                }
            }
        }
        val pkg = Le().apply {
            chunk(0x0200, 288) {
                u32(0x7f); write(ByteArray(256)); u32(288); u32(typeIds.max()); u32(288 + typePool.size); u32(keys.size); u32(0)
                write(typePool); write(keyPool); write(body.toByteArray())
            }
        }.toByteArray()
        val global = pool(strings, utf16)
        return Le().apply { chunk(0x0002, 12) { u32(1); write(global); write(pkg) } }.toByteArray()
    }

    private fun pool(items: List<String>, utf16: Boolean): ByteArray {
        val data = Le()
        val offs = items.map { s ->
            val o = data.size()
            if (utf16) { data.u16(s.length); s.forEach { data.u16(it.code) }; data.u16(0) }
            else { val b = s.toByteArray(Charsets.UTF_8); data.u8(s.length); data.u8(b.size); data.write(b); data.u8(0) }
            o
        }
        while (data.size() % 4 != 0) data.u8(0)
        return Le().apply {
            chunk(0x0001, 28) {
                u32(items.size); u32(0); u32(if (utf16) 0 else 0x100); u32(28 + 4 * items.size); u32(0)
                offs.forEach { u32(it) }; write(data.toByteArray())
            }
        }.toByteArray()
    }

    private class Le : ByteArrayOutputStream() {
        fun u8(v: Int) = write(v and 0xff)
        fun u16(v: Int) { u8(v); u8(v shr 8) }
        fun u32(v: Int) { u16(v); u16(v shr 16) }
        /** Writes a chunk: type, header size, total size, then [body] (header rest + payload). */
        fun chunk(type: Int, headerSize: Int, body: Le.() -> Unit) {
            val b = Le().apply(body).toByteArray()
            u16(type); u16(headerSize); u32(8 + b.size); write(b)
        }
    }
}
