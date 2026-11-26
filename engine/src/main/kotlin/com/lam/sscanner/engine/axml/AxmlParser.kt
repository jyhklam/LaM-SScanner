package com.lam.sscanner.engine.axml

data class XmlElement(val name: String, val attrs: Map<String, String>, val children: List<XmlElement>) {
    fun child(name: String) = children.firstOrNull { it.name == name }
    fun all(name: String): List<XmlElement> = children.filter { it.name == name }
    fun walk(): Sequence<XmlElement> = sequence { yield(this@XmlElement); children.forEach { yieldAll(it.walk()) } }
}

sealed interface AxmlResult {
    data class Ok(val root: XmlElement) : AxmlResult
    /** A provable structural contradiction (manifest bomb / anti-parser trick). */
    data class Tamper(val reason: String) : AxmlResult
    /** Could not finish for a reason that is not proof of tampering. */
    data class Incomplete(val reason: String) : AxmlResult
}

/** Bounded parser for Android binary XML (AndroidManifest.xml and res/xml/ files). */
object AxmlParser {
    private const val RES_XML = 0x0003
    private const val STRING_POOL = 0x0001
    private const val RES_MAP = 0x0180
    private const val START_NS = 0x0100
    private const val END_NS = 0x0101
    private const val START_EL = 0x0102
    private const val END_EL = 0x0103
    private const val TEXT = 0x0104
    const val MAX_BYTES = 4 shl 20

    /** Well-known android: attribute resource ids. Android resolves attributes by id, not by name string. */
    private val ATTR_IDS = mapOf(
        0x01010003 to "name", 0x01010010 to "exported", 0x01010006 to "permission",
        0x0101021b to "versionCode", 0x0101021c to "versionName", 0x0101020c to "minSdkVersion",
        0x01010270 to "targetSdkVersion", 0x0101000f to "debuggable", 0x01010280 to "allowBackup",
        0x010104ec to "usesCleartextTraffic", 0x01010024 to "value", 0x01010202 to "targetActivity",
        0x01010025 to "resource", 0x01010001 to "label", 0x01010002 to "icon", 0x01010000 to "theme",
        0x010103e8 to "category", 0x0101026c to "description", 0x01010220 to "enabled",
        0x01010021 to "authorities", 0x01010017 to "process",
    )

    private class Bad(val tamper: Boolean, msg: String) : Exception(msg)

    fun parse(bytes: ByteArray, maxDepth: Int = 64, maxNodes: Int = 100_000): AxmlResult {
        if (bytes.size > MAX_BYTES) return AxmlResult.Incomplete("manifest larger than 4 MB")
        if (bytes.size < 8 || u16(bytes, 0) != RES_XML) return AxmlResult.Incomplete("not a binary XML file")
        return try {
            AxmlResult.Ok(Reader(bytes, maxDepth, maxNodes).run())
        } catch (b: Bad) {
            if (b.tamper) AxmlResult.Tamper(b.message!!) else AxmlResult.Incomplete(b.message!!)
        } catch (e: IndexOutOfBoundsException) {
            AxmlResult.Tamper("binary XML structure points outside the file")
        }
    }

    private class Node(val name: String, val attrs: MutableMap<String, String>, val children: MutableList<Node> = mutableListOf()) {
        fun freeze(): XmlElement = XmlElement(name, attrs, children.map { it.freeze() })
    }

    private class Reader(val b: ByteArray, val maxDepth: Int, val maxNodes: Int) {
        var strings: Array<String?> = emptyArray()
        var stringOffsets = IntArray(0)
        var poolStart = 0; var poolEnd = 0; var utf8 = false
        var resIds = IntArray(0)
        val stack = ArrayList<Node>()
        var root: Node? = null
        var nodes = 0

        fun run(): XmlElement {
            val hdr = u16(b, 2)
            if (hdr < 8) throw Bad(true, "file header size $hdr is invalid")
            val declared = u32(b, 4)
            if (declared > b.size) throw Bad(true, "file claims ${declared} bytes but has ${b.size}")
            var p = hdr
            val end = declared
            while (p + 8 <= end) {
                val type = u16(b, p); val hs = u16(b, p + 2); val size = u32(b, p + 4)
                if (hs < 8 || size < hs) throw Bad(true, "chunk at $p has invalid header ($hs/$size)")
                if (p.toLong() + size > end) throw Bad(true, "chunk at $p overruns the file")
                when (type) {
                    STRING_POOL -> pool(p, hs, size)
                    RES_MAP -> resIds = IntArray((size - hs) / 4) { u32(b, p + hs + 4 * it) }
                    START_EL -> startEl(p, hs)
                    END_EL -> endEl()
                    START_NS, END_NS, TEXT -> {}
                    else -> {} // unknown chunk types are skipped, as Android does
                }
                p += size
            }
            if (stack.isNotEmpty()) throw Bad(false, "document ended with ${stack.size} open elements")
            return (root ?: throw Bad(false, "no root element")).freeze()
        }

        fun pool(p: Int, hs: Int, size: Int) {
            val count = u32(b, p + 8)
            val flags = u32(b, p + 16)
            val sStart = u32(b, p + 20)
            if (count < 0 || count > 500_000 || p + hs + 4L * count > p + size) throw Bad(true, "string pool count $count out of range")
            utf8 = flags and 0x100 != 0
            stringOffsets = IntArray(count) { u32(b, p + hs + 4 * it) }
            poolStart = p + sStart; poolEnd = p + size
            if (sStart < 0 || poolStart > poolEnd) throw Bad(true, "string pool data offset out of range")
            strings = arrayOfNulls(count)
        }

        fun str(i: Int): String {
            if (i == -1) return ""
            if (i < 0 || i >= strings.size) throw Bad(true, "string index $i outside pool of ${strings.size}")
            strings[i]?.let { return it }
            val o = poolStart + stringOffsets[i]
            if (o < poolStart || o >= poolEnd) throw Bad(true, "string $i offset outside pool")
            val s = if (utf8) {
                var q = o
                q += if (b[q].toInt() and 0x80 != 0) 2 else 1
                var len = b[q].toInt() and 0xff
                if (len and 0x80 != 0) { len = ((len and 0x7f) shl 8) or (b[q + 1].toInt() and 0xff); q += 2 } else q += 1
                if (q + len > poolEnd) throw Bad(true, "string $i runs past pool")
                String(b, q, len, Charsets.UTF_8)
            } else {
                var len = u16(b, o); var q = o + 2
                if (len and 0x8000 != 0) { len = ((len and 0x7fff) shl 16) or u16(b, o + 2); q += 2 }
                if (q + 2L * len > poolEnd) throw Bad(true, "string $i runs past pool")
                String(b, q, len * 2, Charsets.UTF_16LE)
            }
            strings[i] = s
            return s
        }

        fun startEl(p: Int, hs: Int) {
            if (++nodes > maxNodes) throw Bad(false, "more than $maxNodes XML elements")
            if (stack.size >= maxDepth) throw Bad(false, "XML nested deeper than $maxDepth levels")
            val base = p + hs
            val name = str(u32(b, base + 4))
            val attrStart = u16(b, base + 8); val attrSize = u16(b, base + 10); val attrCount = u16(b, base + 12)
            if (attrSize < 20) throw Bad(true, "attribute size $attrSize too small")
            val attrs = LinkedHashMap<String, String>()
            for (k in 0 until attrCount) {
                val a = base + attrStart + k * attrSize
                val nameIdx = u32(b, a + 4)
                val raw = u32(b, a + 8)
                val type = b[a + 15].toInt() and 0xff
                val data = u32(b, a + 16)
                val byId = if (nameIdx in resIds.indices) ATTR_IDS[resIds[nameIdx]] else null
                val key = byId ?: str(nameIdx)
                val value = when (type) {
                    0x03 -> str(if (raw != -1) raw else data)
                    0x12 -> (data != 0).toString()
                    0x10 -> data.toString()
                    0x11 -> "0x" + Integer.toHexString(data)
                    0x01 -> "@0x" + Integer.toHexString(data)
                    else -> if (raw != -1) str(raw) else data.toString()
                }
                attrs[key] = value
            }
            val node = Node(name, attrs)
            if (stack.isEmpty()) {
                if (root != null) throw Bad(true, "second root element '$name'")
                root = node
            } else stack.last().children += node
            stack += node
        }

        fun endEl() {
            if (stack.isEmpty()) throw Bad(true, "element end without a start")
            stack.removeAt(stack.size - 1)
        }
    }

    private fun u16(b: ByteArray, p: Int) = (b[p].toInt() and 0xff) or ((b[p + 1].toInt() and 0xff) shl 8)
    private fun u32(b: ByteArray, p: Int) = u16(b, p) or (u16(b, p + 2) shl 16)
}
