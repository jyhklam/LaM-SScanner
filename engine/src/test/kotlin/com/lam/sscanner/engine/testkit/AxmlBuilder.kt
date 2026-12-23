package com.lam.sscanner.engine.testkit

import java.io.ByteArrayOutputStream

/** Minimal binary-XML (AXML) encoder for building test manifests. */
class AxmlBuilder {
    data class Attr(val name: String, val value: Any, val resId: Int? = ANDROID_IDS[name], val android: Boolean = name != "package")
    /** A resource reference value (`@0x7f…`), like a real `android:label="@string/app_name"`. */
    data class Ref(val id: Int)
    class El(val name: String, val attrs: List<Attr> = emptyList(), val children: List<El> = emptyList())

    var corruptStringIndex = false
    var overrunChunk = false

    fun build(root: El): ByteArray {
        val attrNames = linkedMapOf<String, Int?>()
        fun collect(e: El) { e.attrs.forEach { if (it.name !in attrNames) attrNames[it.name] = it.resId }; e.children.forEach(::collect) }
        collect(root)
        // attribute names that have resource ids must come first (resource map indexes the pool)
        val withIds = attrNames.filter { it.value != null }.keys.toList()
        val strings = mutableListOf<String>()
        withIds.forEach { strings += it }
        fun idx(s: String): Int { val i = strings.indexOf(s); if (i >= 0) return i; strings += s; return strings.size - 1 }
        attrNames.keys.forEach { idx(it) }
        val ns = idx(ANDROID_NS); val pfx = idx("android")
        val body = ByteArrayOutputStream()
        body.chunk(0x0100, 16) { line(); u32(pfx); u32(ns) }
        fun emit(e: El) {
            body.chunk(0x0102, 16) {
                line(); u32(-1); u32(idx(e.name)); u16(20); u16(20); u16(e.attrs.size); u16(0); u16(0); u16(0)
                for (a in e.attrs) {
                    val nameIdx = if (corruptStringIndex) 9999 else idx(a.name)
                    u32(if (a.android) ns else -1); u32(nameIdx)
                    when (val v = a.value) {
                        is String -> { val si = idx(v); u32(si); u16(8); write(0); write(0x03); u32(si) }
                        is Boolean -> { u32(-1); u16(8); write(0); write(0x12); u32(if (v) -1 else 0) }
                        is Int -> { u32(-1); u16(8); write(0); write(0x10); u32(v) }
                        is Ref -> { u32(-1); u16(8); write(0); write(0x01); u32(v.id) }
                        else -> error("bad attr")
                    }
                }
            }
            e.children.forEach(::emit)
            body.chunk(0x0103, 16) { line(); u32(-1); u32(idx(e.name)) }
        }
        emit(root)
        body.chunk(0x0101, 16) { line(); u32(pfx); u32(ns) }

        val pool = ByteArrayOutputStream()
        val data = ByteArrayOutputStream()
        val offsets = strings.map { s ->
            val o = data.size(); data.u16(s.length); s.forEach { data.u16(it.code) }; data.u16(0); o
        }
        while (data.size() % 4 != 0) data.write(0)
        val start = 28 + 4 * strings.size
        pool.chunk(0x0001, 28) {
            u32(strings.size); u32(0); u32(0); u32(start); u32(0); offsets.forEach { u32(it) }; write(data.toByteArray())
        }
        val resMap = ByteArrayOutputStream()
        resMap.chunk(0x0180, 8) { withIds.forEach { u32(attrNames[it]!!) } }

        val content = pool.toByteArray() + resMap.toByteArray() + body.toByteArray()
        val out = ByteArrayOutputStream()
        out.u16(0x0003); out.u16(8); out.u32(8 + content.size + if (overrunChunk) 5000 else 0); out.write(content)
        val bytes = out.toByteArray()
        if (overrunChunk) {
            // make the string pool claim to be far larger than the file
            val p = 8; val big = 100000
            for (k in 0 until 4) bytes[p + 4 + k] = ((big shr (8 * k)) and 0xff).toByte()
        }
        return bytes
    }

    private fun ByteArrayOutputStream.chunk(type: Int, headerSize: Int, body: ByteArrayOutputStream.() -> Unit) {
        val b = ByteArrayOutputStream().apply(body).toByteArray()
        u16(type); u16(headerSize); u32(8 + b.size); write(b)
    }
    private fun ByteArrayOutputStream.line() { u32(1); u32(-1) }

    companion object {
        const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
        val ANDROID_IDS = mapOf(
            "name" to 0x01010003, "exported" to 0x01010010, "permission" to 0x01010006,
            "versionCode" to 0x0101021b, "versionName" to 0x0101021c, "minSdkVersion" to 0x0101020c,
            "targetSdkVersion" to 0x01010270, "debuggable" to 0x0101000f, "allowBackup" to 0x01010280,
            "usesCleartextTraffic" to 0x010104ec, "value" to 0x01010024, "targetActivity" to 0x01010202,
            "resource" to 0x01010025, "label" to 0x01010001,
        )

        fun el(name: String, vararg attrs: Pair<String, Any>, children: List<El> = emptyList()) =
            El(name, attrs.map { Attr(it.first, it.second) }, children)

        /** Convenience manifest: package, permissions, application children. */
        fun manifest(pkg: String, perms: List<String> = emptyList(), appAttrs: List<Pair<String, Any>> = emptyList(),
                     components: List<El> = emptyList(), targetSdk: Int = 34): ByteArray =
            AxmlBuilder().build(
                el("manifest", "package" to pkg, "versionCode" to 3, "versionName" to "1.0",
                    children = listOf(el("uses-sdk", "minSdkVersion" to 26, "targetSdkVersion" to targetSdk)) +
                        perms.map { el("uses-permission", "name" to it) } +
                        listOf(El("application", appAttrs.map { Attr(it.first, it.second) }, components)))
            )

        fun launcher(name: String) = el("activity", "name" to name, "exported" to true, children = listOf(
            el("intent-filter", children = listOf(el("action", "name" to "android.intent.action.MAIN"),
                el("category", "name" to "android.intent.category.LAUNCHER")))))
    }
}

