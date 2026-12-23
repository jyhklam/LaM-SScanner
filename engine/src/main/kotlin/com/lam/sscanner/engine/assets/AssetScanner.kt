package com.lam.sscanner.engine.assets

import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal
import java.text.Normalizer
import kotlin.math.ln

/** Looks for hidden payloads under assets/ and res/raw/ using magic bytes and entropy of the first bytes. */
object AssetScanner {
    const val HEAD_BYTES = 1 shl 20
    private const val MIN_ENTROPY_BYTES = 4096
    private val MEDIA_EXT = setOf(
        "png", "jpg", "jpeg", "webp", "gif", "mp3", "mp4", "m4a", "aac", "ogg", "opus", "webm", "ttf", "otf", "woff", "woff2",
        "zip", "gz", "xz", "br", "zst", "7z", "jar", "flac", "wav", "pdf", "heic", "avif", "lottie", "pak", "obb",
    )

    private val MODEL_EXT = setOf("onnx", "ort", "gguf", "pt", "ptl", "mnn", "ncnn", "param")

    /** A ZIP whose first bytes name an Android manifest or code: another app carried inside this one. */
    fun looksLikeApk(head: ByteArray): Boolean = startsWith(head, 0x50, 0x4b, 0x03, 0x04) && containsAscii(head, "AndroidManifest.xml", "classes.dex")

    fun inspect(name: String, head: ByteArray): List<Signal> {
        val n = Normalizer.normalize(name, Normalizer.Form.NFKC).lowercase()
        if (!n.startsWith("assets/") && !n.startsWith("res/raw/")) return emptyList()
        val out = mutableListOf<Signal>()
        if (n.endsWith("index.android.bundle") || startsWith(head, 0xc6, 0x1f, 0xbc, 0x03)) {
            out += Signal("asset:hermes", Origin.ARCHIVE, "$name is a React Native / Hermes bundle")
        }
        when {
            startsWith(head, 'd'.code, 'e'.code, 'x'.code, '\n'.code) ->
                out += Signal("asset:hidden_payload", Origin.ARCHIVE, "$name contains Android code (DEX) under a disguised name")
            startsWith(head, 0x50, 0x4b, 0x03, 0x04) && containsAscii(head, "AndroidManifest.xml", "classes.dex") ->
                out += Signal("asset:hidden_payload", Origin.ARCHIVE, "$name is another Android app hidden inside this one")
            // Scrambled data on its own is common (compressed packs, models). It only counts together with code
            // that loads or installs something (rules HIGH_ENCRYPTED_CODE); a real hidden DEX/APK is caught above.
            head.size >= MIN_ENTROPY_BYTES && !isKnownMedia(n, head) && !isKnownCompressed(n, head) && entropy(head) > 7.5 ->
                out += Signal("asset:high_entropy", Origin.ARCHIVE, "$name looks scrambled or encrypted (entropy %.2f)".format(entropy(head)))
        }
        return out
    }

    /** Formats recognised by their first bytes (so a payload can't pass just by its name), plus ML model files. */
    private fun isKnownCompressed(n: String, h: ByteArray): Boolean =
        startsWith(h, 'p'.code, 'r'.code, 'o'.code, 0) || startsWith(h, 'p'.code, 'r'.code, 'm'.code, 0) || // ART baseline profiles
            (h.size >= 8 && h[4] == 'T'.code.toByte() && h[5] == 'F'.code.toByte() && h[6] == 'L'.code.toByte() && h[7] == '3'.code.toByte()) ||
            startsWith(h, 0x28, 0xb5, 0x2f, 0xfd) || startsWith(h, 0xfd, 0x37, 0x7a, 0x58, 0x5a, 0) || startsWith(h, 0x1f, 0x8b) ||
            startsWith(h, 0x04, 0x22, 0x4d, 0x18) || startsWith(h, 'B'.code, 'Z'.code, 'h'.code) ||
            startsWith(h, 0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c) || startsWith(h, 0x50, 0x4b, 0x03, 0x04) ||
            MODEL_EXT.any { n.endsWith(".$it") }

    fun entropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = IntArray(256)
        bytes.forEach { counts[it.toInt() and 0xff]++ }
        var h = 0.0
        for (c in counts) if (c > 0) { val p = c.toDouble() / bytes.size; h -= p * ln(p) / ln(2.0) }
        return h
    }

    private fun isKnownMedia(name: String, h: ByteArray): Boolean {
        if (name.substringAfterLast('.', "") in MEDIA_EXT) return true
        return startsWith(h, 0x89, 0x50, 0x4e, 0x47) || startsWith(h, 0xff, 0xd8, 0xff) || startsWith(h, 0x47, 0x49, 0x46) ||
            startsWith(h, 0x52, 0x49, 0x46, 0x46) || startsWith(h, 0x4f, 0x67, 0x67, 0x53) || startsWith(h, 0x49, 0x44, 0x33) ||
            startsWith(h, 0x1f, 0x8b) || startsWith(h, 0x50, 0x4b) || startsWith(h, 0xfd, 0x37, 0x7a, 0x58) ||
            startsWith(h, 0x28, 0xb5, 0x2f, 0xfd) || startsWith(h, 0x00, 0x01, 0x00, 0x00) || startsWith(h, 0x4f, 0x54, 0x54, 0x4f) ||
            startsWith(h, 0x77, 0x4f, 0x46) || startsWith(h, 0x66, 0x4c, 0x61, 0x43) || startsWith(h, 0x25, 0x50, 0x44, 0x46) ||
            (h.size > 8 && h[4] == 'f'.code.toByte() && h[5] == 't'.code.toByte() && h[6] == 'y'.code.toByte() && h[7] == 'p'.code.toByte())
    }

    private fun startsWith(b: ByteArray, vararg sig: Int) = b.size >= sig.size && sig.indices.all { (b[it].toInt() and 0xff) == sig[it] }

    private fun containsAscii(b: ByteArray, vararg needles: String): Boolean {
        val s = String(b, 0, minOf(b.size, 65536), Charsets.ISO_8859_1)
        return needles.any { it in s }
    }
}
