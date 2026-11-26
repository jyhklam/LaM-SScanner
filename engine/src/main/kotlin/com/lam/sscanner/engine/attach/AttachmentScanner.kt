package com.lam.sscanner.engine.attach

import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.io.ScanBudget
import com.lam.sscanner.engine.io.readFully
import com.lam.sscanner.engine.report.CheckResult
import com.lam.sscanner.engine.report.CheckState
import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal
import com.lam.sscanner.engine.zip.RawZipInspector
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.text.Normalizer

class AttachmentRules(
    val dangerous: Set<String>,
    val documents: Set<String>,
    val scriptMarkers: List<String>,
    val pdfTags: List<String>,
) {
    companion object {
        fun load(json: String): AttachmentRules {
            val o = Json.parseToJsonElement(json).jsonObject
            fun list(k: String) = o[k]!!.jsonArray.map { it.jsonPrimitive.content }
            return AttachmentRules(list("dangerousExtensions").toSet(), list("documentExtensions").toSet(), list("scriptMarkers"), list("pdfActiveTags"))
        }
    }
}

data class AttachmentResult(val signals: List<Signal>, val checks: List<CheckResult>, val detectedType: String, val notes: List<String>)

/** Non-APK attachment checks: name spoofing, magic bytes vs extension, ZIP table peek and active PDF content. */
object AttachmentScanner {
    private const val PDF_MAX = 64L shl 20
    private const val WINDOW = 65536
    private const val OVERLAP = 16
    private val BIDI = Regex("[‪-‮⁦-⁩]")

    fun scan(displayName: String, src: RandomAccessSource, cfg: AttachmentRules, budget: ScanBudget): AttachmentResult {
        val signals = mutableListOf<Signal>()
        val checks = mutableListOf<CheckResult>()
        val notes = mutableListOf<String>()
        fun disguised(why: String) { if (signals.none { it.id == "attach:disguised_exec" }) signals += Signal("attach:disguised_exec", Origin.FILE, why) }

        // --- file name ---
        val name = Normalizer.normalize(displayName, Normalizer.Form.NFKC)
        if (BIDI.containsMatchIn(name)) disguised("the name hides its real extension with right-to-left characters")
        val trimmed = name.trimEnd('.', ' ', ' ', '\t')
        val parts = trimmed.split('.').map { it.trim().lowercase() }
        val ext = if (parts.size > 1) parts.last() else ""
        val prev = if (parts.size > 2) parts[parts.size - 2] else ""
        if (trimmed != name.trimEnd() && ext in cfg.dangerous) disguised("the name ends with extra dots or spaces to hide \".$ext\"")
        if (ext in cfg.dangerous && prev in cfg.documents) disguised("\"$displayName\" looks like a .$prev file but is really .$ext")
        if (Regex("""\s{4,}\.""").containsMatchIn(name) && ext in cfg.dangerous) disguised("the name is padded with spaces to hide \".$ext\"")
        checks += CheckResult("filename", CheckState.COMPLETED)

        // --- content type ---
        val head = src.readFully(0, minOf(src.size, 65536L).toInt())
        val type = detect(head, src)
        checks += CheckResult("content.type", CheckState.COMPLETED)
        val claimsDocument = ext in cfg.documents
        if (type == "WINDOWS_PROGRAM" && ext != "exe" && ext != "dll") disguised("the file is a Windows program (MZ header) named .$ext")
        if (type == "TEXT") {
            val text = String(head, Charsets.ISO_8859_1)
            val marker = cfg.scriptMarkers.firstOrNull { text.contains(it, ignoreCase = true) }
            if (marker != null) {
                if (claimsDocument && ext !in setOf("txt", "csv", "rtf")) disguised("it is named .$ext but contains script commands (\"$marker\")")
                else notes += "Contains script commands (\"$marker\")."
            }
        }

        // --- container-specific ---
        when (type) {
            "ZIP" -> {
                val z = RawZipInspector.inspect(src)
                val bad = z.entries.map { Normalizer.normalize(it.name, Normalizer.Form.NFKC).trim().trimEnd('.', ' ') }
                    .filter { n -> n.substringAfterLast('.', "").lowercase() in cfg.dangerous }
                if (bad.isNotEmpty()) signals += Signal("attach:zip_dangerous", Origin.ARCHIVE, "contains ${bad.take(5).joinToString()}")
                z.entries.filter { it.name.lowercase().endsWith(".zip") }.take(3).forEach { notes += "Contains another archive (${it.name}) that was not opened." }
                checks += if (z.incomplete == null) CheckResult("archive.peek", CheckState.COMPLETED)
                else CheckResult("archive.peek", CheckState.PARTIAL, z.incomplete)
            }
            "PDF" -> checks += pdfScan(src, cfg, budget, signals)
            "RAR", "7Z", "DISK_IMAGE", "GZIP" ->
                checks += CheckResult("archive.peek", CheckState.SKIPPED, "archive type not inspected in this version")
        }
        return AttachmentResult(signals, checks, type, notes)
    }

    private fun pdfScan(src: RandomAccessSource, cfg: AttachmentRules, budget: ScanBudget, out: MutableList<Signal>): CheckResult {
        val limit = minOf(src.size, PDF_MAX)
        val buf = ByteArray(WINDOW + OVERLAP)
        var pos = 0L
        val found = LinkedHashSet<String>()
        while (pos < limit) {
            budget.checkTime()
            val len = minOf((WINDOW + OVERLAP).toLong(), limit - pos).toInt()
            var read = 0
            while (read < len) { val n = src.read(pos + read, buf, read, len - read); if (n <= 0) break; read += n }
            val s = String(buf, 0, read, Charsets.ISO_8859_1)
            for (tag in cfg.pdfTags) {
                var i = s.indexOf(tag)
                while (i >= 0) {
                    val next = s.getOrNull(i + tag.length)
                    if (next == null || !next.isLetterOrDigit()) { found += tag; break }
                    i = s.indexOf(tag, i + 1)
                }
            }
            pos += WINDOW
        }
        if (found.isNotEmpty()) out += Signal("attach:pdf_active", Origin.FILE, "PDF contains ${found.joinToString()}")
        return if (src.size > PDF_MAX) CheckResult("pdf.active", CheckState.PARTIAL, "only the first 64 MB of the PDF were checked")
        else CheckResult("pdf.active", CheckState.COMPLETED)
    }

    fun detect(h: ByteArray, src: RandomAccessSource): String = when {
        starts(h, "%PDF-") -> "PDF"
        h.size >= 4 && h[0] == 0x50.toByte() && h[1] == 0x4b.toByte() && h[2] == 3.toByte() && h[3] == 4.toByte() -> "ZIP"
        h.size >= 2 && h[0] == 0x4d.toByte() && h[1] == 0x5a.toByte() -> "WINDOWS_PROGRAM"
        starts(h, "Rar!") -> "RAR"
        h.size >= 6 && h[0] == '7'.code.toByte() && h[1] == 'z'.code.toByte() && (h[2].toInt() and 0xff) == 0xbc -> "7Z"
        h.size >= 2 && (h[0].toInt() and 0xff) == 0x1f && (h[1].toInt() and 0xff) == 0x8b -> "GZIP"
        starts(h, "conectix") || isVhdFooter(src) || isIso(src) -> "DISK_IMAGE"
        isText(h) -> "TEXT"
        else -> "BINARY"
    }

    private fun starts(h: ByteArray, s: String) = h.size >= s.length && s.indices.all { h[it] == s[it].code.toByte() }

    private fun isVhdFooter(src: RandomAccessSource) = src.size >= 512 && String(src.readFully(src.size - 512, 8), Charsets.ISO_8859_1) == "conectix"

    private fun isIso(src: RandomAccessSource) = src.size >= 0x8006 && String(src.readFully(0x8001, 5), Charsets.ISO_8859_1) == "CD001"

    private fun isText(h: ByteArray): Boolean {
        if (h.isEmpty()) return false
        val sample = h.take(4096)
        val printable = sample.count { val c = it.toInt() and 0xff; c == 9 || c == 10 || c == 13 || c in 0x20..0x7e || c >= 0x80 }
        return printable * 100 >= sample.size * 95
    }
}
