package com.lam.sscanner.engine.report

import com.lam.sscanner.engine.sign.BaselineResult
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

enum class LineStyle { TITLE, HEADING, BODY, SMALL, MONO, BADGE }

/** One line of the PDF report; BADGE lines carry the finding's severity for colouring. */
data class DocLine(val style: LineStyle, val text: String, val severity: Severity? = null)

/** What goes in a saved PDF report, and how it is wrapped and split into pages. Drawing is the app's job. */
object ReportDocument {
    fun lines(r: ScanReport, appVersion: String, rulesVersion: String, zone: TimeZone = TimeZone.getDefault()): List<DocLine> {
        val out = mutableListOf<DocLine>()
        fun add(style: LineStyle, text: String) { out += DocLine(style, text) }
        fun heading(text: String) { add(LineStyle.HEADING, ""); add(LineStyle.HEADING, text) }

        add(LineStyle.TITLE, "LaM-SScanner scan report")
        add(LineStyle.BODY, r.headline)
        add(LineStyle.BODY, "${r.score.tier.label} · score ${r.score.score} of 100" + if (r.coverage.complete) "" else " · scan incomplete")

        heading("What was scanned")
        add(LineStyle.BODY, "Name: ${r.target.displayName}")
        r.appLabel?.let { add(LineStyle.BODY, "Calls itself: $it") }
        add(LineStyle.BODY, "Type: ${kindWord(r.target.kind)} · from ${r.target.source} · ${size(r.target.sizeBytes)}")
        r.packageName?.let { add(LineStyle.BODY, "Package: $it" + (r.versionName?.let { v -> " · version $v" } ?: "") + (r.versionCode?.let { c -> " ($c)" } ?: "")) }
        r.installSource?.let { s -> add(LineStyle.BODY, "Installed by: ${s.initiatorLabel ?: s.initiator ?: s.installer ?: "unknown"}") }
        r.target.sha256?.let { add(LineStyle.SMALL, "SHA-256"); add(LineStyle.MONO, it) }

        r.signer?.let { s ->
            heading("Signer")
            if (s.signers.isEmpty()) add(LineStyle.BODY, "No valid signature found.")
            s.signers.forEach { add(LineStyle.MONO, it.sha256) }
            add(LineStyle.BODY, when (s.baseline) {
                BaselineResult.MATCH -> "Same signer as the version you trust."
                BaselineResult.ROTATED_OK -> "Signer changed through a verified key rotation."
                BaselineResult.MISMATCH -> "Different signer from the version you trust."
                BaselineResult.NO_BASELINE -> "No trusted version to compare with."
            })
        }

        heading("Findings")
        if (r.score.findings.isEmpty()) add(LineStyle.BODY, "No rule found anything to flag.")
        for (f in r.score.findings) {
            out += when (f.suppressedBy) {
                null -> DocLine(LineStyle.BADGE, f.badge, f.severity)
                "EXPECTED" -> DocLine(LineStyle.BADGE, "Expected · 0  (you marked it as expected for this app)")
                else -> DocLine(LineStyle.BADGE, "Covered · 0  (counted as part of a bigger finding above)")
            }
            add(LineStyle.BODY, f.title)
            add(LineStyle.SMALL, f.why)
            if (f.next.isNotBlank()) add(LineStyle.SMALL, "What to do: ${f.next}")
            f.evidence.forEach { add(LineStyle.SMALL, "• ${it.evidence}") }
        }
        if (r.score.info.isNotEmpty()) {
            heading("For your information")
            for (f in r.score.info) {
                out += DocLine(LineStyle.BADGE, f.badge, f.severity)
                add(LineStyle.BODY, f.title)
                add(LineStyle.SMALL, f.why)
                f.evidence.forEach { add(LineStyle.SMALL, "• ${it.evidence}") }
            }
        }

        heading("Coverage")
        val missed = r.coverage.notCompleted
        if (missed.isEmpty()) add(LineStyle.BODY, "Every check completed.")
        else missed.forEach { add(LineStyle.BODY, "${it.id}: ${it.state.name.lowercase()}" + (it.reason?.let { why -> " — $why" } ?: "")) }

        if (r.notes.isNotEmpty()) { heading("Notes"); r.notes.forEach { add(LineStyle.SMALL, it) } }

        add(LineStyle.SMALL, "")
        add(LineStyle.SMALL, "Scanned ${format("yyyy-MM-dd HH:mm", r.scannedAt, zone)}, LaM-SScanner $appVersion, rules $rulesVersion. Scanned offline on this phone.")
        add(LineStyle.SMALL, "This report describes the evidence found offline. It is not a guarantee that a file or app can be trusted.")
        return out.map { it.copy(text = showDirectionMarks(it.text)) }
    }

    private val DIRECTION_MARKS = Regex("[\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]")

    /** Hidden text-direction characters can disguise a name ("photo⟨RLO⟩gpj.apk" looks like "photokpa.jpg"), so show them. */
    fun showDirectionMarks(s: String): String =
        DIRECTION_MARKS.replace(s) { m -> "⟨U+" + Integer.toHexString(m.value[0].code).uppercase().padStart(4, '0') + "⟩" }

    /** Greedy word wrap; words wider than [maxWidth] are split. Keeps blank lines. */
    fun wrap(text: String, maxWidth: Float, measure: (String) -> Float): List<String> {
        val out = mutableListOf<String>()
        for (para in text.split('\n')) {
            var line = ""
            for (word in para.split(' ')) {
                val candidate = if (line.isEmpty()) word else "$line $word"
                if (measure(candidate) <= maxWidth) { line = candidate; continue }
                if (line.isNotEmpty()) out += line
                line = ""
                var rest = word
                while (rest.isNotEmpty() && measure(rest) > maxWidth) {
                    var n = 1
                    while (n < rest.length && measure(rest.substring(0, n + 1)) <= maxWidth) n++
                    // never split a surrogate pair
                    if (n < rest.length && Character.isHighSurrogate(rest[n - 1]) && n > 1) n--
                    out += rest.substring(0, n)
                    rest = rest.substring(n)
                }
                line = rest
            }
            out += line
        }
        return out
    }

    /** Index ranges of lines per page; every line appears exactly once, an over-tall line gets a page of its own. */
    fun paginate(heights: List<Float>, pageHeight: Float): List<IntRange> {
        val pages = mutableListOf<IntRange>()
        var start = 0
        var used = 0f
        for (i in heights.indices) {
            if (i > start && used + heights[i] > pageHeight) { pages += start until i; start = i; used = 0f }
            used += heights[i]
        }
        if (start < heights.size) pages += start until heights.size
        return pages
    }

    /** `YYYY-MM-DD_HHmm_<name>_<tier>.pdf`, only [A-Za-z0-9._-], at most 80 characters. */
    fun fileName(r: ScanReport, zone: TimeZone): String {
        val stamp = format("yyyy-MM-dd_HHmm", r.scannedAt, zone)
        val tier = when (r.score.tier) { Tier.LOW -> "Low"; Tier.CAUTION -> "Caution"; Tier.HIGH -> "High" }
        val raw = r.appLabel ?: r.target.displayName.let { n -> if ('.' in n.substringAfterLast('/')) n.substringBeforeLast('.') else n }
        val clean = raw.replace(Regex("[^A-Za-z0-9._-]+"), "_").replace(Regex("\\.{2,}"), ".").replace(Regex("_{2,}"), "_").trim('.', '_', '-')
        val room = 80 - stamp.length - tier.length - 6
        val name = clean.take(room).trimEnd('.', '_', '-').ifEmpty { "scan" }
        return "${stamp}_${name}_$tier.pdf"
    }

    private fun format(pattern: String, at: Long, zone: TimeZone) =
        SimpleDateFormat(pattern, Locale.US).apply { timeZone = zone }.format(Date(at))

    private fun kindWord(k: TargetKind) = when (k) {
        TargetKind.APK -> "APK"; TargetKind.BUNDLE -> "App bundle"; TargetKind.ATTACHMENT -> "Attachment"; TargetKind.INSTALLED_APP -> "Installed app"
    }

    private fun size(b: Long) = when {
        b >= 1L shl 20 -> String.format(Locale.US, "%.1f MB", b / 1048576.0)
        b >= 1024 -> String.format(Locale.US, "%.0f KB", b / 1024.0)
        else -> "$b bytes"
    }
}
