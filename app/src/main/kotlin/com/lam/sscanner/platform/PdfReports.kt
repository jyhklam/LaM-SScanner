package com.lam.sscanner.platform

import android.content.ContentValues
import android.content.Context
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import com.lam.sscanner.engine.EngineInfo
import com.lam.sscanner.engine.report.DocLine
import com.lam.sscanner.engine.report.LineStyle
import com.lam.sscanner.engine.report.ReportDocument
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.Severity
import java.io.OutputStream
import java.util.TimeZone

/** Draws a scan report as an A4 PDF and saves it in Documents/LaM-SScanner (Android 10+, no permission needed). */
class PdfReports(private val ctx: Context) {
    companion object {
        const val FOLDER = "Documents/LaM-SScanner"
        private const val PAGE_W = 595
        private const val PAGE_H = 842
        private const val MARGIN = 40f
        private const val FOOTER = 24f
        private const val NO_LIGATURES = "'liga' 0, 'clig' 0, 'dlig' 0, 'hlig' 0, 'calt' 0"
    }

    val canSave: Boolean get() = Build.VERSION.SDK_INT >= 29

    private val appVersion: String
        get() = runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull()?.let { "v$it" } ?: "(unknown version)"

    /** Saves the PDF and returns its content URI, or null (older Android, or any failure: a PDF never fails a scan). */
    fun save(report: ScanReport): Uri? {
        if (!canSave) return null
        return runCatching {
            val resolver = ctx.contentResolver
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, ReportDocument.fileName(report, TimeZone.getDefault()))
                put(MediaStore.MediaColumns.MIME_TYPE, "application/pdf")
                put(MediaStore.MediaColumns.RELATIVE_PATH, FOLDER)
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = resolver.insert(MediaStore.Files.getContentUri("external"), values) ?: return null
            try {
                resolver.openOutputStream(uri)!!.use { render(report, it) }
                resolver.update(uri, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null)
                uri
            } catch (e: Exception) {
                runCatching { resolver.delete(uri, null, null) }
                throw e
            }
        }.getOrNull()
    }

    /** True while the saved PDF still exists (she may have deleted it in Files). */
    fun exists(uri: Uri): Boolean = runCatching { ctx.contentResolver.openFileDescriptor(uri, "r")?.use { true } ?: false }.getOrDefault(false)

    fun render(report: ScanReport, out: OutputStream) {
        val width = PAGE_W - 2 * MARGIN
        val lines = ReportDocument.lines(report, appVersion, EngineInfo.WEIGHTS_VERSION).flatMap { l ->
            val p = paint(l)
            ReportDocument.wrap(l.text, width) { p.measureText(it) }.map { it to p }
        }
        val heights = lines.map { (_, p) -> p.fontSpacing * 1.15f }
        val pages = ReportDocument.paginate(heights, PAGE_H - 2 * MARGIN - FOOTER)
        val doc = PdfDocument()
        try {
            val footer = Paint(Paint.ANTI_ALIAS_FLAG).apply { separateLetters(); textSize = 8f; color = 0xFF757575.toInt() }
            pages.forEachIndexed { i, range ->
                val page = doc.startPage(PdfDocument.PageInfo.Builder(PAGE_W, PAGE_H, i + 1).create())
                val c = page.canvas
                var y = MARGIN
                for (idx in range) {
                    val (text, p) = lines[idx]
                    y += heights[idx]
                    c.drawText(text, MARGIN, y - p.descent(), p)
                }
                c.drawText("LaM-SScanner · page ${i + 1} of ${pages.size}", MARGIN, PAGE_H - MARGIN + 8f, footer)
                doc.finishPage(page)
            }
            doc.writeTo(out)
        } finally {
            doc.close()
        }
    }

    /**
     * The phone's font joins letter pairs ("fi", "rt", "rv", "ry") into single shapes. They print fine, but copied or
     * searched PDF text then loses those letters ("Seice" for "Service"), so joined letters are switched off.
     */
    private fun Paint.separateLetters() { fontFeatureSettings = NO_LIGATURES }

    private fun paint(l: DocLine) = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        separateLetters()
        color = 0xFF1A1A1A.toInt()
        when (l.style) {
            LineStyle.TITLE -> { textSize = 18f; typeface = Typeface.DEFAULT_BOLD }
            LineStyle.HEADING -> { textSize = 13f; typeface = Typeface.DEFAULT_BOLD }
            LineStyle.BODY -> textSize = 10.5f
            LineStyle.SMALL -> { textSize = 9f; color = 0xFF424242.toInt() }
            LineStyle.MONO -> { textSize = 9f; typeface = Typeface.MONOSPACE }
            LineStyle.BADGE -> { textSize = 10f; typeface = Typeface.DEFAULT_BOLD; color = severityColor(l.severity) }
        }
    }

    private fun severityColor(s: Severity?) = when (s) {
        Severity.CRITICAL, Severity.HIGH -> 0xFFC62828
        Severity.MEDIUM -> 0xFFB26A00
        Severity.LOW -> 0xFF2E7D32
        else -> 0xFF616161
    }.toInt()
}
