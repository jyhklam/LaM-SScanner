package com.lam.sscanner.engine.attach

import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.io.ScanBudget
import com.lam.sscanner.engine.report.CheckState
import com.lam.sscanner.engine.testkit.ZipBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AttachmentScannerTest {
    private val cfg = AttachmentRules.load(javaClass.classLoader.getResource("rules/attachments.json")!!.readText())
    private fun scan(name: String, bytes: ByteArray) = AttachmentScanner.scan(name, ByteArraySource(bytes), cfg, ScanBudget())
    private fun ids(name: String, bytes: ByteArray) = scan(name, bytes).signals.map { it.id }.toSet()
    private val pdf = "%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF".toByteArray()

    @Test fun doubleExtensionVbs() = assertTrue("attach:disguised_exec" in ids("Invoice.pdf.vbs", "x".toByteArray()))
    @Test fun rtloName() = assertTrue("attach:disguised_exec" in ids("Invoice‮fdp.exe", byteArrayOf(0x4d, 0x5a)))
    @Test fun trailingDots() = assertTrue("attach:disguised_exec" in ids("Bill..vbs.", "x".toByteArray()))
    @Test fun paddedSpaces() = assertTrue("attach:disguised_exec" in ids("Invoice.pdf        .vbs", "x".toByteArray()))
    @Test fun pdfNamedButMz() = assertTrue("attach:disguised_exec" in ids("Statement.pdf", byteArrayOf(0x4d, 0x5a, 0x90.toByte(), 0)))
    @Test fun docNamedButScript() = assertTrue("attach:disguised_exec" in ids("Receipt.pdf", "Set s = CreateObject(\"WScript.Shell\")".toByteArray()))

    @Test fun cleanPdfNoSignal() {
        val r = scan("Statement.pdf", pdf)
        assertTrue(r.signals.isEmpty())
        assertEquals("PDF", r.detectedType)
        assertTrue(r.checks.all { it.state == CheckState.COMPLETED })
    }

    @Test fun pdfJavascriptAcrossWindowBoundary() {
        val b = ByteArray(65536 + 100) { ' '.code.toByte() }
        "%PDF-1.4".toByteArray().copyInto(b, 0)
        "/JavaScript".toByteArray().copyInto(b, 65536 - 5)
        assertTrue("attach:pdf_active" in ids("a.pdf", b))
    }

    @Test fun pdfActiveTagNotPartOfLongerName() {
        // "/JSON" must not count as "/JS"
        assertFalse("attach:pdf_active" in ids("a.pdf", "%PDF-1.4 /JSONData 1".toByteArray()))
    }

    @Test fun zipWithInnerExe() = assertTrue("attach:zip_dangerous" in ids("photos.zip", ZipBuilder().add("a.jpg", "x").add("invoice.exe", "MZ").build()))

    @Test fun zipCleanDocs() = assertTrue(ids("docs.zip", ZipBuilder().add("a.pdf", "x").add("b.docx", "y").build()).isEmpty())

    @Test fun docxIsNotDangerousZip() = assertTrue(ids("report.docx", ZipBuilder().add("[Content_Types].xml", "x").add("word/document.xml", "y").build()).isEmpty())

    @Test fun rarSkippedNotCrash() {
        val r = scan("files.rar", byteArrayOf(0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00) + ByteArray(40))
        assertTrue(r.checks.any { it.id == "archive.peek" && it.state == CheckState.SKIPPED })
        assertEquals("RAR", r.detectedType)
    }

    @Test fun scriptSniffOnTxtNamedFile() {
        val r = scan("notes.txt", "powershell -enc AAAA".toByteArray())
        assertTrue(r.signals.isEmpty())
        assertTrue(r.notes.any { "script" in it })
    }

    @Test fun plainVbsIsNotDisguised() = assertFalse("attach:disguised_exec" in ids("tool.vbs", "WScript.Echo 1".toByteArray()))
}
