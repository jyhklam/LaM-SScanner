package com.lam.sscanner.data.repo

import android.content.Context
import android.content.Intent
import android.net.Uri
import com.lam.sscanner.data.db.AppDatabase
import com.lam.sscanner.data.db.ExpectedRuleEntity
import com.lam.sscanner.data.db.ScanRecordEntity
import com.lam.sscanner.data.db.TrustedSignerEntity
import com.lam.sscanner.data.db.toRef
import com.lam.sscanner.engine.BaselineLookup
import com.lam.sscanner.engine.Scanner
import com.lam.sscanner.engine.report.ReportCodec
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.sign.TrustedSigners
import com.lam.sscanner.platform.InstalledApp
import com.lam.sscanner.platform.PackageInventory
import com.lam.sscanner.platform.appsSignedBy
import com.lam.sscanner.platform.PdfReports
import com.lam.sscanner.platform.SafSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

class ScanRepository(
    private val ctx: Context,
    private val db: AppDatabase,
    private val scanner: () -> Scanner,
    private val inventory: PackageInventory,
    private val pdf: PdfReports,
) {
    /** Trust comes from the installed app with the same package (preferred) or a signer the user marked trusted. */
    val lookup = object : BaselineLookup {
        override fun trusted(packageName: String): TrustedSigners? {
            inventory.get(packageName)?.let { if (it.signerSha256.isNotEmpty()) return TrustedSigners(it.signerSha256.toSet(), it.lineage) }
            val marked = db.trust().trustedFor(packageName)
            return if (marked.isEmpty()) null else TrustedSigners(marked.toSet(), emptyList())
        }
        override fun expected(packageName: String): Set<String> = db.trust().expectedFor(packageName).toSet()
        override fun officialPackages(brandId: String): Set<String> = db.officialRefs().packagesForBrand(brandId).toSet()
        override fun officialSigners(packageName: String): TrustedSigners? =
            db.officialRefs().get(packageName)?.toRef()?.takeIf { it.signers.isNotEmpty() }?.trusted
        override fun appsSignedBy(sha256: String): Set<String> = appsSignedBy(installedApps(), sha256)
    }

    // Reading every installed package takes a moment, so one list serves a run of scans for two minutes.
    @Volatile private var appsCache: Pair<Long, List<InstalledApp>>? = null
    private fun installedApps(): List<InstalledApp> {
        val now = System.currentTimeMillis()
        appsCache?.let { (at, list) -> if (now - at < 120_000) return list }
        return runCatching { inventory.list() }.getOrDefault(emptyList()).also { appsCache = now to it }
    }

    suspend fun scanUri(uri: Uri, source: String, progress: (String) -> Unit): Long = withContext(Dispatchers.IO) {
        runCatching { ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION) }
        val name = SafSource.displayName(ctx, uri)
        val report = SafSource.open(ctx, uri).use { opened -> scanner().scanAny(name, source, opened.source, lookup, progress) }
        save(report, uri.toString())
    }

    /** Every report saved here (APK, bundle, attachment, installed app) also gets a PDF. Link checks never come here. */
    suspend fun save(report: ScanReport, sourceUri: String?): Long {
        val id = db.scans().insert(
            ScanRecordEntity(
                createdAt = report.scannedAt, kind = report.target.kind.name, displayName = report.target.displayName,
                source = report.target.source, sha256 = report.target.sha256, score = report.score.score,
                tier = report.score.tier.name, headline = report.headline, coverageComplete = report.coverage.complete,
                reportJson = ReportCodec.encode(report), sourceUri = sourceUri, packageName = report.packageName,
            )
        )
        withContext(Dispatchers.IO) { pdf.save(report) }?.let { db.scans().setPdfUri(id, it.toString()) }
        return id
    }

    /** The report's PDF, saving one now for older reports or if she deleted it. Null below Android 10. */
    suspend fun ensurePdf(id: Long): Uri? = withContext(Dispatchers.IO) {
        val rec = db.scans().get(id) ?: return@withContext null
        rec.pdfUri?.let(Uri::parse)?.takeIf(pdf::exists)?.let { return@withContext it }
        pdf.save(ReportCodec.decode(rec.reportJson))?.also { db.scans().setPdfUri(id, it.toString()) }
    }

    fun recent(limit: Int = 30): Flow<List<ScanRecordEntity>> = db.scans().recent(limit)

    suspend fun get(id: Long): Pair<ScanRecordEntity, ScanReport>? = withContext(Dispatchers.IO) {
        db.scans().get(id)?.let { it to ReportCodec.decode(it.reportJson) }
    }

    suspend fun markTrustedSigner(pkg: String, sha: String) = db.trust().addTrusted(TrustedSignerEntity(pkg, sha, System.currentTimeMillis()))
    suspend fun markExpected(pkg: String, ruleId: String) = db.trust().addExpected(ExpectedRuleEntity(pkg, ruleId, System.currentTimeMillis()))
}
