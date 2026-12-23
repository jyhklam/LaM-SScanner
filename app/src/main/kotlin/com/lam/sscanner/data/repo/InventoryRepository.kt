package com.lam.sscanner.data.repo

import com.lam.sscanner.data.db.AppDatabase
import com.lam.sscanner.data.db.BaselineEntity
import com.lam.sscanner.data.db.toEntity
import com.lam.sscanner.data.db.toRef
import com.lam.sscanner.engine.Scanner
import com.lam.sscanner.engine.identity.BrandCatalog
import com.lam.sscanner.engine.identity.OfficialRefPolicy
import com.lam.sscanner.engine.io.FileChannelSource
import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.sign.TrustedSigners
import com.lam.sscanner.platform.InstalledApp
import com.lam.sscanner.platform.PackageInventory
import com.lam.sscanner.platform.installSource
import com.lam.sscanner.platform.observedRef
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream

class InventoryRepository(
    private val db: AppDatabase,
    private val inventory: PackageInventory,
    private val scanner: () -> Scanner,
    private val scans: ScanRepository,
    private val brands: () -> BrandCatalog,
) {
    suspend fun load(): List<InstalledApp> = withContext(Dispatchers.IO) { inventory.list().also { learnReferences(it) } }

    /**
     * Records Play Store / HONOR App Market installs as the genuine copies (spec 5.2, 5.3). A key change that the
     * signing lineage doesn't explain keeps the old key, so the next scan of that app shows Critical.
     */
    suspend fun learnReferences(apps: List<InstalledApp>) = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val dao = db.officialRefs()
        val rows = apps.mapNotNull { app ->
            val brand = runCatching { brands().claim(app.label, app.packageName, null)?.brand?.id }.getOrNull()
            val observed = app.observedRef(brand, now) ?: return@mapNotNull null
            OfficialRefPolicy.merge(dao.get(app.packageName)?.toRef(), observed).toEntity()
        }
        if (rows.isNotEmpty()) dao.upsert(rows)
    }

    fun get(pkg: String): InstalledApp? = inventory.get(pkg)

    /** The first baseline reflects what is installed now; it doesn't show who approved earlier installs. */
    suspend fun saveBaseline(apps: List<InstalledApp>) = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        db.baseline().clear()
        db.baseline().upsert(apps.map {
            BaselineEntity(it.packageName, it.label, it.versionCode, it.versionName, it.signerSha256.joinToString(","),
                it.installer, it.firstInstall, it.lastUpdate, now, Checkup.sensitive(it.requestedPermissions))
        })
    }

    fun baseline(): Flow<List<BaselineEntity>> = db.baseline().all()

    suspend fun scanInstalled(app: InstalledApp): Long = withContext(Dispatchers.IO) {
        val paths = listOfNotNull(app.sourceDir) + app.splitSourceDirs
        val opened = paths.map { p -> File(p).name to open(p) }
        try {
            val trusted = if (app.signerSha256.isEmpty()) null else TrustedSigners(app.signerSha256.toSet(), app.lineage)
            learnReferences(listOf(app))
            val expected = scans.lookup.expected(app.packageName)
            val report = scanner().scanInstalled(app.label, opened, trusted, expected, scans.lookup, app.installSource(inventory::labelOf))
            scans.save(report, null)
        } finally {
            opened.forEach { (_, s) -> runCatching { s?.close() } }
        }
    }

    private fun open(path: String): RandomAccessSource? = runCatching { FileChannelSource(FileInputStream(path).channel) }.getOrNull()
}
