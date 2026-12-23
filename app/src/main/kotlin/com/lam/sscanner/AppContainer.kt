package com.lam.sscanner

import android.content.Context
import android.net.Uri
import com.lam.sscanner.data.db.AppDatabase
import com.lam.sscanner.data.repo.InventoryRepository
import com.lam.sscanner.data.repo.LinkRepository
import com.lam.sscanner.data.repo.ScanRepository
import com.lam.sscanner.engine.EngineFactory
import com.lam.sscanner.engine.Scanner
import com.lam.sscanner.engine.adapters.ApkSigVerifier
import com.lam.sscanner.engine.adapters.Dexlib2Reader
import com.lam.sscanner.engine.identity.BrandCatalog
import com.lam.sscanner.engine.link.LinkInspector
import com.lam.sscanner.platform.AppUpdater
import com.lam.sscanner.platform.PackageInventory
import com.lam.sscanner.platform.PdfReports
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

sealed interface Intake {
    data class File(val uri: Uri, val source: String) : Intake
    data class Text(val text: String) : Intake
}

sealed interface ScanState {
    data object Idle : ScanState
    data class Running(val key: String, val step: String) : ScanState
    data class Done(val key: String, val recordId: Long) : ScanState
    data class Failed(val key: String, val message: String) : ScanState
}

/** Manual dependency container (no DI framework). Scans run in an app-wide scope so rotation doesn't cancel them. */
class AppContainer(private val ctx: Context) {
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    val db: AppDatabase by lazy { AppDatabase.create(ctx) }
    val inventory by lazy { PackageInventory(ctx) }
    val specialAccess by lazy { com.lam.sscanner.platform.SpecialAccess(ctx) }
    val selfPackage: String get() = ctx.packageName

    /** First line of the built-in known-malware list, e.g. "MalwareBazaar APK SHA-256 · 2026-12-24 · 41234 fingerprints". */
    val knownMalwareInfo: String by lazy {
        runCatching { ctx.assets.open(EngineFactory.KNOWN_MALWARE_ASSET).bufferedReader().use { it.readLine() } }.getOrNull()
            ?.removePrefix("#")?.trim() ?: "not included in this version"
    }

    private val scanner: Scanner by lazy {
        EngineFactory.fromAssets({ path -> ctx.assets.open(path).bufferedReader().use { it.readText() } }, Dexlib2Reader(), ApkSigVerifier())
    }
    private val linkInspector: LinkInspector by lazy { LinkInspector.fromResources() }

    val scans by lazy { ScanRepository(ctx, db, { scanner }, inventory, pdf) }
    val links by lazy { LinkRepository(db) { linkInspector } }
    val brands by lazy { BrandCatalog.fromResources() }
    val pdf by lazy { PdfReports(ctx) }
    val installed by lazy { InventoryRepository(db, inventory, { scanner }, scans, { brands }) }

    /** Something shared to the app that the UI should open next. */
    val pendingIntake = MutableStateFlow<Intake?>(null)

    /** URLs extracted from the last shared/pasted text (memory only; the full message is never stored). */
    val linkSession = MutableStateFlow<List<String>>(emptyList())

    val installEvents = MutableSharedFlow<String>(extraBufferCapacity = 4)

    /** LaM-SScanner's own updates from GitHub Releases (only when the user asks). */
    val updater by lazy { AppUpdater(ctx, appScope) }

    private val _scanState = MutableStateFlow<ScanState>(ScanState.Idle)
    val scanState: StateFlow<ScanState> = _scanState
    private var scanJob: Job? = null

    private var scanToken: Any? = null

    fun startScan(key: String, block: suspend ((String) -> Unit) -> Long) {
        val cur = _scanState.value
        if (cur is ScanState.Running && cur.key == key) return
        scanJob?.cancel()
        val token = Any()
        scanToken = token
        fun publish(s: ScanState) { if (scanToken === token) _scanState.value = s }
        publish(ScanState.Running(key, "Starting"))
        scanJob = appScope.launch {
            try {
                val id = block { step -> publish(ScanState.Running(key, step)) }
                publish(ScanState.Done(key, id))
            } catch (e: CancellationException) {
                throw e // a newer scan replaced this one; never overwrite its state
            } catch (e: Throwable) {
                publish(ScanState.Failed(key, e.message ?: "The scan could not finish"))
            }
        }
    }

    fun resetScan() { _scanState.value = ScanState.Idle }
}
