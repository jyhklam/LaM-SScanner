package com.lam.sscanner.engine

import com.lam.sscanner.engine.analyze.ManifestAnalyzer
import com.lam.sscanner.engine.assets.AssetScanner
import com.lam.sscanner.engine.attach.AttachmentRules
import com.lam.sscanner.engine.attach.AttachmentScanner
import com.lam.sscanner.engine.axml.ArscLookup
import com.lam.sscanner.engine.identity.BrandCatalog
import com.lam.sscanner.engine.identity.IdentityCheck
import com.lam.sscanner.engine.identity.InstallSource
import com.lam.sscanner.engine.identity.SharedKeyCheck
import com.lam.sscanner.engine.axml.ArscStrings
import com.lam.sscanner.engine.axml.AxmlParser
import com.lam.sscanner.engine.axml.AxmlResult
import com.lam.sscanner.engine.axml.ManifestModel
import com.lam.sscanner.engine.axml.ManifestReader
import com.lam.sscanner.engine.axml.XmlElement
import com.lam.sscanner.engine.bundle.BundleReader
import com.lam.sscanner.engine.dex.DexAnalyzer
import com.lam.sscanner.engine.dex.DexReader
import com.lam.sscanner.engine.dex.DexRules
import com.lam.sscanner.engine.dex.StringHit
import com.lam.sscanner.engine.endpoints.EndpointExtractor
import com.lam.sscanner.engine.endpoints.EndpointSet
import com.lam.sscanner.engine.io.BudgetExceeded
import com.lam.sscanner.engine.io.Hashing
import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.io.ScanBudget
import com.lam.sscanner.engine.io.readFully
import com.lam.sscanner.engine.link.PublicSuffixList
import com.lam.sscanner.engine.nativelib.SoStringScanner
import com.lam.sscanner.engine.report.CheckResult
import com.lam.sscanner.engine.report.CheckState
import com.lam.sscanner.engine.report.Coverage
import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.Signal
import com.lam.sscanner.engine.report.TargetInfo
import com.lam.sscanner.engine.report.TargetKind
import com.lam.sscanner.engine.rules.RuleSet
import com.lam.sscanner.engine.rules.Scorer
import com.lam.sscanner.engine.rules.Verdicts
import com.lam.sscanner.engine.sign.BaselineResult
import com.lam.sscanner.engine.sign.SignatureVerifier
import com.lam.sscanner.engine.sign.SignerBaseline
import com.lam.sscanner.engine.sign.SignerSummary
import com.lam.sscanner.engine.sign.TrustedSigners
import com.lam.sscanner.engine.zip.EntryStreamer
import com.lam.sscanner.engine.zip.RawZipInspector
import com.lam.sscanner.engine.zip.ZipInspection

/** Supplies per-package trust (installed signer / user-trusted signer) and rules the user marked as expected. */
interface BaselineLookup {
    fun trusted(packageName: String): TrustedSigners?
    fun expected(packageName: String): Set<String>
    /** Packages learned on this phone as official apps of [brandId] (store installs). */
    fun officialPackages(brandId: String): Set<String> = emptySet()
    /** The genuine key of [packageName] as last seen from a reference store on this phone. */
    fun officialSigners(packageName: String): TrustedSigners? = null
    /** Other user-installed apps on this phone signed with [sha256] (system apps left out). */
    fun appsSignedBy(sha256: String): Set<String> = emptySet()
}

/** Facade that runs every analyzer, records coverage per check and scores the evidence. */
class Scanner(
    private val rules: RuleSet,
    private val dexRules: DexRules,
    private val attachmentRules: AttachmentRules,
    private val registrable: ((String) -> String?)?,
    private val dexReader: DexReader,
    private val verifier: SignatureVerifier,
    private val clock: () -> Long = System::currentTimeMillis,
    /** Null skips the genuine-app check. */
    private val brands: BrandCatalog? = null,
) {
    companion object {
        const val DEX_CAP = 64 shl 20
        const val MANIFEST_CAP = 4 shl 20
        const val SO_CAP = 64L shl 20
        const val SO_TOTAL = 256L shl 20
        private val APK_EXT = setOf("apk", "apks", "xapk", "apkm")
        private val DEX = Regex("""^classes\d*\.dex$""")
        private val PACKERS = listOf("libjiagu", "libsecexe", "libdexhelper", "libprotectclass", "libshell", "libsecmain", "libbaiduprotect")
    }

    private class Part(val name: String, val src: RandomAccessSource, val zip: ZipInspection, val streamer: EntryStreamer)

    private class Ctx(val budget: ScanBudget) {
        val checks = LinkedHashMap<String, CheckResult>()
        val signals = mutableListOf<Signal>()
        val strings = mutableListOf<StringHit>()
        val notes = mutableListOf<String>()
        fun set(id: String, state: CheckState, reason: String? = null) {
            val prev = checks[id]
            // keep the worst state seen for a check id
            if (prev == null || state.ordinal > prev.state.ordinal) checks[id] = CheckResult(id, state, reason ?: prev?.reason)
        }
        fun step(id: String, block: () -> Unit) {
            try {
                budget.checkTime()
                block()
                if (id !in checks) set(id, CheckState.COMPLETED)
            } catch (e: BudgetExceeded) {
                set(id, CheckState.PARTIAL, e.reason)
            } catch (e: OutOfMemoryError) {
                set(id, CheckState.FAILED, "not enough memory to finish this check")
            } catch (e: LinkageError) {
                set(id, CheckState.FAILED, "this check isn't supported on this Android version (${e.javaClass.simpleName})")
            } catch (e: Exception) {
                set(id, CheckState.FAILED, e.message ?: e.javaClass.simpleName)
            }
        }
    }

    fun scanAny(displayName: String, source: String, src: RandomAccessSource, lookup: BaselineLookup? = null, progress: (String) -> Unit = {}): ScanReport {
        val ext = displayName.substringAfterLast('.', "").lowercase()
        if (ext in APK_EXT) return scanApkOrBundle(displayName, source, src, progress = progress, lookup = lookup)
        val head = if (src.size >= 4) src.readFully(0, 4) else ByteArray(0)
        val isZip = head.size == 4 && head[0] == 0x50.toByte() && head[1] == 0x4b.toByte() && head[2] == 3.toByte() && head[3] == 4.toByte()
        if (isZip) {
            val z = RawZipInspector.inspect(src)
            if (z.find("AndroidManifest.xml") != null || z.entries.any { it.name.lowercase().endsWith(".apk") }) {
                return scanApkOrBundle(displayName, source, src, progress = progress, lookup = lookup)
            }
        }
        progress("Checking file")
        return scanAttachment(displayName, source, src)
    }

    fun scanAttachment(displayName: String, source: String, src: RandomAccessSource): ScanReport {
        val ctx = Ctx(ScanBudget())
        var sha: String? = null
        ctx.step("hash") { sha = Hashing.sha256Hex(src) }
        ctx.step("attachment") {
            val r = AttachmentScanner.scan(displayName, src, attachmentRules, ctx.budget)
            ctx.signals += r.signals
            r.checks.forEach { ctx.set(it.id, it.state, it.reason) }
            ctx.notes += r.notes
            ctx.notes += "Detected file type: ${r.detectedType.lowercase().replace('_', ' ')}"
        }
        return finish(ctx, TargetInfo(TargetKind.ATTACHMENT, displayName, sha, src.size, source), null, null, emptySet())
    }

    fun scanApkOrBundle(
        displayName: String, source: String, src: RandomAccessSource,
        trusted: TrustedSigners? = null, expected: Set<String> = emptySet(), progress: (String) -> Unit = {},
        lookup: BaselineLookup? = null,
    ): ScanReport {
        val ctx = Ctx(ScanBudget())
        var sha: String? = null
        progress("Fingerprinting file")
        ctx.step("hash") { sha = Hashing.sha256Hex(src) }
        progress("Checking archive structure")
        var zip: ZipInspection? = null
        ctx.step("zip.headers") {
            val z = RawZipInspector.inspect(src)
            zip = z
            tamperSignals(z, displayName, ctx)
            if (z.incomplete != null) ctx.set("zip.headers", CheckState.FAILED, z.incomplete)
        }
        val z = zip
        if (z == null || z.entries.isEmpty()) {
            ctx.set("manifest", CheckState.FAILED, "the archive could not be read, so the app was not analysed")
            return finish(ctx, TargetInfo(TargetKind.APK, displayName, sha, src.size, source), null, null, expected)
        }
        val streamer = EntryStreamer(src, ctx.budget)
        val isBundle = z.find("AndroidManifest.xml") == null && z.entries.any { it.name.lowercase().endsWith(".apk") }
        val parts = mutableListOf<Part>()
        if (isBundle) {
            ctx.step("splits") {
                val refs = BundleReader.splits(src, z, streamer)
                val skipped = refs.filter { it.source == null }
                for (r in refs) r.source?.let { s ->
                    val inner = RawZipInspector.inspect(s)
                    tamperSignals(inner, r.name, ctx)
                    parts += Part(r.name, s, inner, EntryStreamer(s, ctx.budget))
                }
                if (skipped.isNotEmpty()) ctx.set("splits", CheckState.PARTIAL, skipped.joinToString("; ") { it.skippedReason!! })
            }
        } else {
            parts += Part(displayName, src, z, streamer)
        }
        return analyze(ctx, parts, TargetInfo(if (isBundle) TargetKind.BUNDLE else TargetKind.APK, displayName, sha, src.size, source), trusted, expected, progress, lookup)
    }

    fun scanInstalled(
        displayName: String, parts: List<Pair<String, RandomAccessSource?>>, trusted: TrustedSigners?, expected: Set<String>,
        lookup: BaselineLookup? = null, installSource: InstallSource? = null,
    ): ScanReport {
        val ctx = Ctx(ScanBudget())
        val base = parts.firstOrNull()?.second
        var sha: String? = null
        if (base != null) ctx.step("hash") { sha = Hashing.sha256Hex(base) } else ctx.set("hash", CheckState.FAILED, "Android did not allow reading ${parts.firstOrNull()?.first ?: "the app"}")
        val readable = mutableListOf<Part>()
        val unreadable = parts.filter { it.second == null }.map { it.first }
        if (parts.size > 1 || unreadable.isNotEmpty()) {
            if (unreadable.isEmpty()) ctx.set("splits", CheckState.COMPLETED)
            else ctx.set("splits", CheckState.PARTIAL, "Android did not allow reading " + unreadable.joinToString())
        }
        for ((name, s) in parts) if (s != null) ctx.step("zip.headers") {
            val z = RawZipInspector.inspect(s)
            tamperSignals(z, name, ctx)
            if (z.incomplete != null) ctx.set("zip.headers", CheckState.FAILED, "$name: ${z.incomplete}") else readable += Part(name, s, z, EntryStreamer(s, ctx.budget))
        }
        val total = parts.sumOf { it.second?.size ?: 0L }
        return analyze(ctx, readable, TargetInfo(TargetKind.INSTALLED_APP, displayName, sha, total, "Installed app"), trusted, expected, progress = {}, lookup = lookup, installSource = installSource)
    }

    private fun analyze(
        ctx: Ctx, parts: List<Part>, target: TargetInfo, trustedIn: TrustedSigners?, expectedIn: Set<String>, progress: (String) -> Unit,
        lookup: BaselineLookup? = null, installSource: InstallSource? = null,
    ): ScanReport {
        val withManifest = parts.filter { it.zip.find("AndroidManifest.xml") != null }
        val base = withManifest.firstOrNull { BundleReader.isBase(it.name) } ?: withManifest.firstOrNull()
        var manifest: ModelHolder? = null
        progress("Reading app manifest")
        if (base == null) ctx.set("manifest", CheckState.FAILED, "no AndroidManifest.xml found")
        else ctx.step("manifest") {
            val bytes = base.streamer.readAll(base.zip.find("AndroidManifest.xml")!!, MANIFEST_CAP)
            when (val r = AxmlParser.parse(bytes)) {
                is AxmlResult.Ok -> manifest = ModelHolder(ManifestReader.read(r.root))
                is AxmlResult.Tamper -> {
                    ctx.signals += Signal("axml:tamper", Origin.MANIFEST, "AndroidManifest.xml: ${r.reason}")
                    ctx.set("manifest", CheckState.PARTIAL, "the manifest is deliberately malformed (${r.reason})")
                }
                is AxmlResult.Incomplete -> ctx.set("manifest", CheckState.FAILED, r.reason)
            }
        }
        val m = manifest?.m
        val pkg = m?.packageName?.takeIf { it.isNotEmpty() }
        val appLabel = if (base != null) readLabel(ctx, base, m?.label) else null
        val trusted = trustedIn ?: pkg?.let { p -> runCatching { lookup?.trusted(p) }.getOrNull() }
        val expected = expectedIn + (pkg?.let { p -> runCatching { lookup?.expected(p) }.getOrNull() } ?: emptySet())
        val xmlDocs = mutableListOf<XmlElement>()
        if (base != null) ctx.step("resources.xml") {
            val entries = base.zip.entries.filter { it.name.startsWith("res/xml/") && it.name.endsWith(".xml") }.take(300)
            var failed = 0
            for (e in entries) {
                if (e.uncompressedSize > 1 shl 20) { failed++; continue }
                when (val r = AxmlParser.parse(base.streamer.readAll(e, 1 shl 20))) {
                    is AxmlResult.Ok -> xmlDocs += r.root
                    else -> failed++
                }
            }
            if (failed > 0) ctx.set("resources.xml", CheckState.PARTIAL, "$failed resource XML files could not be read")
        }
        if (m != null) ctx.signals += ManifestAnalyzer.signals(m, xmlDocs)

        // DEX
        progress("Analysing app code")
        val startup = listOfNotNull(m?.applicationClass).toSet() + m?.launcherActivities.orEmpty().flatMap { listOfNotNull(it.name, it.targetActivity) }
        val launcherNames = m?.launcherActivities.orEmpty().flatMap { listOfNotNull(it.name, it.targetActivity) }.toSet()
        val dexAnalyzer = DexAnalyzer(m?.packageName ?: "", startup, dexRules, m?.usesPermissions?.contains("android.permission.ACCESS_BACKGROUND_LOCATION") == true, launcherNames)
        parts.flatMap { p -> p.zip.entries.filter { it.name.lowercase().contains("lib/") && PACKERS.any { k -> it.name.lowercase().substringAfterLast('/').startsWith(k) } } }
            .firstOrNull()?.let { dexAnalyzer.markPacker(it.name.substringAfterLast('/')) }
        ctx.step("dex") {
            val skipped = mutableListOf<String>()
            var count = 0
            for (p in parts) for (e in p.zip.entries.filter { DEX.matches(it.name) }) {
                ctx.budget.checkTime()
                if (e.uncompressedSize > DEX_CAP) { skipped += "${e.name} exceeds 64 MB"; continue }
                try {
                    dexReader.read(p.streamer.readAll(e, DEX_CAP), dexAnalyzer::accept)
                    count++
                } catch (ex: BudgetExceeded) { skipped += "${e.name}: ${ex.reason}" } catch (ex: Exception) { skipped += "${e.name} could not be parsed (${ex.message})" }
            }
            if (count == 0 && skipped.isEmpty() && parts.isNotEmpty()) ctx.notes += "No app code (classes.dex) was found."
            if (skipped.isNotEmpty()) ctx.set("dex", CheckState.PARTIAL, skipped.joinToString("; "))
        }
        val dexFindings = dexAnalyzer.finish()
        ctx.signals += dexFindings.signals
        ctx.strings += dexFindings.strings

        // Native libraries
        progress("Checking native libraries")
        ctx.step("native") {
            var total = 0L
            val partial = mutableListOf<String>()
            for (p in parts) for (e in p.zip.entries.filter { it.name.startsWith("lib/") && it.name.endsWith(".so") }) {
                if (total >= SO_TOTAL) { partial += "native library budget reached"; break }
                val cap = minOf(SO_CAP, SO_TOTAL - total)
                p.streamer.open(e, Long.MAX_VALUE).use { s ->
                    val r = SoStringScanner.scan(s, e.name, cap)
                    ctx.signals += r.signals; ctx.strings += r.strings
                    if (r.truncated) partial += "${e.name} only partly checked"
                    total += minOf(e.uncompressedSize, cap)
                }
            }
            if (partial.isNotEmpty()) ctx.set("native", CheckState.PARTIAL, partial.distinct().take(5).joinToString("; "))
        }

        // Assets
        progress("Looking for hidden files")
        ctx.step("assets") {
            var n = 0
            for (p in parts) for (e in p.zip.entries.filter { it.name.startsWith("assets/") || it.name.startsWith("res/raw/") }) {
                if (n++ > 3000) { ctx.set("assets", CheckState.PARTIAL, "more than 3000 asset files; the rest were not checked"); break }
                val head = p.streamer.open(e, Long.MAX_VALUE).use { s -> readUpTo(s, minOf(e.uncompressedSize, AssetScanner.HEAD_BYTES.toLong()).toInt()) }
                ctx.signals += AssetScanner.inspect(e.name, head)
            }
        }

        // Signature
        progress("Verifying signature")
        var signer: SignerSummary? = null
        if (base == null) ctx.set("signature", CheckState.SKIPPED, "no base APK")
        else ctx.step("signature") {
            val s = verifier.verify(base.src, m?.minSdk ?: 24)
            val baseline = SignerBaseline.compare(s, trusted)
            val summary = s.copy(baseline = baseline)
            for (p in parts) if (p !== base && p.zip.find("AndroidManifest.xml") != null) {
                val other = verifier.verify(p.src, m?.minSdk ?: 24)
                if (other.signers.map { it.sha256 }.toSet() != s.signers.map { it.sha256 }.toSet()) {
                    ctx.signals += Signal("sign:mismatch", Origin.SIGNATURE, "split ${p.name} is signed by a different key than the base APK")
                }
            }
            signer = summary
            ctx.signals += SignerBaseline.signals(summary)
            if (s.signers.isEmpty()) ctx.set("signature", CheckState.PARTIAL, "no valid signature found — Android would refuse to install this")
            if (baseline == BaselineResult.NO_BASELINE) ctx.notes += "No trusted baseline"
        }

        // Genuine-app check (spec 5): does it pretend to be a known brand's app?
        if (brands != null && pkg != null) ctx.step("identity") {
            val installed = target.kind == TargetKind.INSTALLED_APP
            val claim = brands.claim(appLabel ?: target.displayName.takeIf { installed }, pkg, target.displayName.takeIf { !installed })
            ctx.signals += IdentityCheck.signals(claim, pkg, signer, lookup, installSource?.fromReferenceStore == true)
        }
        installSource?.let { ctx.signals += it.signals() }

        // Re-packed apps: the same key on an app from a different developer (e.g. two cracked apps signed by one uploader).
        val keys = signer?.signers?.map { it.sha256 }.orEmpty()
        if (pkg != null && lookup != null && keys.isNotEmpty() && ctx.signals.none { it.id == "sign:debug_key" }) ctx.step("identity.shared_key") {
            ctx.signals += SharedKeyCheck.signals(pkg, keys.flatMap { k -> lookup.appsSignedBy(k) }.toSet())
        }

        // Endpoints
        var endpoints: EndpointSet? = null
        ctx.step("endpoints") {
            val (set, sig) = EndpointExtractor.extract(ctx.strings, registrable)
            endpoints = set
            ctx.signals += sig
        }
        return finish(ctx, target, m, signer, expected, endpoints, appLabel, installSource)
    }

    /** The app's name: literal manifest text, or a string looked up in resources.arsc. Failure is PARTIAL, never tampering. */
    private fun readLabel(ctx: Ctx, base: Part, raw: String?): String? {
        if (raw == null) return null
        if (!raw.startsWith("@0x")) return raw.take(200)
        var label: String? = null
        ctx.step("identity.label") {
            val id = raw.removePrefix("@0x").toLongOrNull(16)?.toInt()
            val e = base.zip.find("resources.arsc")
            val why = when {
                id == null -> "the app's name reference couldn't be read"
                e == null -> "the app's name couldn't be read (no resources table)"
                e.uncompressedSize > ArscStrings.MAX_BYTES -> "the app's name couldn't be read (resources table too large)"
                else -> when (val r = ArscStrings.resolve(base.streamer.readAll(e, ArscStrings.MAX_BYTES), id)) {
                    is ArscLookup.Found -> { label = r.value; null }
                    is ArscLookup.NotFound -> "the app's name couldn't be read (${r.reason})"
                }
            }
            if (why != null) ctx.set("identity.label", CheckState.PARTIAL, why)
        }
        return label
    }

    private class ModelHolder(val m: ManifestModel)

    /** Reads up to [n] bytes (Java 8 / Android 8 compatible; InputStream.readNBytes needs API 33). */
    private fun readUpTo(s: java.io.InputStream, n: Int): ByteArray {
        val buf = ByteArray(maxOf(n, 0))
        var off = 0
        while (off < buf.size) { val r = s.read(buf, off, buf.size - off); if (r < 0) break; off += r }
        return if (off == buf.size) buf else buf.copyOf(off)
    }

    private fun tamperSignals(z: ZipInspection, name: String, ctx: Ctx) {
        if (z.tamper.isNotEmpty()) ctx.signals += Signal("zip:tamper", Origin.ARCHIVE, "$name: " + z.tamper.take(3).joinToString("; "))
    }

    private fun finish(ctx: Ctx, target: TargetInfo, m: ManifestModel?, signer: SignerSummary?, expected: Set<String>, endpoints: EndpointSet? = null, appLabel: String? = null,
                       installSource: InstallSource? = null): ScanReport {
        val score = Scorer.score(ctx.signals, rules, expected)
        val coverage = Coverage(ctx.checks.values.toList())
        return ScanReport(
            target = target, score = score, coverage = coverage, headline = Verdicts.headline(score, coverage),
            packageName = m?.packageName, versionName = m?.versionName, versionCode = m?.versionCode,
            signer = signer, endpoints = endpoints, notes = ctx.notes.distinct(), scannedAt = clock(), appLabel = appLabel,
            installSource = installSource,
        )
    }
}

object EngineFactory {
    fun fromAssets(
        read: (String) -> String, dexReader: DexReader, verifier: SignatureVerifier,
        registrable: ((String) -> String?)? = PublicSuffixList.fromResource()::registrableDomain,
    ): Scanner =
        Scanner(
            rules = RuleSet.parse(read("rules/weights_v1_2.json")),
            dexRules = DexRules.load(read),
            attachmentRules = AttachmentRules.load(read("rules/attachments.json")),
            registrable = registrable,
            dexReader = dexReader,
            verifier = verifier,
            brands = BrandCatalog.fromResources(),
        )
}
