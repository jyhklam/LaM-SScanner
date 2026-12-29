# LaM-SScanner Milestone 1 (MVP) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Status:** completed. Current version: **v1.19** (rules 1.4); see `../../../CHANGELOG.md`.

**Goal:** An offline Android app that scans APKs/bundles, attachments, installed apps and links, explains the evidence in plain language with calibrated scores, and can hand a non-High-risk APK to Android's installer.

**Architecture:** `:engine` is a pure Kotlin/JVM library (parsers, analyzers, rules, scoring, link inspection, report codec) with only `kotlinx-serialization-json` (tree API, no compiler plugin) as a core dependency; `apksig` and `dexlib2` are used only inside `engine/.../adapters/`. `:app` is a thin Compose + Room shell that feeds the engine `RandomAccessSource`s from SAF/PackageManager and renders reports.

**Tech Stack:** Kotlin, Gradle KTS + version catalog, AGP, Jetpack Compose M3, Room (KSP), Coroutines, apksig, smali-dexlib2, JUnit 4, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-11-26-sscanner-architecture-blueprint.md` (+ the two v1.3 source documents in the repo root). Mockups: `docs/mockups/`.

## Global Constraints

- Official name **LaM-SScanner** everywhere a person reads it (app label, titles, notifications, About, README, CI artifact `LaM-SScanner-debug-apk`); Kotlin identifiers use `LaMSScanner` (no hyphen allowed). `applicationId = com.lam.sscanner`; engine package root `com.lam.sscanner.engine`; app package root `com.lam.sscanner`.
- `minSdk = 26`, `targetSdk = 35`, JDK 17 toolchain.
- App manifest permissions, complete list: `QUERY_ALL_PACKAGES`, `REQUEST_INSTALL_PACKAGES`. Plus `<uses-permission android:name="android.permission.INTERNET" tools:node="remove"/>`.
- No network library, analytics, Firebase, Hilt. Engine code must not import `android.*`, `java.net.Socket`, `java.net.URLConnection`, `java.net.HttpURLConnection`, `java.net.InetAddress`, `java.net.URL` (CI grep).
- Never write untrusted bytes to disk. Native `.so` read in 64 KB (65536-byte) chunks. Per-DEX cap 64 MB; nested compressed split in-memory cap 48 MB; per-scan inflate budget 512 MB; per-scan wall clock 5 min.
- Weights are exactly the v1.2 table (blueprint §4 / spec §9). Tiers: LOW 0–24 "Low risk", CAUTION 25–59 "Caution", HIGH 60–100 "High risk". Clamp 0–100.
- Copy: never the word "safe" as a verdict. Exact strings: "No suspicious indicators found", "Scan incomplete", "No trusted baseline", "Installer unknown", "Destination unknown", "Suspicious link", "No suspicious indicators found (offline)", "Points add up; the score stops at 100.", "Offline — nothing you scan leaves this phone".
- Finding badge text = `"<Severity word> · +<points>"`; suppressed → `"Covered by <title of suppressing rule>"`. Severity words: Critical, High, Medium, Low, Info.
- No real malware samples in the repo; all fixtures are synthesized in tests.
- Local verification (this sandbox has no Maven access): `/home/claude/tools/kt-test.sh <repo> [TestFQN…]` compiles `engine/` except `adapters/` and runs JUnit 4. CI runs the real Gradle build.

## Review Focus

1. **Truncated / garbage ZIP** (EOCD missing, CD offset past EOF, entry count lies) → coverage INCOMPLETE with reason, no exception escapes, **no** `CRIT_BADPACK_TAMPER`. Test: Task 4 `truncatedArchiveIsIncompleteNotTamper`.
2. **Popular legitimate APK** whose Play-services/AndroidX code uses `DexClassLoader` → no `CRIT_SDK_DYN_LOAD`. Test: Task 7 `knownLibraryDexLoaderIsNotSdkLoader`.
3. **Huge DEX / huge nested split** → PARTIAL/SKIPPED coverage, bounded memory. Test: Task 12 `oversizedDexIsPartialNotCrash` using a size-only fake source.
4. **Shared text with no URL, 50 URLs, or a 10 000-char URL** → empty list / first 20 / MALFORMED, never a crash. Test: Task 13 `extractorBounds`.
5. **File replaced between scan and Install** → hash mismatch blocks install. Test: Task 12 `installPolicyRejectsHashMismatch`.

---

## Shared contracts (used by many tasks)

### Signal vocabulary (analyzers emit, rules consume)

`Signal(id, origin, evidence)`; ids are lowercase-prefixed:

| Prefix | Emitted by | Ids |
|---|---|---|
| `perm:` | manifest | `perm:<NAME>` with `android.permission.` stripped (e.g. `perm:READ_SMS`) |
| `svc:` | manifest | `svc:accessibility` (service perm `BIND_ACCESSIBILITY_SERVICE`), `svc:notification_listener` (`BIND_NOTIFICATION_LISTENER_SERVICE`), `svc:hce` (`BIND_NFC_SERVICE`), `svc:vpn` (`BIND_VPN_SERVICE`), `svc:device_admin` (receiver `BIND_DEVICE_ADMIN`), `svc:call_screening` (`BIND_SCREENING_SERVICE`), `svc:fcm` (action `com.google.firebase.MESSAGING_EVENT`), `svc:sync_adapter` (action `android.content.SyncAdapter`) |
| `recv:` | manifest | `recv:BOOT_COMPLETED`, `recv:LOCKED_BOOT_COMPLETED`, `recv:USER_PRESENT`, `recv:SMS_RECEIVED`, `recv:PACKAGE_ADDED` |
| `manifest:` | manifest | `debuggable`, `allow_backup`, `cleartext`, `exported_unprotected`, `no_launcher`, `foreign_startup`, `hce_payment` (payment aid-group found in any `res/xml/*.xml`) |
| `api:` | dex (any origin, excluding known libraries) | from `apk_signals.json` (e.g. `api:MediaProjection`, `api:Accessibility.getRootInActiveWindow`, `api:Accessibility.dispatchGesture`, `api:Accessibility.performGlobalAction`, `api:AccessibilityNode.performAction`, `api:PackageInstaller.createSession`, `api:DownloadManager`, `api:IsoDep`, `api:WebSocket`, `api:Socket`, `api:VpnService.Builder`, `api:Runtime.exec`, `api:SmsManager.sendTextMessage`, `api:ClipboardManager.getPrimaryClip`, `api:http`, `api:file_read`, `api:sms_read`, `api:WebView.addJavascriptInterface`, `api:WorkManager`, `api:JobScheduler`, `api:dexloader`) |
| `fp:` / `sdk:` | dex | `fp:dexloader`, `sdk:dexloader`, `sdk:hidden_webview`, `sdk:jsbridge_sensitive` (third-party non-library `@JavascriptInterface` method touching File/Environment/Clipboard) |
| `dex:` | dex | `self_hide`, `sticky`, `trust_all`, `obfuscation` |
| `bg:` | dex | `bg:sensor` |
| `intent:` | dex strings | `intent:APPLICATION_DEVELOPMENT_SETTINGS` |
| `startup:` | dex (Application + launcher classes) | `startup:settings_redirect` |
| `str:` | dex strings | `str:loopback` (`127.0.0.1`/`localhost`), `str:com.android.vending` |
| `zip:` / `axml:` | archive / manifest parser | `zip:tamper`, `axml:tamper` |
| `asset:` | assets | `asset:hidden_payload`, `asset:hermes` |
| `native:` | .so | `native:shell` |
| `endpoint:` | endpoints | `endpoint:webhook`, `endpoint:raw_ip` |
| `sign:` | signature | `sign:v1_only`, `sign:debug_key`, `sign:mismatch` |
| `tracker:` | dex | `tracker:<id>` |
| `attach:` | attachment | `attach:disguised_exec`, `attach:zip_dangerous`, `attach:pdf_active` |

### Rule table (`app/src/main/assets/rules/weights_v1_2.json`)

Condition grammar: string = atom (exact id, or prefix ending `*`); `{"all":[…]}`; `{"any":[…]}`.

| Rule | Pts | Sev | Kind | Condition | Suppresses |
|---|---|---|---|---|---|
| CRIT_DISGUISED_EXEC | 95 | CRITICAL | single | `attach:disguised_exec` | CRIT_ZIP_DANGEROUS |
| CRIT_CERT_MISMATCH | 90 | CRITICAL | single | `sign:mismatch` | |
| CRIT_RAT_COMBO | 90 | CRITICAL | combo | all(`api:MediaProjection`, any(`api:Accessibility.getRootInActiveWindow`,`api:Accessibility.dispatchGesture`,`api:Accessibility.performGlobalAction`)) | |
| CRIT_AUTO_INSTALL_DROP | 90 | CRITICAL | combo | all(any(`perm:REQUEST_INSTALL_PACKAGES`,`api:PackageInstaller.createSession`), any(`svc:accessibility`,`api:Accessibility.dispatchGesture`,`api:AccessibilityNode.performAction`)) | MED_INSTALL_PKGS, HIGH_SESSION_DROPPER |
| CRIT_NFC_RELAY | 85 | CRITICAL | combo | all(`perm:NFC`, any(`svc:hce`,`api:IsoDep`), any(`api:WebSocket`,`api:Socket`)) | LOW_INTERNET |
| CRIT_BANK_OVERLAY | 85 | CRITICAL | combo | all(`svc:accessibility`,`perm:SYSTEM_ALERT_WINDOW`, any(`perm:INTERNET`,`api:WebView.addJavascriptInterface`)) | LOW_INTERNET |
| CRIT_SDK_JS_BRIDGE | 80 | CRITICAL | single | `sdk:jsbridge_sensitive` | |
| CRIT_ADB_WIRELESS_HIJACK | 80 | CRITICAL | combo | all(`intent:APPLICATION_DEVELOPMENT_SETTINGS`, any(`str:loopback`,`api:Runtime.exec`)) | |
| CRIT_SDK_DYN_LOAD | 75 | CRITICAL | single | any(`sdk:dexloader`,`sdk:hidden_webview`) | |
| CRIT_HIDDEN_ASSET_DROP | 75 | CRITICAL | combo | all(`asset:hidden_payload`, any(`api:dexloader`,`perm:REQUEST_INSTALL_PACKAGES`)) | MED_INSTALL_PKGS, HIGH_FIRST_PARTY_DROP |
| CRIT_FAKE_VPN_BLIND | 70 | CRITICAL | combo | all(`api:VpnService.Builder`, any(`str:com.android.vending`,`perm:REQUEST_INSTALL_PACKAGES`)) | MED_VPN_SERVICE_UNEXP, MED_INSTALL_PKGS |
| CRIT_BADPACK_TAMPER | 65 | CRITICAL | single | any(`zip:tamper`,`axml:tamper`) | |
| CRIT_ZIP_DANGEROUS | 65 | CRITICAL | single | `attach:zip_dangerous` | |
| HIGH_SESSION_DROPPER | 55 | HIGH | combo | all(`api:PackageInstaller.createSession`, any(`perm:INTERNET`,`api:DownloadManager`)) | MED_INSTALL_PKGS, LOW_INTERNET |
| HIGH_FCM_C2_COMBO | 55 | HIGH | combo | all(`svc:fcm`, any(`perm:READ_SMS`,`perm:READ_CALL_LOG`,`api:ClipboardManager.getPrimaryClip`,`api:file_read`)) | |
| HIGH_OTP_EXFIL | 55 | HIGH | combo | all(any(`perm:RECEIVE_SMS`,`perm:READ_SMS`), any(`api:http`,`endpoint:raw_ip`)) | LOW_INTERNET |
| HIGH_BG_SENSOR_SPY | 55 | HIGH | single | `bg:sensor` | |
| HIGH_SMS_CALL_ABUSE | 50 | HIGH | combo | all(any(`api:SmsManager.sendTextMessage`,`svc:call_screening`), `perm:INTERNET`) | LOW_INTERNET |
| HIGH_BG_EXFIL | 50 | HIGH | combo | all(any(`recv:BOOT_COMPLETED`,`dex:sticky`), any(`api:file_read`,`api:sms_read`,`api:ClipboardManager.getPrimaryClip`), `api:http`) | |
| HIGH_NOTIF_WORM | 50 | HIGH | combo | all(`svc:notification_listener`,`perm:INTERNET`) | LOW_INTERNET |
| HIGH_SELF_HIDE | 50 | HIGH | single | `dex:self_hide` | |
| HIGH_FIRST_PARTY_DROP | 45 | HIGH | combo | all(`fp:dexloader`,`perm:INTERNET`) | LOW_INTERNET |
| HIGH_STARTUP_REDIRECT | 45 | HIGH | single | `startup:settings_redirect` | |
| HIGH_WEBHOOK_C2 | 45 | HIGH | single | any(`endpoint:webhook`,`endpoint:raw_ip`) | |
| HIGH_FOREIGN_STARTUP | 40 | HIGH | single | `manifest:foreign_startup` | |
| MED_PDF_ACTIVE | 30 | MEDIUM | single | `attach:pdf_active` | |
| MED_VPN_SERVICE_UNEXP | 30 | MEDIUM | single | `svc:vpn` | |
| MED_ALL_FILES | 25 | MEDIUM | single | `perm:MANAGE_EXTERNAL_STORAGE` | |
| MED_INSTALL_PKGS | 25 | MEDIUM | single | `perm:REQUEST_INSTALL_PACKAGES` | |
| MED_DEBUG_BUILD | 25 | MEDIUM | single | any(`manifest:debuggable`,`sign:debug_key`) | |
| MED_NATIVE_SHELL | 25 | MEDIUM | single | `native:shell` | |
| MED_OBFUSCATION | 20 | MEDIUM | single | `dex:obfuscation` | |
| MED_WEAK_TLS | 20 | MEDIUM | single | `dex:trust_all` | |
| MED_CLEARTEXT_IPC | 15 | MEDIUM | single | any(`manifest:cleartext`,`manifest:exported_unprotected`) | |
| MED_V1_SIGNING | 15 | MEDIUM | single | `sign:v1_only` | |
| LOW_BG_SYNC | 5 | LOW | single | any(`api:WorkManager`,`api:JobScheduler`) | |
| LOW_ALLOW_BACKUP | 5 | LOW | single | `manifest:allow_backup` | |
| LOW_TRACKER_SDK | 3 | LOW | perMatch cap 15 | `tracker:*` | |
| LOW_INTERNET | 2 | LOW | single | `perm:INTERNET` | |

Each rule also carries `title`, `why`, `next` (plain-language copy, Option A). Informational notes (0 pts, `INFO`) come from a separate `"info"` array: `manifest:no_launcher`, `recv:*`, `asset:hermes`, `svc:device_admin`, `manifest:hce_payment`, `svc:sync_adapter`.

---

### Task 1: Repository scaffold, CI, version probe

**Files:**
- Create: `settings.gradle.kts`, `build.gradle.kts`, `gradle.properties`, `gradle/libs.versions.toml`, `gradlew`, `gradlew.bat`, `gradle/wrapper/*`, `.gitignore`, `README.md`
- Create: `engine/build.gradle.kts`, `engine/src/main/kotlin/com/lam/sscanner/engine/EngineInfo.kt`, `engine/src/test/kotlin/com/lam/sscanner/engine/EngineInfoTest.kt`
- Create: `app/build.gradle.kts`, `app/proguard-rules.pro`, `app/src/main/AndroidManifest.xml`, `app/src/main/kotlin/com/lam/sscanner/MainActivity.kt`, `app/src/main/res/values/strings.xml`, `app/src/main/res/values/themes.xml`
- Create: `.github/workflows/build-apk.yml`, `scripts/check-engine-imports.sh`, `scripts/check-apk-permissions.sh`, `scripts/probe-versions.sh`

**Interfaces:**
- Produces: `object EngineInfo { const val RULES_SCHEMA = "sscanner.rules/1.3"; const val WEIGHTS_VERSION = "1.2" }`; engine source set includes `../app/src/main/assets` as a **test resource** dir so tests read `rules/*.json`.

Pins (conservative, known-published; probe reports newer for a later bump): Gradle 8.11.1 · AGP 8.7.3 · Kotlin 2.1.0 (+ `org.jetbrains.kotlin.plugin.compose` 2.1.0) · KSP 2.1.0-1.0.29 · Compose BOM 2024.12.01 · activity-compose 1.9.3 · lifecycle 2.8.7 · navigation-compose 2.8.5 · room 2.6.1 · core-ktx 1.15.0 · apksig 8.7.3 · `com.android.tools.smali:smali-dexlib2` 3.0.3 · coroutines 1.9.0 · kotlinx-serialization-json 1.7.3 · junit 4.13.2. `compileSdk = 35`.

- [ ] **Step 1:** Write `EngineInfoTest.rulesSchemaIs13` asserting `EngineInfo.RULES_SCHEMA == "sscanner.rules/1.3"`. Run locally → FAIL (unresolved).
- [ ] **Step 2:** Implement `EngineInfo`; engine `build.gradle.kts` = `kotlin("jvm")`, `jvmToolchain(17)`, deps: serialization-json, apksig, smali-dexlib2, junit; `sourceSets.test.resources.srcDir("../app/src/main/assets")`.
- [ ] **Step 3:** App module: Compose enabled, Room via KSP, manifest with only the two permissions + INTERNET `tools:node="remove"`, `MainActivity` showing "LaM-SScanner". Generate wrapper with local Gradle: `gradle wrapper --gradle-version 8.11.1` in an empty temp dir, copy files.
- [ ] **Step 4:** Workflow `build-apk.yml` (on push/PR/workflow_dispatch), JDK 17 (temurin), `gradle/actions/setup-gradle@v4`, jobs: `guards` (`scripts/check-engine-imports.sh` fails on any forbidden import listed in Global Constraints) → `engine-test` (`./gradlew :engine:test`, upload test reports on failure) → `build-apk` (`./gradlew :app:assembleDebug`, `scripts/check-apk-permissions.sh app/build/outputs/apk/debug/app-debug.apk` uses `$ANDROID_HOME/build-tools/*/aapt2 dump permissions` and fails if `android.permission.INTERNET` appears or anything outside the two allowed + `<applicationId>.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`; upload artifact `LaM-SScanner-debug-apk`). Separate non-blocking job `version-probe` runs `scripts/probe-versions.sh` (curl each `maven-metadata.xml`, print latest non-alpha/beta/rc per coordinate to `$GITHUB_STEP_SUMMARY`).
- [ ] **Step 5:** Run local test → PASS. Run `bash scripts/check-engine-imports.sh` → exit 0.
- [ ] **Step 6:** Commit `chore: scaffold engine/app modules and CI`.

### Task 2: Byte sources, hashing, budgets

**Files:** Create `engine/.../io/RandomAccessSource.kt`, `io/Sources.kt`, `io/Hashing.kt`, `io/ScanBudget.kt`; Test `io/SourcesTest.kt`.

**Interfaces (Produces):**
- `interface RandomAccessSource : java.io.Closeable { val size: Long; fun read(position: Long, dst: ByteArray, offset: Int, length: Int): Int }` (returns bytes read, -1 at EOF)
- `fun RandomAccessSource.readFully(position: Long, length: Int): ByteArray` (throws `TruncatedException` if short)
- `fun RandomAccessSource.u16(pos: Long): Int`, `u32(pos: Long): Long`, `u64(pos: Long): Long` (little-endian)
- `class ByteArraySource(bytes: ByteArray)`, `class FileChannelSource(channel: java.nio.channels.FileChannel)`, `class SliceSource(parent: RandomAccessSource, offset: Long, length: Long)`
- `class TruncatedException(msg: String) : java.io.IOException(msg)`
- `object Hashing { fun sha256Hex(src: RandomAccessSource): String; fun sha256Hex(stream: java.io.InputStream): String }` — 65536-byte buffer, lowercase hex.
- `class ScanBudget(val maxInflateBytes: Long = 512L shl 20, val deadlineMillis: Long = 300_000, clock: () -> Long = System::currentTimeMillis) { fun chargeInflate(n: Long); fun checkTime(); }` — throws `BudgetExceeded(reason)`.

- [ ] **Step 1:** Tests: `sliceReadsWithinBounds`, `sliceRejectsOutOfRange` (SliceSource(parent,8,100) on 10-byte parent throws `TruncatedException` on construction), `littleEndianReaders` (bytes `01 02 03 04` → u16=0x0201, u32=0x04030201), `sha256OfAbc` = `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`, `budgetThrowsWhenExceeded`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS. **Step 5:** Commit `feat(engine): byte sources, hashing, scan budget`.

### Task 3: Report model, rule set, scorer, report codec

**Files:** Create `report/Model.kt`, `report/ReportCodec.kt`, `rules/Json.kt` (helpers), `rules/RuleSet.kt`, `rules/Scorer.kt`, `rules/Verdicts.kt`, `app/src/main/assets/rules/weights_v1_2.json`; Tests `rules/ScorerTest.kt`, `rules/RuleSetFileTest.kt`, `report/ReportCodecTest.kt`.

**Interfaces (Produces):**
- `enum class Origin { FIRST_PARTY, THIRD_PARTY, LIBRARY, MANIFEST, ARCHIVE, NATIVE, SIGNATURE, FILE }`
- `data class Signal(val id: String, val origin: Origin, val evidence: String)`
- `enum class Severity(val word: String) { CRITICAL("Critical"), HIGH("High"), MEDIUM("Medium"), LOW("Low"), INFO("Info") }`
- `enum class CheckState { COMPLETED, PARTIAL, SKIPPED, FAILED }`; `data class CheckResult(val id: String, val state: CheckState, val reason: String? = null)`
- `data class Coverage(val checks: List<CheckResult>) { val complete: Boolean }` (true iff all COMPLETED)
- `data class Finding(val ruleId: String, val severity: Severity, val points: Int, val awarded: Int, val suppressedBy: String?, val title: String, val why: String, val next: String, val evidence: List<Signal>) { val badge: String }`
- `enum class Tier(val label: String) { LOW("Low risk"), CAUTION("Caution"), HIGH("High risk") }`
- `data class ScoreResult(val score: Int, val tier: Tier, val findings: List<Finding>, val info: List<Finding>)`
- `class RuleSet(val rules: List<Rule>, val info: List<Rule>) { companion object { fun parse(json: String): RuleSet } }`; `sealed interface Cond { data class Atom(val pattern: String); data class All(val of: List<Cond>); data class AnyOf(val of: List<Cond>) }`
- `object Scorer { fun score(signals: Collection<Signal>, rules: RuleSet, expected: Set<String> = emptySet()): ScoreResult }`
- `object Verdicts { fun headline(score: ScoreResult, coverage: Coverage): String; fun quarantineEligible(score: ScoreResult): Boolean }`
- `data class TargetInfo(val kind: TargetKind, val displayName: String, val sha256: String?, val sizeBytes: Long, val source: String)`; `enum class TargetKind { APK, BUNDLE, ATTACHMENT, INSTALLED_APP }`
- `data class ScanReport(val target: TargetInfo, val score: ScoreResult, val coverage: Coverage, val headline: String, val packageName: String?, val versionName: String?, val versionCode: Long?, val signer: SignerSummary?, val endpoints: EndpointSet?, val notes: List<String>, val scannedAt: Long)`
- `object ReportCodec { fun encode(r: ScanReport): String; fun decode(s: String): ScanReport }` (buildJsonObject tree API; `SignerSummary`/`EndpointSet` types defined in Tasks 9/10 — add a placeholder `data class` in their files now, filled later)

Scoring algorithm (exact):
1. Evaluate every rule; `single`/`combo` fire once with evidence = matched signals; `perMatch` fires with `points = min(cap, pts × distinct matching ids)`.
2. For every fired rule R (in descending points order), each id in `R.suppresses` that fired gets `awarded = 0, suppressedBy = R.id` unless already suppressed.
3. Rules whose id ∈ `expected` → `awarded = 0, suppressedBy = "EXPECTED"`.
4. `score = clamp(Σ awarded, 0, 100)`; tier by table. Findings sorted by points desc.
5. `headline`: HIGH/CAUTION → tier label; LOW → `"No suspicious indicators found"` iff `coverage.complete` and every finding with `awarded > 0` has severity LOW, else `"Low risk"`. Incomplete coverage never changes the tier; UI shows "Scan incomplete" separately.
6. `quarantineEligible = score.score >= 60`.

- [ ] **Step 1:** Tests in `ScorerTest` (build a small RuleSet inline and also load the real file):
  - `single55StaysCaution`: signals {`svc:fcm`,`perm:READ_SMS`} → score 55, tier CAUTION.
  - `comboSuppressesConstituents`: {`perm:REQUEST_INSTALL_PACKAGES`,`svc:accessibility`,`perm:INTERNET`} with real rules → CRIT_AUTO_INSTALL_DROP awarded 90, MED_INSTALL_PKGS awarded 0 suppressedBy CRIT_AUTO_INSTALL_DROP, score 92, HIGH.
  - `clampAt100`: bank overlay + OTP + self-hide signals → score 100.
  - `trackerCap`: 7 distinct `tracker:*` → LOW_TRACKER_SDK awarded 15.
  - `expectedRuleZeroed`: expected={"MED_VPN_SERVICE_UNEXP"} with `svc:vpn` → awarded 0, suppressedBy "EXPECTED".
  - `incompleteAloneNotQuarantineEligible`: no signals, coverage with one FAILED → headline "Low risk", quarantineEligible false.
  - `confirmedHighSurvivesIncompleteCoverage`: `zip:tamper` + FAILED check → score 65, HIGH, quarantineEligible true.
  - `cleanCompleteSaysNoIndicators`: {`perm:INTERNET`} all COMPLETED → headline "No suspicious indicators found".
  - `badgeText`: Finding(CRITICAL, 85) badge == "Critical · +85".
- [ ] `RuleSetFileTest.loadsAllWeights`: real file parses; ids/points exactly equal the rule table above (assert a map of all 39 id→points).
- [ ] `ReportCodecTest.roundTrip`: encode→decode equals original for a report with findings, coverage, nulls.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement + write the JSON file (all rules, info array, plain-language title/why/next for each). **Step 4:** PASS. **Step 5:** Commit `feat(engine): rules, calibrated scorer, report model`.

### Task 4: Raw ZIP inspector and entry streamer (BadPack)

**Files:** Create `zip/ZipModel.kt`, `zip/RawZipInspector.kt`, `zip/EntryStreamer.kt`; Test `zip/RawZipInspectorTest.kt`, test helper `testkit/ZipBuilder.kt` (writes LFH/CD/EOCD with per-entry overrides: lfhMethod, lfhSizes, cdName, duplicate, data descriptor flag).

**Interfaces (Produces):**
- `data class ZipEntryInfo(val name: String, val method: Int, val compressedSize: Long, val uncompressedSize: Long, val lfhOffset: Long, val dataOffset: Long, val flags: Int, val crc: Long)`
- `data class ZipInspection(val entries: List<ZipEntryInfo>, val tamper: List<String>, val incomplete: String?)` — `tamper` = human-readable contradictions; `incomplete` = reason when parsing could not finish.
- `object RawZipInspector { fun inspect(src: RandomAccessSource, maxEntries: Int = 200_000): ZipInspection }`
- `class EntryStreamer(src: RandomAccessSource, budget: ScanBudget) { fun open(e: ZipEntryInfo, maxBytes: Long): java.io.InputStream; fun readAll(e: ZipEntryInfo, maxBytes: Int): ByteArray; fun storedSlice(e: ZipEntryInfo): RandomAccessSource? }` — method 0 → slice; 8 → Inflater; any other method → treated as STORED (Android behaviour) and recorded by inspector as tamper evidence "unknown compression method N on <name>". Exceeding `maxBytes` throws `BudgetExceeded`.

Tamper = any of: LFH vs CD method mismatch; LFH vs CD compressed/uncompressed size mismatch when flag bit 3 is clear; LFH name ≠ CD name; duplicate CD names; entries' data ranges overlapping; non-standard method; more than one EOCD signature in the tail where both parse. Incomplete = no EOCD in last 65 557 bytes; CD offset/size beyond file; LFH signature missing at offset; entry count > maxEntries; any `TruncatedException`.

- [ ] **Step 1:** Tests: `cleanZipHasNoTamper`, `methodMismatchIsTamper` (CD says 8, LFH says 0), `sizeMismatchIsTamper`, `descriptorFlagAllowsZeroLfhSizes`, `duplicateNamesIsTamper`, `unknownMethodIsTamper` (method 99), `truncatedArchiveIsIncompleteNotTamper` (cut last 30 bytes → `incomplete != null`, `tamper.isEmpty()`), `zip64EocdLocatorRead`, `inflateCapThrows` (entry inflating to 2 MB with maxBytes 1 MB → `BudgetExceeded`).
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(engine): raw ZIP inspector with BadPack checks`.

### Task 5: Binary manifest (AXML) parser

**Files:** Create `axml/AxmlParser.kt`, `axml/ManifestModel.kt`; Test `axml/AxmlParserTest.kt`, helper `testkit/AxmlBuilder.kt` (encodes a small element tree with string pool, resource-id map, typed attrs: string, boolean, int).

**Interfaces (Produces):**
- `data class XmlElement(val name: String, val attrs: Map<String, String>, val children: List<XmlElement>)` — attr keys are local names (`name`, `exported`, `permission`, `category`…) ; resolved via resource id map when the name string is empty (obfuscated attr names).
- `sealed interface AxmlResult { data class Ok(val root: XmlElement) ; data class Tamper(val reason: String) ; data class Incomplete(val reason: String) }`
- `object AxmlParser { fun parse(bytes: ByteArray, maxDepth: Int = 64, maxNodes: Int = 100_000): AxmlResult }`
- `data class Component(val type: String /*activity|service|receiver|provider|activity-alias*/, val name: String /*fully qualified*/, val exported: Boolean?, val permission: String?, val actions: Set<String>, val categories: Set<String>, val hasIntentFilter: Boolean, val targetActivity: String?)`
- `data class ManifestModel(val packageName: String, val versionCode: Long?, val versionName: String?, val minSdk: Int?, val targetSdk: Int?, val usesPermissions: Set<String>, val applicationClass: String?, val debuggable: Boolean, val allowBackup: Boolean?, val usesCleartext: Boolean?, val components: List<Component>, val metaData: Map<String, String>) { val launcherActivities: List<Component> }`
- `object ManifestReader { fun read(root: XmlElement): ManifestModel }` (resolves `.Foo` and `Foo` relative names against package).

Tamper (provable): chunk size exceeds remaining bytes; string-pool offset/index outside pool; header size < 8; element end without start. Incomplete: unknown chunk types that cannot be skipped, depth/node caps, size > 4 MB.

- [ ] **Step 1:** Tests: `parsesPackageAndPermissions`, `resolvesRelativeComponentNames`, `exportedDefaultsWithIntentFilter` (exported=null, hasIntentFilter=true), `launcherDetected`, `stringIndexOutOfPoolIsTamper`, `chunkOverrunIsTamper`, `deepNestingIsIncomplete`, `obfuscatedAttrNameResolvedByResourceId` (empty name string + id 0x01010003 → "name").
- [ ] **Step 2–4.** **Step 5:** Commit `feat(engine): bounded AXML manifest parser`.

### Task 6: Manifest analyzer

**Files:** Create `analyze/ManifestAnalyzer.kt`; Test `analyze/ManifestAnalyzerTest.kt`.

**Interfaces:**
- Consumes: `ManifestModel`, `XmlElement` (res/xml docs).
- Produces: `object ManifestAnalyzer { fun signals(m: ManifestModel, xmlResources: List<XmlElement>): List<Signal> }`

Rules: `perm:` for each uses-permission (short name; non-`android.permission.` permissions kept fully qualified). `svc:` per table by component `permission` attribute / intent actions. `recv:` for receivers with matching actions (`android.intent.action.BOOT_COMPLETED` → `recv:BOOT_COMPLETED`, `android.provider.Telephony.SMS_RECEIVED` → `recv:SMS_RECEIVED`, etc.). `manifest:exported_unprotected` when a component has `exported == true` **or** (`exported == null` and `hasIntentFilter` and targetSdk < 31), with no `permission`, excluding the launcher activity and `svc:*`-bound components. `manifest:no_launcher` when `launcherActivities` empty. `manifest:foreign_startup` when application class or any launcher activity's package shares neither the manifest package nor its first two segments (skip `androidx.`/`android.` framework defaults like `androidx.multidex.MultiDexApplication`, `android.app.Application`). `manifest:hce_payment` when any xml resource contains `aid-group` with `category="payment"`.

- [ ] **Step 1:** Tests: `permissionsShortNamed`, `accessibilityServiceSignal`, `fcmServiceSignal`, `bootReceiverSignal`, `exportedWithoutPermissionFlagged`, `launcherNotCountedAsExportedUnprotected`, `noLauncherIsInfoSignal`, `foreignApplicationClassFlagged` (`np.manager.FuckSign` app class in `com.example.app` → signal), `multidexApplicationNotForeign`, `paymentAidGroupDetected`.
- [ ] **Steps 2–5.** Commit `feat(engine): manifest analyzer signals`.

### Task 7: DEX model, behaviour analyzer, dexlib2 adapter

**Files:** Create `dex/DexModel.kt`, `dex/DexAnalyzer.kt`, `dex/KnownLibraries.kt`, `adapters/Dexlib2Reader.kt`, `app/src/main/assets/rules/apk_signals.json`, `app/src/main/assets/rules/known_libraries.json`, `app/src/main/assets/rules/trackers_min.json`, `app/src/main/assets/rules/settings_redirects.json`; Tests `dex/DexAnalyzerTest.kt` (model-level, local), `adapters/Dexlib2ReaderTest.kt` (CI only: writes a DEX with `DexPool` and reads it back).

**Interfaces (Produces):**
- `data class MethodRef(val owner: String /* Lcom/x/Y; */, val name: String)`
- `data class DexMethod(val name: String, val annotations: Set<String>, val invokes: List<MethodRef>, val strings: List<String>, val intConsts: Set<Int>, val instructionCount: Int, val returnsConstTrue: Boolean)`
- `data class DexClass(val name: String, val superName: String?, val interfaces: List<String>, val methods: List<DexMethod>)`
- `fun interface DexReader { fun read(dexBytes: ByteArray, visit: (DexClass) -> Unit) }`
- `class Dexlib2Reader : DexReader` (adapters; `DexBackedDexFile(Opcodes.getDefault(), bytes)`, iterate classes; per method instructions: `ReferenceInstruction` with `MethodReference` → invokes, `StringReference` → strings, `NarrowLiteralInstruction` → intConsts; `returnsConstTrue` = body is `const/4 vX, 1` + `return vX`)
- `class DexAnalyzer(packageName: String, startupClasses: Set<String>, cfg: DexRules) { fun accept(c: DexClass); fun finish(): DexFindings }`
- `data class DexFindings(val signals: List<Signal>, val strings: List<StringHit>, val classCount: Int)`; `data class StringHit(val value: String, val origin: Origin)` (strings kept only if they look like URLs/IPs/hosts; cap 5 000)
- `class DexRules(apiMap: Map<MethodRef, String>, ownerOnly: Map<String, String>, knownLibraryPrefixes: List<String>, trackers: Map<String, String> /*prefix→trackerId*/, settingsRedirects: Set<String>) { companion object { fun load(read: (String) -> String): DexRules } }`

Origin: class package starts with manifest package or its first two segments → FIRST_PARTY; else starts with a `known_libraries.json` prefix (`androidx.`, `android.support.`, `kotlin.`, `kotlinx.`, `com.google.android.gms.`, `com.google.firebase.`, `com.google.android.material.`, `okhttp3.`, `okio.`, `retrofit2.`, `com.squareup.`, `org.jetbrains.`, `com.facebook.react.`, `j$.`) → LIBRARY; else THIRD_PARTY. `api:*` signals come from FIRST_PARTY + THIRD_PARTY only, except `api:http` which also counts LIBRARY (OkHttp use is real networking).
Derived signals:
- `fp:dexloader` / `sdk:dexloader`: `DexClassLoader.<init>`, `InMemoryDexClassLoader.<init>`, `PathClassLoader.<init>` in FIRST_PARTY / THIRD_PARTY. Also `api:dexloader` for either.
- `sdk:jsbridge_sensitive`: THIRD_PARTY method annotated `Landroid/webkit/JavascriptInterface;` invoking any owner `Ljava/io/File;`, `Landroid/os/Environment;`, `Landroid/content/ClipboardManager;`.
- `sdk:hidden_webview`: THIRD_PARTY class invoking `WebView.loadUrl`/`evaluateJavascript` and `View.setVisibility` with intConst 4 or 8, or `setLayoutParams` with `LayoutParams.<init>` and intConsts ⊇ {0, 1} → simplified: setVisibility+const 8 in same method.
- `dex:self_hide`: method invoking `PackageManager.setComponentEnabledSetting` with intConst 2 in the same method, FIRST_PARTY or THIRD_PARTY.
- `dex:sticky`: method `onStartCommand` in class with super chain reaching `Landroid/app/Service;` with `returnsConst 1` (intConsts == {1} and instructionCount ≤ 3).
- `dex:trust_all`: class implementing `Ljavax/net/ssl/X509TrustManager;` whose `checkServerTrusted` has instructionCount ≤ 1; or implementing `HostnameVerifier` with `verify.returnsConstTrue`.
- `bg:sensor`: class whose super chain reaches `Service`, `BroadcastReceiver`, `androidx/work/Worker`, `androidx/work/CoroutineWorker`, `android/app/job/JobService` invoking `MediaRecorder.start`, `AudioRecord.startRecording`, `CameraManager.openCamera`, or (`LocationManager.requestLocationUpdates`/`FusedLocationProviderClient.requestLocationUpdates` **and** manifest has `ACCESS_BACKGROUND_LOCATION` — passed in via constructor flag). Super chains resolved in `finish()` from a name→super map.
- `startup:settings_redirect`: startup classes (application class + launcher activities) containing a string from `settings_redirects.json` (ACCESSIBILITY_SETTINGS, MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, action.MANAGE_OVERLAY_PERMISSION, MANAGE_UNKNOWN_APP_SOURCES). `intent:APPLICATION_DEVELOPMENT_SETTINGS` from any FP/TP string.
- `str:loopback` (`127.0.0.1`, `localhost`), `str:com.android.vending` from FP/TP strings.
- `dex:obfuscation`: ≥ 40 % of FP+TP classes have a simple name of ≤ 2 chars and count ≥ 50; or packer lib/asset names passed in (`libjiagu`, `libsecexe`, `libDexHelper`, `libprotectClass`, `libshell`) — set via `markPacker()`.
- `tracker:<id>`: first class matching a `trackers_min.json` prefix per tracker id (seed ~25 common: Google Analytics/Firebase Analytics, AppsFlyer, Adjust, Facebook Ads/Analytics, Unity Ads, AppLovin, ironSource, Vungle, Chartboost, InMobi, Mintegral, Pangle, Branch, OneSignal, Mixpanel, Amplitude, Segment, Sentry, Crashlytics, Bugsnag, Braze, CleverTap, MoEngage, Yandex Metrica).

- [ ] **Step 1:** Model-level tests: `mediaProjectionPlusAccessibilityGestureSignals` (expect `api:MediaProjection`, `api:Accessibility.dispatchGesture`), `knownLibraryDexLoaderIsNotSdkLoader` (`Lcom/google/android/gms/dynamite/DynamiteModule;` invoking DexClassLoader → no `sdk:dexloader`, no `api:dexloader`), `unknownSdkDexLoaderFlagged` (`Lcom/adx/mob/Loader;` → `sdk:dexloader`), `firstPartyDexLoader`, `jsBridgeInSdkReadingFile`, `jsBridgeFirstPartyNotSdkSignal`, `selfHideNeedsConst2`, `trustAllManager`, `bgSensorViaIndirectService` (A extends BaseSvc extends Service; A calls AudioRecord.startRecording), `startupRedirectOnlyInStartupClasses`, `trackerCountedOncePerId`, `obfuscationThreshold`.
- [ ] **Step 2–4** (local, model tests). Adapter test runs in CI only.
- [ ] **Step 5:** Commit `feat(engine): DEX behaviour analyzer with SDK isolation`.

### Task 8: Native library, hidden asset and Hermes scanners

**Files:** Create `nativelib/SoStringScanner.kt`, `assets/AssetScanner.kt`; Tests `nativelib/SoStringScannerTest.kt`, `assets/AssetScannerTest.kt`.

**Interfaces (Produces):**
- `object SoStringScanner { const val CHUNK = 65536; fun scan(input: java.io.InputStream, origin: String, maxBytes: Long): SoResult }`; `data class SoResult(val signals: List<Signal>, val strings: List<StringHit>, val truncated: Boolean)` — printable ASCII runs ≥ 6 chars, carry-over of up to 255 bytes across chunk boundaries; `native:shell` when a run equals/contains `/system/bin/sh`, or is exactly `su`, or contains `/system/xbin/su`, ` adb `/`adb shell`, `getevent`.
- `object AssetScanner { fun inspect(name: String, head: ByteArray /*first ≤1 MB*/): List<Signal>; fun entropy(bytes: ByteArray): Double }` — applies to names under `assets/` or `res/raw/` (Unicode-normalised NFKC, lowercase) : head starts `PK\u0003\u0004` with inner `AndroidManifest.xml` hint or `dex\n` → `asset:hidden_payload`; entropy > 7.5 over ≥ 4 096 bytes → `asset:hidden_payload`; name `assets/index.android.bundle` or Hermes magic `c6 1f bc 03` → `asset:hermes`. Images/audio/fonts by magic (PNG, JPEG, WebP, OGG, MP3, TTF/OTF, gzip of known types) are excluded from the entropy rule.

- [ ] **Step 1:** Tests: `findsShellAcrossChunkBoundary` (`/system/bin/sh` split at byte 65534), `rawIpStringCollected`, `dexMagicInAssetFlagged`, `pngNotEntropyFlagged`, `randomBlobEntropyFlagged` (SecureRandom 8 KB → entropy > 7.9), `hermesDetectedByName`.
- [ ] **Steps 2–5.** Commit `feat(engine): native strings and hidden asset scanners`.

### Task 9: Signature audit and baseline comparison

**Files:** Create `sign/SignerModel.kt`, `sign/SignerBaseline.kt`, `adapters/ApkSigVerifier.kt`; Tests `sign/SignerBaselineTest.kt` (local), `adapters/ApkSigVerifierTest.kt` (CI: builds unsigned zip, signs with apksig `ApkSigner` using generated RSA keys for v1-only and v2+v3 and a CN=Android Debug cert).

**Interfaces (Produces):**
- `data class CertInfo(val sha256: String, val subject: String, val issuer: String, val notBefore: Long, val notAfter: Long)`
- `data class SignerSummary(val verified: Boolean, val v1: Boolean, val v2: Boolean, val v3: Boolean, val v4: Boolean, val signers: List<CertInfo>, val lineage: List<String> /*sha256 oldest→newest*/, val debugKey: Boolean, val errors: List<String>, val baseline: BaselineResult = BaselineResult.NO_BASELINE)`
- `fun interface SignatureVerifier { fun verify(src: RandomAccessSource, minSdk: Int): SignerSummary }`; `class ApkSigVerifier : SignatureVerifier` (apksig `ApkVerifier.Builder(DataSource)`; adapt `RandomAccessSource` → `com.android.apksig.util.DataSource`).
- `enum class BaselineResult { MATCH, ROTATED_OK, MISMATCH, NO_BASELINE }`
- `data class TrustedSigners(val current: Set<String>, val lineage: List<String>)`
- `object SignerBaseline { fun compare(s: SignerSummary, trusted: TrustedSigners?): BaselineResult; fun signals(s: SignerSummary): List<Signal> }` — `sign:v1_only` when v1 && !v2 && !v3; `sign:debug_key` when any subject contains `CN=Android Debug`; `sign:mismatch` only when baseline == MISMATCH. ROTATED_OK when scanned signer ∈ trusted.lineage∪current or scanned lineage contains any trusted cert.

- [ ] **Step 1 (local):** `matchSameCert`, `rotationViaScannedLineage`, `rotationViaTrustedLineage`, `mismatchEmitsSignal`, `noBaselineNoSignal`, `debugSubjectDetected`, `v1OnlyDetected`.
- [ ] **Step 2–4.** CI test verifies the adapter reports v1/v2/v3 correctly for the three generated APKs.
- [ ] **Step 5:** Commit `feat(engine): signature audit and trusted baseline`.

### Task 10: Endpoint extractor and hosts export

**Files:** Create `endpoints/EndpointExtractor.kt`; Test `endpoints/EndpointExtractorTest.kt`.

**Interfaces (Produces):**
- `data class Endpoint(val value: String, val host: String?, val kind: EndpointKind, val origin: Origin)`; `enum class EndpointKind { URL, DOMAIN, IP, WEBHOOK }`
- `data class EndpointSet(val firstParty: List<Endpoint>, val thirdParty: List<Endpoint>)` (replace Task 3 placeholder; LIBRARY + NATIVE + THIRD_PARTY go in thirdParty)
- `object EndpointExtractor { fun extract(hits: List<StringHit>, psl: PublicSuffixList?): Pair<EndpointSet, List<Signal>>; fun hostsFile(set: EndpointSet): String }`

Rules: URLs `https?://…`, `wss?://…`; bare domains only if they end with a PSL-known suffix and have ≥ 1 label before it (needs PSL from Task 13 — pass `null` to skip bare domains until then; Task 13 wires it); IPv4 dotted quads excluding 0.x, 10.x, 127.x, 169.254.x, 172.16–31.x, 192.168.x, 255.255.255.255, version-like strings (preceded by `v` or with any octet > 255). Webhooks: `api.telegram.org/bot`, `discord.com/api/webhooks`, `discordapp.com/api/webhooks`, `*.firebaseio.com` → `endpoint:webhook`. Raw public IP in URL or as host → `endpoint:raw_ip`. Exclude `schemas.android.com`, `www.w3.org`, `xmlpull.org`, `ns.adobe.com`. Dedupe; cap 2 000. `hostsFile`: header `# LaM-SScanner export — <n> hosts`, lines `0.0.0.0 <host>` for domains, IPs listed in a trailing `# IPs:` comment block.

- [ ] **Step 1:** `extractsAndBucketsByOrigin`, `telegramBotIsWebhook`, `rawPublicIpSignal`, `privateAndVersionIpsIgnored` (`v1.2.3.4`, `192.168.1.1`, `10.0.0.1`, `127.0.0.1` → not extracted, no signal), `schemaUrlsIgnored`, `hostsFormat`.
- [ ] **Steps 2–5.** Commit `feat(engine): endpoint extractor and hosts export`.

### Task 11: Attachment scanner

**Files:** Create `attach/AttachmentScanner.kt`, `app/src/main/assets/rules/attachments.json`; Test `attach/AttachmentScannerTest.kt`.

**Interfaces (Produces):**
- `data class AttachmentResult(val signals: List<Signal>, val checks: List<CheckResult>, val detectedType: String, val notes: List<String>)`
- `object AttachmentScanner { fun scan(displayName: String, src: RandomAccessSource, cfg: AttachmentRules, budget: ScanBudget): AttachmentResult }`; `class AttachmentRules(...) { companion object { fun load(json: String): AttachmentRules } }`

Detection: magic (`%PDF-`, `PK\3\4`, `MZ`, `Rar!\x1a\x07`, `7z\xBC\xAF\x27\x1C`, `conectix` (VHD footer at size-512), ISO `CD001` at 0x8001, gzip). Script sniff on first 64 KB when not binary: markers `WScript.Shell`, `CreateObject(`, `powershell`, `cmd.exe`, `bitsadmin`, `curl `, `eval(`, `ActiveXObject`. `attach:disguised_exec` when: name contains U+202E; or ≥ 2 extensions where last is in the dangerous list (`.vbs .vbe .js .jse .wsf .bat .cmd .ps1 .exe .msi .scr .pif .lnk .hta .apk .xapk`) and the previous is a document type (`.pdf .doc .docx .xls .xlsx .jpg .png .txt`); or name ends with dot/whitespace after stripping; or claimed document extension but content is `MZ` or script-sniffed. ZIP: run `RawZipInspector` (central directory only) → `attach:zip_dangerous` if any entry name (NFKC, trimmed) ends with a dangerous extension; nested `.zip` names noted, not opened. PDF: stream tokens (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`) over up to 64 MB in 65536-byte windows with 16-byte overlap → `attach:pdf_active`. RAR/7z/VHD/ISO/IMG: check `archive.peek` = SKIPPED reason "archive type not inspected in this version".

- [ ] **Step 1:** `doubleExtensionVbs` (`Invoice.pdf.vbs`), `rtloName` (`Invoice‮fdp.exe`), `trailingDots` (`Bill..vbs.`), `pdfNamedButMz`, `cleanPdfNoSignal`, `pdfJavascriptAcrossWindowBoundary`, `zipWithInnerExe`, `zipCleanDocs`, `rarSkippedNotCrash`, `scriptSniffOnTxtNamedVbs` (content-only, `.txt` name with `WScript.Shell` → note but no disguised unless doc ext).
- [ ] **Steps 2–5.** Commit `feat(engine): attachment scanner`.

### Task 12: Scanner facade, bundles, install policy

**Files:** Create `Scanner.kt`, `bundle/BundleReader.kt`, `install/InstallPolicy.kt`; Tests `ScannerTest.kt`, `bundle/BundleReaderTest.kt`, `install/InstallPolicyTest.kt`, helper `testkit/FakeDexReader.kt`, `testkit/FakeVerifier.kt`.

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `class Scanner(rules: RuleSet, dexRules: DexRules, attachmentRules: AttachmentRules, psl: PublicSuffixList?, dexReader: DexReader, verifier: SignatureVerifier) { fun scanApkOrBundle(displayName: String, source: String, src: RandomAccessSource, trusted: TrustedSigners? = null, expected: Set<String> = emptySet(), progress: (String) -> Unit = {}): ScanReport; fun scanAttachment(displayName: String, source: String, src: RandomAccessSource): ScanReport; fun scanInstalled(displayName: String, parts: List<Pair<String, RandomAccessSource?>>, trusted: TrustedSigners?, expected: Set<String>): ScanReport; fun scanAny(displayName: String, source: String, src: RandomAccessSource): ScanReport }`
  - `object EngineFactory { fun fromAssets(read: (String) -> String, dexReader: DexReader, verifier: SignatureVerifier): Scanner }`
  - `object BundleReader { fun splits(src: RandomAccessSource, zip: ZipInspection, streamer: EntryStreamer, maxInMemory: Int = 48 shl 20): List<SplitRef> }`; `data class SplitRef(val name: String, val source: RandomAccessSource?, val skippedReason: String?)`
  - `enum class InstallOption { HIDDEN, CONFIRM, ALLOWED }`; `object InstallPolicy { fun option(r: ScanReport): InstallOption; fun hashStillMatches(r: ScanReport, current: RandomAccessSource): Boolean }` — HIGH → HIDDEN; CAUTION → CONFIRM; LOW → ALLOWED; non-APK/BUNDLE → HIDDEN.

`scanAny` routes: `.apk`/`.apks`/`.xapk`/`.apkm` names or ZIP containing `AndroidManifest.xml` (APK) or ≥ 1 `*.apk` entry (bundle) → APK path; else attachment path.
APK pipeline and coverage check ids (exact): `hash`, `zip.headers`, `manifest`, `resources.xml`, `dex`, `native`, `assets`, `signature`, `splits` (bundles only), `endpoints`. Each analyzer wrapped so any exception → that check FAILED with message; `BudgetExceeded` → PARTIAL. DEX: each `classes*.dex` > 64 MB → `dex` PARTIAL "classesN.dex exceeds 64 MB". Packers: lib names → `DexAnalyzer.markPacker()`. Bundles: base = split named `base.apk` or the one with no `split` attribute; all splits scanned for dex/native/assets; manifest/signature from base; signatures from every split must have identical signer set else `sign:mismatch` evidence "split signer differs". Endpoint signals merged. `TargetInfo.sha256` from `Hashing` over the whole file.

- [ ] **Step 1:** Tests: `minimalApkCompleteAndClean` (ZipBuilder + AxmlBuilder manifest with launcher + FakeDexReader emitting nothing + FakeVerifier v2 ok → score 0, coverage complete, headline "No suspicious indicators found"), `bankingOverlayApkIsHigh`, `tamperedApkKeepsOtherFindings` (method mismatch + accessibility overlay → both findings present), `oversizedDexIsPartialNotCrash` (CD claims classes2.dex uncompressed 100 MB via a size-only fake source → `dex` PARTIAL, no OOM), `bundleStoredSplitsScanned`, `bundleCompressedLargeSplitSkipped`, `attachmentRoutedByContent` (`photo.jpg` that is a ZIP with `.exe`), `installPolicyByTier`, `installPolicyRejectsHashMismatch`.
- [ ] **Steps 2–5.** Commit `feat(engine): scanner facade, bundles, install policy`.

### Task 13: Offline link inspector

**Files:** Create `link/UrlExtractor.kt`, `link/PublicSuffixList.kt`, `link/Confusables.kt`, `link/LinkInspector.kt`, `link/LinkModel.kt`, resources `engine/src/main/resources/link/official_hosts.json`, `shorteners.json`, `confusables_min.json` (PSL already vendored at `psl/public_suffix_list.dat`); Tests `link/PublicSuffixListTest.kt`, `link/UrlExtractorTest.kt`, `link/LinkInspectorTest.kt`. Wire PSL into `EndpointExtractor` via `EngineFactory`.

**Interfaces (Produces):**
- `class PublicSuffixList(text: String) { fun registrableDomain(asciiHost: String): String?; fun publicSuffix(asciiHost: String): String; companion object { fun fromResource(): PublicSuffixList } }` — standard algorithm: wildcard, exception, default `*`, ICANN + private sections.
- `object UrlExtractor { fun extract(text: String, max: Int = 20): List<String> }` — finds `scheme:` URLs (http, https, plus any `[a-z][a-z0-9+.-]{1,20}:` followed by `//` or known custom schemes `intent:`, `javascript:`, `market:`, `tg:`, `whatsapp:`), and bare `www.` hosts (prefixed `http://` for inspection, flagged as such); strips trailing punctuation `).,;:!?'"»`; input capped at 100 000 chars; URL length cap 8 192 → still returned, inspector marks MALFORMED.
- `enum class LinkVerdict(val label: String) { DESTINATION_UNKNOWN("Destination unknown"), SUSPICIOUS_LINK("Suspicious link"), NO_SUSPICIOUS_INDICATORS_OFFLINE("No suspicious indicators found (offline)"), UNSUPPORTED("Unsupported link") }`
- `enum class LinkReason(val severity: Severity) { BRAND_IMPERSONATION(CRITICAL), LOOKALIKE_CHARACTERS(CRITICAL), EMBEDDED_CREDENTIALS(CRITICAL), RAW_IP(HIGH), APK_DOWNLOAD(HIGH), MIXED_SCRIPT(HIGH), PUNYCODE(MEDIUM), SUSPICIOUS_TLD(MEDIUM), PLAIN_HTTP(MEDIUM), SHORTENER(MEDIUM), UNSUPPORTED_SCHEME(INFO), MALFORMED(INFO) }`
- `data class OfficialBrand(val id: String, val name: String, val domains: List<String>, val keywords: List<String>, val appPackage: String?, val officialUrl: String?)`
- `data class LinkResult(val scheme: String?, val asciiHost: String?, val unicodeHost: String?, val registrableDomain: String?, val verdict: LinkVerdict, val reasons: List<LinkReason>, val explanations: List<Pair<String, String>> /*title, why*/, val checksRun: List<String>, val brand: OfficialBrand?, val officialMatch: Boolean, val storedForm: String, val browserHandoffAllowed: Boolean)`
- `class LinkInspector(psl: PublicSuffixList, brands: List<OfficialBrand>, shorteners: Set<String>, confusables: Confusables, suspiciousTlds: Set<String>) { fun inspect(url: String): LinkResult; companion object { fun fromResources(): LinkInspector } }`

Logic: parse manually (no `java.net.URL`; `java.net.URI` allowed — it does no I/O). Lowercase host, IDN via `java.net.IDN.toASCII(host, IDN.ALLOW_UNASSIGNED)`; failure → MALFORMED. `officialMatch` = registrableDomain ∈ any brand.domains (exact registrable match; `subdomainsAllowed` implicit for listed registrable domains). Brand impersonation: any brand keyword appears in host labels (excluding registrable domain's own label when matched) or in the registrable label with extra characters (e.g. `maybank2u-secure.com`), and not `officialMatch`. Lookalike: confusable skeleton of the registrable label (map Cyrillic/Greek homoglyphs + `rn→m`, `vv→w`, `0→o`, `1→l`) equals a brand keyword while the raw label differs. MIXED_SCRIPT: a label mixing Latin with Cyrillic/Greek. Shortener: registrable ∈ shorteners (bit.ly, tinyurl.com, t.co, goo.gl, s.id, cutt.ly, rebrand.ly, shorturl.at, is.gd, ow.ly, rb.gy, tiny.cc, linktr.ee, wa.link, shope.ee). APK_DOWNLOAD: path ends `.apk`/`.xapk`/`.apks`. SUSPICIOUS_TLD: `.xyz .top .icu .click .buzz .monster .rest .cfd .sbs .live .shop .vip .cc`. Verdict: UNSUPPORTED if scheme ∉ {http, https} or MALFORMED; else SUSPICIOUS_LINK if any reason other than SHORTENER/UNSUPPORTED/MALFORMED; else DESTINATION_UNKNOWN if SHORTENER; else NO_SUSPICIOUS_INDICATORS_OFFLINE. `storedForm` = `scheme://asciiHost` + (`/…` if path non-empty); never query/fragment/userinfo. `browserHandoffAllowed` = scheme ∈ {http, https} && !MALFORMED. Brand returned when impersonated or officially matched.

Seed `official_hosts.json` with blueprint §5.12 brands; domains: maybank2u.com.my, maybank.com, maybank.com.my · cimb.com.my, cimbclicks.com.my · pbebank.com, publicbank.com.my · rhbgroup.com, rhbnow.com.my · hlb.com.my, hongleong.com.my · ambank.com.my, ambankgroup.com · bankislam.com · mybsn.com.my · tngdigital.com.my, touchngo.com.my · grab.com · myboost.com.my · shopee.com.my, shopeepay.com.my · pos.com.my · jtexpress.my · dhl.com · ninjavan.co · gdexpress.com · spx.com.my · hasil.gov.my · kwsp.gov.my · rmp.gov.my · jpj.gov.my, myeg.com.my · bnm.gov.my · lazada.com.my · google.com, accounts.google.com→google.com · microsoft.com, live.com, microsoftonline.com · apple.com, icloud.com · whatsapp.com, wa.me. App packages left null where unknown; the app task fills those it can confirm on-device.

- [ ] **Step 1:** Tests: PSL `co.uk`, `*.ck` wildcard + `!www.ck` exception, `com.my` (→ `maybank2u.com.my`), private `blogspot.com`; `extractorBounds` (empty → [], 50 URLs → 20, 10 000-char URL → returned and inspector says MALFORMED), `multipleUrlsInMessage`, `trailingPunctuationStripped`; inspector: `brandInSubdomain` (`https://maybank2u.com.my-secure.verify-login.xyz/login` → SUSPICIOUS, reasons ⊇ {BRAND_IMPERSONATION, SUSPICIOUS_TLD}, registrable `verify-login.xyz`, brand maybank), `officialHostClean` (`https://www.pos.com.my/send/ratecard` → NO_SUSPICIOUS_INDICATORS_OFFLINE, officialMatch), `cyrillicLookalike` (`https://mаybank2u.com.my` with U+0430 → LOOKALIKE_CHARACTERS + PUNYCODE, unicode/ascii both shown), `credentialsInUrl` (`https://user:pass@x.com`), `shortenerUnknown` (`https://bit.ly/3Pk9xQ2`), `customSchemeUnsupported` (`intent://…` → UNSUPPORTED, handoff false), `rawIp`, `apkDownload`, `storedFormHasNoQueryOrToken` (`https://x.com/reset/abc123?token=zz#f` → `https://x.com/…`), `rnLookalike` (`rnaybank.com`).
- [ ] **Steps 2–5.** Commit `feat(engine): offline link inspector`.

### Task 14: App data layer, platform sources, share intake

**Files:** Create `app/.../AppContainer.kt`, `LaMSScannerApp.kt`, `data/db/Entities.kt`, `data/db/Daos.kt`, `data/db/AppDatabase.kt`, `data/repo/ScanRepository.kt`, `data/repo/LinkRepository.kt`, `data/repo/InventoryRepository.kt`, `platform/SafSource.kt`, `platform/PackageInventory.kt`, `platform/SigningInfoReader.kt`, `intake/ShareReceiverActivity.kt`; Modify `AndroidManifest.xml`.

**Interfaces (Produces):**
- Entities: `ScanRecordEntity(id: Long @PK auto, createdAt: Long, kind: String, displayName: String, source: String, sha256: String?, score: Int, tier: String, headline: String, coverageComplete: Boolean, reportJson: String, sourceUri: String?)`; `LinkRecordEntity(id, createdAt, storedForm: String, verdict: String, reasons: String)`; `BaselineEntity(packageName @PK, versionCode: Long, versionName: String?, signerSha256: String, installer: String?, firstInstall: Long, lastUpdate: Long, savedAt: Long)`; `ExpectedRuleEntity(packageName, ruleId) @PK composite`; `TrustedSignerEntity(packageName, sha256) @PK composite`.
- `class ScanRepository(db, scanner: Scanner, ctx) { suspend fun scanUri(uri: Uri, source: String, progress: (String)->Unit): Long; fun recent(): Flow<List<ScanRecordEntity>>; suspend fun get(id: Long): Pair<ScanRecordEntity, ScanReport>; suspend fun markTrustedSigner(pkg: String, sha: String); suspend fun markExpected(pkg: String, ruleId: String) }` — runs on `Dispatchers.IO`; `scanUri` opens `contentResolver.openFileDescriptor(uri, "r")`; seekable → `FileChannelSource(FileInputStream(pfd.fileDescriptor).channel)`; non-seekable or failure to get size → read up to 48 MB into `ByteArraySource`, else return a report with `hash` FAILED "file could not be read randomly". Trusted signers: installed package with same name via `SigningInfoReader` (preferred) else `TrustedSignerEntity`.
- `class LinkRepository(db, inspector: LinkInspector) { fun extract(text: String): List<String>; suspend fun inspect(url: String): LinkResult /* saves storedForm only */; fun recent(): Flow<List<LinkRecordEntity>> }`
- `class PackageInventory(ctx) { fun list(): List<InstalledApp> }`; `data class InstalledApp(val packageName: String, val label: String, val versionName: String?, val versionCode: Long, val firstInstall: Long, val lastUpdate: Long, val installer: String?, val isSystem: Boolean, val hasLauncher: Boolean, val signerSha256: List<String>, val lineage: List<String>, val sourceDir: String?, val splitSourceDirs: List<String>)` — installer via `getInstallSourceInfo` (API 30+) → `installingPackageName`, else `getInstallerPackageName`; null → shown as "Installer unknown".
- `ShareReceiverActivity`: intent filters `ACTION_SEND` (`text/plain`, `application/*`, `*/*`), `ACTION_SEND_MULTIPLE` (first item only, note shown), `ACTION_VIEW` (`application/vnd.android.package-archive`, `application/pdf`, `application/zip`, `application/octet-stream`, schemes content/file). Text → link picker route; stream URI → scan route. Uses `MainActivity` deep-link extras; full shared text discarded after extraction.
- [ ] **Step 1:** JVM unit test `ScanRecordMappingTest` (record ↔ report via `ReportCodec`) in `app/src/test`. CI builds.
- [ ] **Step 2:** Implement; manifest adds `ShareReceiverActivity` (exported, `excludeFromRecents`, `taskAffinity=""`) and the app class.
- [ ] **Step 3:** Push → CI `assembleDebug` + permission check green.
- [ ] **Step 4:** Commit `feat(app): Room data layer, SAF/package sources, share intake`.

### Task 15: App UI — theme, navigation, Home, Scan progress, Report (Option A), Link screens

**Files:** Create `ui/theme/Theme.kt`, `ui/nav/NavGraph.kt`, `ui/home/HomeScreen.kt`, `ui/home/HomeViewModel.kt`, `ui/scan/ScanProgressScreen.kt`, `ui/scan/ScanViewModel.kt`, `ui/report/ReportScreen.kt`, `ui/report/FindingCard.kt`, `ui/report/ReportViewModel.kt`, `ui/link/LinkPickerScreen.kt`, `ui/link/LinkResultScreen.kt`, `ui/link/LinkViewModel.kt`; Modify `MainActivity.kt`.

Routes: `home`, `scan/{uri}/{source}`, `report/{id}`, `linkPick`, `linkResult/{index}`, `installed`, `app/{pkg}`, `settings`. Bottom bar (Scan · Installed · Settings) on top-level routes only.
- Home per `docs/mockups/home-mockup.html`: offline status line (exact copy), hero "Scan an APK before installing" → `ACTION_OPEN_DOCUMENT` with MIME `*/*` and `EXTRA_INITIAL_URI` = Downloads documents URI; "Check a link" (paste dialog → `linkPick`); "Scan other file"; Recent results list (scans + links merged by time, dot colour by tier/verdict).
- Report per mockup A: verdict card (tier label, score, sub-line "Don't install this app." for HIGH APK / "Review before installing." CAUTION / headline for LOW; coverage line "✓ All checks completed" or "Scan incomplete — <n> checks didn't finish" expandable to reasons); note "Points add up; the score stops at 100." under score; `FindingCard` (title, why, badge, "Show details ›" expands evidence signals + origin); info notes collapsed; "What to do" box (highest finding's `next`, or tier default); Signer section (scheme flags, SHA-256, baseline result text incl. "No trusted baseline"); Endpoints section with "Copy hosts" (ClipboardManager) and "Share hosts file" (`ACTION_SEND` text); actions row: Delete file (SAF `DocumentsContract.deleteDocument`, confirm dialog; hidden if not deletable), Install (Task 17), Full report = expands all.
- Link picker: list of extracted URLs (max 20, each shown with host emphasised); single URL skips picker. Link result per `docs/mockups/link-result-mockup.html`: verdict card colour by verdict, URL box with registrable domain highlighted and "Real owner: …" line, Unicode + ASCII when different, reason cards (severity word badge only), "What to do", buttons: "Open official <brand> app" (`getLaunchIntentForPackage`, falls back to `officialUrl` via browser) when brand present; "Choose official app…" sheet for DESTINATION_UNKNOWN; "Open in browser" (primary when no indicators; "Open in browser anyway" secondary otherwise) only if `browserHandoffAllowed`, using `Intent(ACTION_VIEW).addCategory(CATEGORY_BROWSABLE)` with `Intent.createChooser`; checks-run line.
- [ ] **Step 1:** CI compile; screenshot-free. **Step 2:** Commit `feat(app): home, report and link screens`.

### Task 16: Installed apps inventory and baseline

**Files:** Create `ui/installed/InstalledScreen.kt`, `ui/installed/InstalledViewModel.kt`, `ui/installed/AppDetailScreen.kt`; Modify `InventoryRepository.kt`.

- `InventoryRepository { fun load(): List<InstalledApp>; suspend fun saveBaseline(apps: List<InstalledApp>); fun baseline(): Flow<List<BaselineEntity>>; suspend fun scanInstalled(app: InstalledApp, progress: (String)->Unit): Long }` — opens `sourceDir` + `splitSourceDirs` with `FileInputStream(...).channel` → `FileChannelSource`; unreadable path → `null` source → coverage `splits`/`signature` with reason "Android did not allow reading <name>"; trusted = installed signers (they are the current baseline for themselves → MATCH unless the APK on disk differs).
- List sorted by first install desc; row: label, installer text (Play Store = `com.android.vending`, else package or "Installer unknown"), install date, last result chip. Filters (chips): Not from Play Store · No icon · Never scanned · System (system hidden by default). "Save review baseline" with confirmation stating the first snapshot "reflects what is present now; it doesn't show who approved earlier installs". App detail: package ID, version, dates, installer, signer SHA-256, "Scan this app".
- [ ] **Step 1:** JVM test `InstallerLabelTest` (`com.android.vending` → "Play Store", null → "Installer unknown"). **Step 2:** CI green. **Step 3:** Commit `feat(app): installed apps inventory and baseline`.

### Task 17: Install hand-off, settings, about

**Files:** Create `platform/ApkInstaller.kt`, `ui/report/InstallButton.kt`, `ui/settings/SettingsScreen.kt`, `install/InstallResultReceiver.kt`; Modify manifest (receiver, not exported).

- `class ApkInstaller(ctx) { suspend fun install(report: ScanReport, uri: Uri): InstallOutcome }`; `enum class InstallOutcome { STARTED, NEEDS_PERMISSION, HASH_CHANGED, UNSUPPORTED, FAILED }` — steps: `InstallPolicy.option(report)` must not be HIDDEN; if `!packageManager.canRequestPackageInstalls()` → open `Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES` with `package:` URI, return NEEDS_PERMISSION; re-open uri, `InstallPolicy.hashStillMatches` else HASH_CHANGED; `PackageInstaller.createSession(MODE_FULL_INSTALL)`; write base (APK) or each selected split (bundle: all `split_config.*` + base; skip none in M1 — Android rejects inapplicable splits, surfaced as FAILED with message) streaming 65536-byte buffers from the same descriptor; `commit` with a `PendingIntent` (FLAG_MUTABLE on API 31+) to `InstallResultReceiver`, which launches `STATUS_PENDING_USER_ACTION` confirmation intent and posts result to a `SharedFlow`.
- `InstallButton`: HIDDEN → nothing; CONFIRM → dialog listing top 3 findings + "Install anyway?"; ALLOWED → direct.
- Settings: theme (system/light/dark), trusted signers list (remove), expected-rule marks list (remove), About: offline statement, rules version `1.2`, schema `1.3`, permissions held: "See installed apps" (QUERY_ALL_PACKAGES) and "Install apps you approve" (REQUEST_INSTALL_PACKAGES) with one-line reasons.
- [ ] **Step 1:** CI green. **Step 2:** Commit `feat(app): verified install hand-off and settings`.

### Task 18: Hardening, docs, device checklist

**Files:** Create `docs/device-test-checklist.md`, Modify `README.md`, `.github/workflows/build-apk.yml`.

- README: what LaM-SScanner is, offline promise, GitHub Desktop push steps, where to download the APK artifact, how to install it on the phone.
- Checklist for Magic V3: share APK from WhatsApp; share link text; SAF picker opens Downloads; install flow for LOW/CAUTION; HIGH hides install; installed list shows system apps/no-icon filters; airplane-mode run identical; large (≥150 MB) APK scan completes without crash; Settings shows two permissions only.
- CI: add `./gradlew :app:testDebugUnitTest`, cache, and fail-fast on guard job.
- [ ] Run full local engine test suite → all PASS; CI green on push.
- [ ] Commit `docs: device checklist and README`.
