# Genuine-app check and PDF reports Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Status:** completed. Current version: **v1.19** (rules 1.4); see `../../../CHANGELOG.md`.

**Goal:** Tell the owner when an APK or installed app pretends to be a known Malaysian brand app, show who installed
each app, and save every APK/attachment/installed-app report as a PDF in `Documents/LaM-SScanner`.

**Architecture:** All decisions (label resolution, brand matching, official-reference learning, installer
classification, PDF text layout) are pure engine code with JUnit tests. The app layer only gathers Android facts
(installer, store-installed apps), persists learned references in Room, and draws the engine's PDF layout with
`android.graphics.pdf.PdfDocument`.

**Tech Stack:** Kotlin, engine = pure JVM (Java 8 API), kotlinx.serialization JSON, Room 2.6.1, Jetpack Compose,
`PdfDocument`, MediaStore.

**Spec:** `docs/superpowers/specs/2026-12-23-genuine-app-pdf-design.md`

## Global Constraints

- Engine: no `android.*`, no networking (`scripts/check-engine-imports.sh`), Java 8 API only (`-Xjdk-release=1.8`): no `String.repeat`, `InputStream.readNBytes`, `List.of`.
- Never write untrusted bytes to disk. Bounded reads only; reuse `ScanBudget` / `EntryStreamer.readAll(entry, cap)`.
- "Scan incomplete" never raises the score; a missing/malformed `resources.arsc` is an incomplete check, never tampering.
- Never say "safe" or "genuine" as a guarantee. Wording: "matches the official app's key on this phone".
- No new Android permissions. `scripts/check-apk-permissions.sh` stays unchanged.
- Rule weights: `CRIT_FAKE_BRAND_APP` +90 CRITICAL, `CRIT_FAKE_SIGNED_COPY` +90 CRITICAL (suppresses `CRIT_CERT_MISMATCH`), `MED_UNVERIFIED_BRAND_APP` +30 MEDIUM.
- Store installers (genuine references): `com.android.vending`, `com.hihonor.appmarket` only.
- PDF folder `Documents/LaM-SScanner/`, file name `YYYY-MM-DD_HHmm_<name>_<tier>.pdf`; link checks never get a PDF.
- Existing Room data (scan history, baseline, trusted signers, expected rules) must survive: replace `fallbackToDestructiveMigration()` with explicit migrations.
- User-facing name **LaM-SScanner**; Option A plain-language wording with badges like "Critical · +90".
- **Builds can't run locally** (Google Maven is blocked in the sandbox). Verify by pushing the feature branch and reading CI (`build-apk` workflow: guards → engine-test → build-apk). Push **without** a pull request until the feature's last task: `auto-merge.yml` merges any open PR from a `claude/*` branch as soon as CI passes.
- Feature 1 works on branch `claude/genuine-app-check`, Feature 2 on `claude/pdf-reports` (created from `main` after Feature 1 merges).

## Review Focus

- **Label not resolvable**: a resource id missing from `resources.arsc`, an APK with no arsc, or an arsc over the cap. Expected: the `identity` check is PARTIAL with a reason, matching falls back to package and file name, and the score is unaffected. Tests are in Task 1 and Task 3.
- **Ordinary words that look like brands**: "RAM Boost", "Semak Hasil", "POS Kasir", "Grab Kit Wallpapers". Expected: no brand claim, so no false Critical. Test in Task 2.
- **Genuine app with a rotated key** (signing lineage), or a store-installed app scanned from the Installed tab. Expected: never flagged fake; info "Matches the official app on this phone". Tests in Task 3.
- **Hostile names in PDFs**: emoji, `/`, `..`, RTLO, or 300-character names in the file name, and 2,000-character evidence strings without spaces in the body. Expected: a sanitised file name of at most 80 characters, long tokens hard-wrapped, and no text lost across pages. Tests in Task 6.
- **Upgrade from v1 database**: installing the new version over the current one. Expected: scan history, baseline and trusted signers are still there. Covered by migration SQL review in Tasks 4 and 7, plus device checklist items in Tasks 5 and 8.

---

## Feature 1 — Genuine-app check (branch `claude/genuine-app-check`)

### Task 1: Resolve the app's name from `resources.arsc`

**Files:**
- Create: `engine/src/main/kotlin/com/lam/sscanner/engine/axml/ArscStrings.kt`
- Create: `engine/src/test/kotlin/com/lam/sscanner/engine/testkit/ArscBuilder.kt`
- Test: `engine/src/test/kotlin/com/lam/sscanner/engine/axml/ArscStringsTest.kt`
- Modify: `engine/src/main/kotlin/com/lam/sscanner/engine/axml/ManifestModel.kt` (add `label: String?` = raw `application@label` attr, e.g. `"@0x7f0b0021"` or literal text)
- Modify: `engine/src/main/kotlin/com/lam/sscanner/engine/report/Model.kt`, `ReportCodec.kt` (new field)
- Modify: `engine/src/main/kotlin/com/lam/sscanner/engine/Scanner.kt`

**Interfaces:**
- Produces: `object ArscStrings { const val MAX_BYTES = 32 shl 20; fun resolve(arsc: ByteArray, resId: Int): ArscLookup }`
  with `sealed interface ArscLookup { data class Found(val value: String) : ArscLookup; data class NotFound(val reason: String) : ArscLookup }`.
  Lookup order: entry in the default configuration (all config fields zero), else the first configuration whose
  language is `en`, else the first configuration that has it. Only `TYPE_STRING (0x03)` values; a reference
  value (`0x01`) is followed at most 2 times.
- Produces: `ScanReport.appLabel: String?` (last constructor param, default `null`), encoded as `"label"` in
  ReportCodec; decode tolerates its absence (old records).
- Produces: in `Scanner.analyze`, a new `ctx.step("identity.label")` after the manifest step: literal label →
  used as is; `@0x…` → read `resources.arsc` from the base part with `streamer.readAll(entry, ArscStrings.MAX_BYTES)`
  and resolve; `NotFound`, missing arsc or `BudgetExceeded` → `ctx.set("identity.label", CheckState.PARTIAL, reason)`.

- [ ] **Step 1: Write `ArscBuilder`** (test kit): builds a minimal valid arsc (table header, global string pool, one package `0x7f`, type-spec + type chunks) from `entries: List<Triple<Int /*resId*/, String /*value*/, String? /*language, null = default*/>>`.
- [ ] **Step 2: Write the failing tests** in `ArscStringsTest`:
  - `resolvesDefaultConfig`: id `0x7f0b0001` → `"Maybank2u"` gives `Found("Maybank2u")`.
  - `prefersDefaultOverOtherLanguages`: default `"MAE"`, `ms` `"MAE Malay"` → `Found("MAE")`.
  - `fallsBackToEnglishThenAny`: only `ms` + `en` → the `en` value; only `zh` → the `zh` value.
  - `missingIdIsNotFound`: unknown id → `NotFound` (not an exception).
  - `truncatedOrGarbageIsNotFound`: arsc cut to half its length, and 1 KB of random bytes → `NotFound`, never throws.
  - `referenceLoopStops`: value `@0x7f0b0002` pointing back to `0x7f0b0001` → `NotFound`.
- [ ] **Step 3: Run** `./gradlew :engine:test --tests '*ArscStringsTest'` (via CI push). Expected: FAIL, `ArscStrings` unresolved.
- [ ] **Step 4: Implement `ArscStrings.resolve`.** Every offset/size checked against the array; any out-of-range value becomes `NotFound("resources table is malformed")`. Read the package's type string pool only as far as needed.
- [ ] **Step 5: Add `label` to `ManifestReader.read`** (from `application` attrs `"label"`), `appLabel` to `ScanReport`/`ReportCodec`, and the `identity.label` step in `Scanner`. Add to `ScannerTest`: `apkLabelResolvedFromArsc` (ZipBuilder APK with manifest label `@0x7f0b0001` + arsc → `report.appLabel == "Maybank2u"`), and `missingArscMarksLabelPartialWithoutScore` (same APK without arsc → `identity.label` PARTIAL, score equals the same APK's score with arsc present).
- [ ] **Step 6: Run** `./gradlew :engine:test`. Expected: all tests pass (existing 174+ and new).
- [ ] **Step 7: Commit** `git commit -m "Engine: resolve app name from resources.arsc (bounded)"` and push the branch.

### Task 2: Brand catalogue and claim matching

**Files:**
- Create: `engine/src/main/resources/identity/app_brands.json`
- Create: `engine/src/main/kotlin/com/lam/sscanner/engine/identity/BrandCatalog.kt`
- Test: `engine/src/test/kotlin/com/lam/sscanner/engine/identity/BrandCatalogTest.kt`

**Interfaces:**
- Produces: `data class AppBrand(val id: String, val name: String, val appKeywords: List<String>, val appPackages: Set<String>, val packageFamilies: List<String>)`.
  `id`s are the same as `link/official_hosts.json` ids (28 brands). `appPackages` holds only verified packages:
  `com.maybank2u.life` for `maybank`, empty for the rest. `packageFamilies` (exact prefix rule) is used for generic
  brands: `google` → `com.google.`, `microsoft` → `com.microsoft.`, `apple` → `com.apple.`, `whatsapp` →
  `com.whatsapp`; these four have **no** `appKeywords` (no label matching).
- Produces: `data class BrandClaim(val brand: AppBrand, val via: String /* "name" | "package" | "file name" */, val matched: String)`.
- Produces: `class BrandCatalog(val brands: List<AppBrand>, private val confusables: Confusables) { fun claim(label: String?, packageName: String?, fileName: String?): BrandClaim?; companion object { fun fromResources(): BrandCatalog } }`
  (confusables from `/link/confusables_min.json`).
- Matching rules (the spec's §5.5 guards):
  - Labels are folded with `Confusables.skeleton`, then split into words on non-letters/digits.
  - Keywords of 5+ characters match a whole word or a word that starts with the keyword ("maybank2u" ⊃ "maybank").
  - Keywords under 5 characters (`m2u`, `rhb`, `tng`, `pbe`, `bsn`, `jpj`, `dhl`, `jnt`) match whole words only.
  - Package: any `.`-separated segment matched with the same rules.
  - File name: the same rules, but only used to name the brand when label and package also matched nothing *and* the file has an APK extension.
  - Ambiguous everyday words are **not** plain keywords: `boost`, `grab`, `pos`, `hasil`, `spx`. Use instead two-word keywords (`boost app`, `pos laju`, `spx express`), joined forms (`myboost`, `grabpay`, `poslaju`, `mytax`), or a whole-label keyword written with a leading `=` (`=grab` matches only a label that is exactly "Grab" after folding). Two-word keywords match consecutive words.
- Brand claims for `packageFamilies` come only from the package (prefix match).

- [ ] **Step 1: Write `app_brands.json`** for all 28 ids with `name`, `appKeywords`, `appPackages`, `packageFamilies` as above.
- [ ] **Step 2: Write the failing tests** (`BrandCatalogTest`):
  - `labelClaims`: `"Maybank2u"` → maybank via name; `"CIMB OCTO"` → cimb; `"Touch 'n Go eWallet"` → tng (keyword `touch n go` after folding `'`).
  - `confusableLabel`: `"Mаybank"` (Cyrillic а) → maybank.
  - `packageClaims`: `com.fake.maybank.update` → maybank via package; `com.google.android.gm` → google via package.
  - `ordinaryWordsDontClaim`: `"RAM Boost"`, `"Semak Hasil"`, `"POS Kasir"`, `"Grab Kit Wallpapers"` and `"Gmail"` (label alone) → `null`; `"Grab"` → grab.
  - `shortKeywordsWholeWordOnly`: `"Rhbx Tools"` → `null`; `"RHB Mobile"` → rhb.
  - `fileNameOnlyWhenNothingElse`: label `null`, package `com.abc.app`, file `"Maybank2u.apk"` → maybank via file name; same with file `"maybank.pdf"` → `null`.
- [ ] **Step 3: Run** the tests (CI). Expected: FAIL.
- [ ] **Step 4: Implement `BrandCatalog`.**
- [ ] **Step 5: Run** `./gradlew :engine:test`. Expected: PASS.
- [ ] **Step 6: Commit** `"Engine: app brand catalogue and claim matching"`; push.

### Task 3: Identity verdicts, installer classification, rules

**Files:**
- Create: `engine/src/main/kotlin/com/lam/sscanner/engine/identity/IdentityCheck.kt`
- Create: `engine/src/main/kotlin/com/lam/sscanner/engine/identity/InstallSource.kt`
- Create: `engine/src/main/resources/identity/installers.json`
- Create: `engine/src/main/kotlin/com/lam/sscanner/engine/identity/OfficialRefPolicy.kt`
- Modify: `app/src/main/assets/rules/weights_v1_2.json` (3 rules + 3 info entries)
- Modify: `engine/src/main/kotlin/com/lam/sscanner/engine/Scanner.kt`, `report/Model.kt`, `report/ReportCodec.kt`, `EngineFactory` (pass a `BrandCatalog`)
- Test: `engine/src/test/kotlin/com/lam/sscanner/engine/identity/IdentityCheckTest.kt`, `InstallSourceTest.kt`, `OfficialRefPolicyTest.kt`; extend `ScannerTest`

**Interfaces:**
- Consumes: `BrandCatalog.claim`, `SignerBaseline.compare` (`MATCH`, `ROTATED_OK`, `MISMATCH`, `NO_BASELINE`), `TrustedSigners`.
- Produces in `BaselineLookup` (default methods, so existing implementations compile):
  `fun officialPackages(brandId: String): Set<String> = emptySet()` (learned) and
  `fun officialSigners(packageName: String): TrustedSigners? = null` (learned reference key).
- Produces: `enum class InstallerKind { STORE, BROWSER, FILE_MANAGER, SYSTEM_INSTALLER, MESSAGING, OTHER_APP, UNKNOWN }`,
  `data class InstallSource(val installer: String?, val initiator: String?, val initiatorLabel: String?)` with
  `val kind: InstallerKind` computed by `InstallerKinds.classify(pkg: String?): InstallerKind` from
  `installers.json` (`store`: vending, hihonor appmarket, huawei appmarket, samsung store, fdroid; `browser`: chrome,
  firefox, edge, samsung internet, opera, honor browser `com.hihonor.baidu.browser`, `com.android.browser`;
  `fileManager`: `com.hihonor.filemanager`, `com.google.android.apps.nbu.files`, `com.mi.android.globalFileexplorer`;
  `systemInstaller`: `com.android.packageinstaller`, `com.google.android.packageinstaller`; `messaging`: `com.whatsapp`,
  `com.whatsapp.w4b`, `org.telegram.messenger`). `kind` uses the initiator when present, else the installer.
- Produces: `ScanReport.installSource: InstallSource?` (default `null`; codec key `"inst"`, tolerant decode).
- Produces: `object IdentityCheck { fun signals(claim: BrandClaim?, packageName: String?, signer: SignerSummary?, lookup: BaselineLookup?, storeInstalled: Boolean): List<Signal> }` emitting:
  | Condition | Signal id |
  |---|---|
  | `storeInstalled` and claim present | `identity:official_match` |
  | claim, package ∉ bundled ∪ learned packages, and that union is non-empty | `identity:fake_brand` |
  | claim, union empty | `identity:unverified_brand` |
  | package ∈ union, learned signer exists, `SignerBaseline.compare` = `MISMATCH` | `identity:fake_signed_copy` |
  | package ∈ union, learned signer `MATCH`/`ROTATED_OK` | `identity:official_match` |
  | package ∈ union, no learned signer | `identity:no_official_copy` |
  The evidence text names the brand and what matched, e.g. `calls itself "Maybank2u" (name) but com.x.y isn't an official Maybank package`. A store-installed app only ever gets `identity:official_match`.
- Produces: `InstallSource` signal `install:by_other_app` when `kind == OTHER_APP`, evidence `"installed by <initiatorLabel ?: initiator>"`.
- Produces: `object OfficialRefPolicy { fun merge(existing: OfficialRef?, observed: OfficialRef): OfficialRef }` with
  `data class OfficialRef(val packageName: String, val brandId: String?, val signers: Set<String>, val lineage: List<String>, val label: String, val versionCode: Long, val firstSeen: Long, val lastSeen: Long)`:
  new → observed; same or lineage-linked key (`SignerBaseline.compare` MATCH/ROTATED_OK) → observed with the old `firstSeen`;
  unexplained key change → existing kept, only `lastSeen` updated.
- Produces: `Scanner.scanInstalled(displayName, parts, trusted, expected, lookup: BaselineLookup? = null, installSource: InstallSource? = null)`.
  In `analyze`, after the signature step, `ctx.step("identity")` runs `IdentityCheck.signals(catalog.claim(report label, pkg, displayName), pkg, signer, lookup, storeInstalled = installSource?.kind == InstallerKind.STORE && installSource.installer in setOf("com.android.vending","com.hihonor.appmarket"))`.
  `Scanner` gets a constructor param `brands: BrandCatalog? = null` (null = identity step SKIPPED); `EngineFactory.fromAssets` passes `BrandCatalog.fromResources()`.
- Rules JSON additions (Option A wording, final text is the builder's call):
  - `CRIT_FAKE_BRAND_APP` 90 CRITICAL `when: identity:fake_brand`, title "Pretends to be a known app", next "Don't install it. Get the real app from Play Store."
  - `CRIT_FAKE_SIGNED_COPY` 90 CRITICAL `when: identity:fake_signed_copy`, `suppresses: ["CRIT_CERT_MISMATCH"]`, title "Fake copy of an official app".
  - `MED_UNVERIFIED_BRAND_APP` 30 MEDIUM `when: identity:unverified_brand`, title "Claims to be a known app", why "LaM-SScanner can't confirm it's the official app.", next "Banks and e-wallets publish their apps on Play Store, so get it there."
  - info: `INFO_OFFICIAL_MATCH` (`identity:official_match`, "Matches the official app on this phone"), `INFO_NO_OFFICIAL_COPY` (`identity:no_official_copy`, "Official package, but no copy from Play Store on this phone to compare keys"), `INFO_INSTALLED_BY_OTHER_APP` (`install:by_other_app`, "Installed by another app", why "Not by you through a store or browser. If you don't recognise it, uninstall it.").

- [ ] **Step 1: Write failing tests**:
  - `IdentityCheckTest`:
    - `fakeNameWhenBrandHasPackages` (claim maybank, pkg `com.fake.m2u` → `identity:fake_brand`).
    - `unverifiedWhenBrandHasNoPackages` (claim cimb, nothing learned → `identity:unverified_brand`).
    - `learnedPackageTurnsUnverifiedIntoFake` (lookup returns `{"com.cimb.real"}` for cimb; pkg `com.cimb.fake` → `identity:fake_brand`).
    - `wrongKeyIsFakeCopy` (pkg `com.maybank2u.life`, learned signer `aa…`, scanned `bb…` → `identity:fake_signed_copy`).
    - `rotatedKeyIsMatch` (lineage links them → `identity:official_match`).
    - `noLearnedKey` → `identity:no_official_copy`.
    - `storeInstalledNeverFake` (claim maybank, odd package, `storeInstalled=true` → only `identity:official_match`).
    - `noClaimNoSignals`.
  - `InstallSourceTest`: classify each list entry; `null` → UNKNOWN; `com.random.cleaner` → OTHER_APP; initiator wins over installer (`installer = packageinstaller`, `initiator = com.whatsapp` → MESSAGING).
  - `OfficialRefPolicyTest`: `newRef`, `sameKeyUpdatesLastSeen`, `rotatedKeyAccepted`, `unexplainedKeyChangeKeepsOld`.
  - `ScannerTest`:
    - `fakeMaybankApkIsHigh`: label "Maybank2u", pkg `com.secure.m2u.update` gives finding `CRIT_FAKE_BRAND_APP` awarded 90, tier HIGH.
    - `fakeSignedCopySuppressesCertMismatch`: installed trusted key differs, and the learned ref differs too. Expected: `CRIT_FAKE_SIGNED_COPY` awarded 90, `CRIT_CERT_MISMATCH` awarded 0 with `suppressedBy == "CRIT_FAKE_SIGNED_COPY"`.
    - `unverifiedBrandAloneIsCaution`: score 30 + other findings, tier CAUTION.
    - `installedByOtherAppInfo`.
- [ ] **Step 2: Run** (CI). Expected: FAIL.
- [ ] **Step 3: Implement** `InstallSource.kt` + `installers.json`, `IdentityCheck.kt`, `OfficialRefPolicy.kt`, the `BaselineLookup` defaults, `Scanner`/`EngineFactory` wiring, model + codec fields, rules JSON entries.
- [ ] **Step 4: Run** `./gradlew :engine:test` and `bash scripts/check-engine-imports.sh`. Expected: PASS, "engine import guard: OK".
- [ ] **Step 5: Commit** `"Engine: genuine-app verdicts, installer kinds, official reference policy"`; push.

### Task 4: App — learn official references, pass identity data into scans

**Files:**
- Modify: `app/src/main/kotlin/com/lam/sscanner/data/db/Entities.kt` (add `OfficialRefEntity`), `Daos.kt` (add `OfficialRefDao`), `AppDatabase.kt`
- Modify: `app/src/main/kotlin/com/lam/sscanner/platform/PackageInventory.kt`
- Modify: `app/src/main/kotlin/com/lam/sscanner/data/repo/InventoryRepository.kt`, `ScanRepository.kt`, `AppContainer.kt`
- Test: `app/src/test/kotlin/com/lam/sscanner/AppUnitTest.kt` (mapping functions only; pure JVM)

**Interfaces:**
- Consumes: `OfficialRef`, `OfficialRefPolicy.merge`, `BrandCatalog.claim`, `InstallSource`, `InstallerKinds`, new `BaselineLookup` methods, new `Scanner.scanInstalled` params.
- Produces: `@Entity(tableName = "official_refs") data class OfficialRefEntity(@PrimaryKey val packageName: String, val brandId: String?, val signers: String /* comma-joined */, val lineage: String, val label: String, val versionCode: Long, val firstSeen: Long, val lastSeen: Long)` with `fun OfficialRefEntity.toRef(): OfficialRef` and `fun OfficialRef.toEntity(): OfficialRefEntity` (top-level in `Entities.kt`).
- Produces: `OfficialRefDao { @Query get(pkg): OfficialRefEntity?; @Query packagesForBrand(brandId): List<String>; @Upsert upsert(list) }`.
- Produces: `AppDatabase` version 2, `MIGRATION_1_2` = `CREATE TABLE IF NOT EXISTS official_refs (packageName TEXT NOT NULL PRIMARY KEY, brandId TEXT, signers TEXT NOT NULL, lineage TEXT NOT NULL, label TEXT NOT NULL, versionCode INTEGER NOT NULL, firstSeen INTEGER NOT NULL, lastSeen INTEGER NOT NULL)`; builder uses `.addMigrations(MIGRATION_1_2)` and **drops** `fallbackToDestructiveMigration()`.
- Produces: `InstalledApp.initiator: String?` (API 30+ `getInstallSourceInfo(pkg).initiatingPackageName`, else null) and `fun InstalledApp.installSource(labelOf: (String) -> String?): InstallSource`.
- Produces: `InventoryRepository.learnReferences(apps: List<InstalledApp>)`. It is called at the end of `load()`. For each app whose installer is `com.android.vending` or `com.hihonor.appmarket` and that has a signer, it does `merge(dao.get(pkg)?.toRef(), observed)` and upserts the result. `brandId` comes from `catalog.claim(label, pkg, null)?.brand?.id`.
- Produces: `ScanRepository.lookup` implements `officialPackages(brandId)` (DAO) and `officialSigners(pkg)` (DAO → `TrustedSigners`). `scanInstalled` passes `scans.lookup` and `app.installSource(...)`. `AppContainer` exposes `val brands by lazy { BrandCatalog.fromResources() }`.

- [ ] **Step 1: Write failing app unit tests**: `officialRefRoundTrip` (entity ↔ ref keeps signer order-independent set and lineage), `installSourceFromInstalledApp` (installer vending, initiator null → STORE).
- [ ] **Step 2: Run** (CI `:app:testDebugUnitTest`). Expected: FAIL.
- [ ] **Step 3: Implement** entity, DAO, migration, inventory install source, learning, lookup, scan wiring.
- [ ] **Step 4: Run** CI. Expected: all jobs green, permission guard unchanged output.
- [ ] **Step 5: Commit** `"App: learn official app references, pass installer and identity data into scans"`; push.

### Task 5: App — "Installed by", baseline wording and filter, checklist, PR

**Files:**
- Modify: `app/src/main/kotlin/com/lam/sscanner/ui/report/ReportScreen.kt` (an "Installed by: …" line in the details area when `installSource` is set, using `InstallerLabels.label`/initiator label)
- Modify: `app/src/main/kotlin/com/lam/sscanner/ui/installed/InstalledScreens.kt`
- Create: `app/src/main/kotlin/com/lam/sscanner/data/repo/BaselineDiff.kt`
- Modify: `docs/device-test-checklist.md`, `README.md` (one bullet), `CLAUDE.md` (status line)
- Test: `AppUnitTest`

**Interfaces:**
- Produces: `fun newSinceBaseline(apps: List<InstalledApp>, baseline: List<BaselineEntity>): Set<String>`, package names that are absent from the baseline, or present with `firstInstall` greater than the baseline row's `firstInstall` (reinstalled). Empty baseline gives an empty set (the filter chip is hidden when no baseline exists).
- `Filter` gains `NEW_SINCE_BASELINE("New since baseline")`.
- Baseline dialog text (exact): "Saves the list of apps on this phone now. Later, use the \"New since baseline\" filter to see which apps appeared after today. It doesn't show who approved apps already installed."

- [ ] **Step 1: Write failing tests**: `newSinceBaselineFindsAddedAndReinstalled`, `emptyBaselineMeansNothingNew`.
- [ ] **Step 2: Implement** `BaselineDiff.kt`, the filter, the dialog text, the "Installed by" line.
- [ ] **Step 3: Update `docs/device-test-checklist.md`** (also fixing its outdated "no internet" lines). Add a "Genuine-app check" section:
  - With Maybank installed from Play Store, scanning a copy of another app renamed to "Maybank2u.apk" gives no false alarm (no brand claim from the file name, because the label differs).
  - Scanning an installed Play Store app shows "Matches the official app on this phone" and "Installed by: Play Store".
  - An app installed via WhatsApp or a file manager shows its installer.
  - The "New since baseline" filter lists an app installed after saving a baseline.
  - After updating from the previous version, scan history, baseline and trusted signers are still there.
- [ ] **Step 4: Run** CI. Expected: green.
- [ ] **Step 5: Commit** `"Installed by on reports, New since baseline filter, checklist"`; push; open the PR `claude/genuine-app-check` → `main` titled "Genuine-app check: catch apps pretending to be Malaysian bank/e-wallet apps" (plain-language body, owner-facing). Auto-merge merges it when CI passes; confirm the merge and the new Release ("Signing key: permanent").

## Feature 2 — PDF reports (branch `claude/pdf-reports`, from `main` after Feature 1 merged)

### Task 6: Engine — PDF text layout model

**Files:**
- Create: `engine/src/main/kotlin/com/lam/sscanner/engine/report/ReportDocument.kt`
- Test: `engine/src/test/kotlin/com/lam/sscanner/engine/report/ReportDocumentTest.kt`

**Interfaces:**
- Produces: `enum class LineStyle { TITLE, HEADING, BODY, SMALL, MONO, BADGE }`, `data class DocLine(val style: LineStyle, val text: String)`.
- Produces: `object ReportDocument`:
  - `fun lines(report: ScanReport, appVersion: String, rulesVersion: String): List<DocLine>` lists, in this order:
    1. Title "LaM-SScanner scan report" and the headline.
    2. Tier, score and the badge line.
    3. Target name, kind, source, size, SHA-256 (MONO), package, version, app name (`appLabel`).
    4. "Installed by".
    5. Signer fingerprints (MONO) and the baseline result.
    6. Each finding: BADGE line, title, why, next step, evidence lines (SMALL). Suppressed findings show "(not counted: …)".
    7. Info findings.
    8. Coverage: each check that didn't complete, with its reason.
    9. Notes.
    10. Footer: "Scanned <yyyy-MM-dd HH:mm>, LaM-SScanner <appVersion>, rules <rulesVersion>". The footer says "A result describes the evidence found offline. It is never a guarantee that a file or app is safe."
  - `fun wrap(text: String, maxWidth: Float, measure: (String) -> Float): List<String>` breaks at spaces. Tokens wider than `maxWidth` are hard-split. Existing `\n` is kept. It never returns an empty list for non-empty text.
  - `fun paginate(heights: List<Float>, pageHeight: Float): List<IntRange>` returns line index ranges per page. Each line appears exactly once, and a single over-tall line gets its own page.
  - `fun fileName(report: ScanReport, zone: java.util.TimeZone): String` returns `YYYY-MM-DD_HHmm_<name>_<tier>.pdf`. The name is `appLabel ?: target.displayName` without extension, reduced to `[A-Za-z0-9._-]` (others → `_`, runs collapsed, leading `.` removed). The whole file name is at most 80 characters, and the tier is `Low|Caution|High` (use `java.text.SimpleDateFormat`; Java 8).

- [ ] **Step 1: Write failing tests**:
  - `linesContainEveryFinding` (3 findings, one suppressed → each title present; suppressed marked).
  - `wrapBreaksLongTokens` (2,000 `a`s, width 100 with measure = `len*5f` → every piece ≤ 100, joined equals input).
  - `wrapKeepsWords` (`"one two three"`, width 40, measure `len*5` → `["one two", "three"]`).
  - `paginateKeepsAllLines` (heights 1..50 mixed, page 100 → ranges cover 0 until n exactly once).
  - `fileNameSanitised` (name `"\u202Efdp.exe/../Maybank 💳 " + "x".repeat(300)` (Kotlin's `repeat`, not Java 11's) → matches `^\d{4}-\d{2}-\d{2}_\d{4}_[A-Za-z0-9._-]+_(Low|Caution|High)\.pdf$`, length ≤ 80, no `..`).
- [ ] **Step 2: Run** (CI). Expected: FAIL.
- [ ] **Step 3: Implement** `ReportDocument`.
- [ ] **Step 4: Run** `./gradlew :engine:test`. Expected: PASS.
- [ ] **Step 5: Commit** `"Engine: PDF report text layout model"`; push.

### Task 7: App — render and save PDFs automatically

**Files:**
- Create: `app/src/main/kotlin/com/lam/sscanner/platform/PdfReports.kt`
- Modify: `Entities.kt` (`ScanRecordEntity.pdfUri: String? = null`), `Daos.kt` (`setPdfUri(id, uri)`), `AppDatabase.kt` (version 3, `MIGRATION_2_3` = `ALTER TABLE scans ADD COLUMN pdfUri TEXT`)
- Modify: `data/repo/ScanRepository.kt`, `AppContainer.kt`

**Interfaces:**
- Consumes: `ReportDocument.lines / wrap / paginate / fileName`.
- Produces: `class PdfReports(ctx: Context) { fun save(report: ScanReport): Uri?; fun render(report: ScanReport, out: java.io.OutputStream) }`.
  - Pages are A4 (595 × 842 pt) with 40 pt margins.
  - Each `LineStyle` maps to a `Paint` size: TITLE 18, HEADING 13 bold, BODY 10.5, SMALL 9, MONO 9 monospace, BADGE 10 bold, coloured by severity like the report screen.
  - `save` runs only on API 29+. It inserts into `MediaStore.Files.getContentUri("external")` with `RELATIVE_PATH = "Documents/LaM-SScanner"`, `DISPLAY_NAME = fileName`, `MIME_TYPE = application/pdf` and `IS_PENDING` 1 → 0. Below API 29 it returns null.
  - Any exception returns null: a failed PDF never fails the scan.
- Produces: `ScanRepository.save` → after insert, call `pdf.save(report)` and `setPdfUri` (every report saved here is an APK, attachment or installed-app scan; link checks use `LinkRepository` and never get a PDF). `suspend fun ensurePdf(id: Long): Uri?` creates one for old records without `pdfUri`.

- [ ] **Step 1: Implement** entity column, DAO, migration (keep `MIGRATION_1_2`), `PdfReports`, `save` hook, `ensurePdf`.
- [ ] **Step 2: Run** CI. Expected: green.
- [ ] **Step 3: Commit** `"App: save every scan report as PDF in Documents/LaM-SScanner"`; push.

### Task 8: App — PDF buttons on the report, checklist, PR

**Files:**
- Modify: `app/src/main/kotlin/com/lam/sscanner/ui/report/ReportScreen.kt`
- Modify: `docs/device-test-checklist.md`, `README.md`, `CLAUDE.md`

**Interfaces:**
- Consumes: `ScanRecordEntity.pdfUri`, `ScanRepository.ensurePdf`.
- The report gets a small card with these parts:
  - The line "Saved as PDF in Documents/LaM-SScanner" when `pdfUri` is set.
  - **Share PDF**: `ACTION_SEND`, type `application/pdf`, `EXTRA_STREAM` = the MediaStore URI, `FLAG_GRANT_READ_URI_PERMISSION`.
  - **Open PDF**: `ACTION_VIEW` with the same URI and flag. If no PDF viewer is installed, it shows "No PDF viewer found".
  - For old reports, a **Save PDF** button that calls `ensurePdf`.
  - On API < 29 (no PDF possible), the line "PDF saving needs Android 10 or newer". This is a builder's call: it deviates from the spec's "Share only" on API 26–28, which doesn't affect the owner's phone. State it in the PR.

- [ ] **Step 1: Implement** the card.
- [ ] **Step 2: Update `docs/device-test-checklist.md`** "PDF reports":
  - Scanning an APK creates a PDF in Files → Documents → LaM-SScanner.
  - Share PDF to WhatsApp works.
  - Open PDF shows all findings.
  - An old report gets "Save PDF".
  - Link checks create no PDF.
- [ ] **Step 3: Run** CI. Expected: green.
- [ ] **Step 4: Commit** `"Report: Share/Open/Save PDF"`; push; open the PR `claude/pdf-reports` → `main` titled "Save every scan report as a PDF". Confirm auto-merge and the new Release.
