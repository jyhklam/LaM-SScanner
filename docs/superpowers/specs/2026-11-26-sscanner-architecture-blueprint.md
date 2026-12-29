# LaM-SScanner — Architecture Blueprint (v1.3, Milestone 1 gate)

Status: **Approved and built** · Repo: `jyhklam/LaM-SScanner` · Date: 2026-11-26

> Built in Milestone 1, released as v1.01. Current version: **v1.19** (rules 1.4). Later changes: `2026-12-29-v109-v119-design.md`,
> `../../rules.md` and `../../../CHANGELOG.md`.

This document answers the five items of the build prompt's *Mandatory Confirmation Gate* and records every
decision made on top of the v1.3 spec. Nothing in `engine/` or `app/` is written until this is approved.

---

## 0. Intent, goals, non-goals

**Intent.** A personal, offline, non-root Android scanner for one owner's phone (HONOR Magic V3 / MagicOS 10).
It tells the owner *what evidence was found, how complete the check was, and what to do next* — before
sideloading an APK, opening an attachment, trusting an installed app, or opening a link.

**Goals (M1).** Static APK/bundle analysis, attachment checks, installed-app inventory + baseline, offline link
check, calibrated scoring with separate coverage status, hosts-format endpoint export, CI-built APK.

**Non-goals (M1).** Folder watching, quarantine, change alerts, security checkup (M2). QR, online lookups,
tracker DB expansion, PDF viewer, EXIF stripping (M3). Play Store distribution (never — see §5.9).

**Anti-goals (failure even if it "works").**
- The core APK can reach the network, or retains full URLs/messages.
- A result says "safe". A failed parse is presented as either clean or as tampering.
- The app crashes / OOMs on a hostile or 150 MB+ APK.
- Scores that cannot be explained finding-by-finding.

---

## 1. Approach chosen

| Option | Summary | Verdict |
|---|---|---|
| **A. `:engine` (pure Kotlin/JVM) + `:app` (Android)** | All parsing, rules, scoring and link logic in a JVM library tested on every CI run with synthetic fixtures; Android app is a thin shell | **Chosen** |
| B. Single Android module | Simpler layout; tests need Robolectric/emulator, slow & less trustworthy CI for the security logic | Rejected |
| C. DexKit (native) instead of dexlib2 | Faster on huge apps; adds NDK/C++ to CI; spec prefers dexlib2 | Rejected |

---

## 2. Proposed project directory structure

```
LaM-SScanner/
├── .github/workflows/
│   ├── build-apk.yml              # test engine → build app → manifest INTERNET guard → upload APK
│   └── refresh-psl.yml            # manual: pull latest Public Suffix List into engine resources (PR)
├── docs/superpowers/specs/        # this blueprint + later design notes
├── gradle/libs.versions.toml      # single source of pinned versions (§3)
├── settings.gradle.kts · build.gradle.kts · gradle.properties · gradlew*
│
├── engine/                        # pure Kotlin/JVM library — NO android.* imports (enforced by CI)
│   └── src/main/kotlin/com/lam/sscanner/engine/
│       ├── io/          RandomAccessSource, ChannelSource, SliceSource, BoundedReader, Sha256
│       ├── zip/         RawZipInspector (LFH 0x04034b50 vs CDFH 0x02014b50), ZipEntryStreamer (Inflater, bounded)
│       ├── axml/        AxmlParser (binary manifest, bounded), ManifestModel
│       ├── sign/        SignatureAuditor (apksig DataSource adapter), DebugKeyDetector, SignerBaseline
│       ├── dex/         DexScanner (dexlib2, one DEX at a time), ClassOrigin (first/third-party), ApiRefIndex
│       ├── nativelib/   SoStringScanner (64 KB chunks)
│       ├── assets/      HiddenAssetScanner (magic bytes, entropy >7.5, Hermes bundle)
│       ├── attach/      MagicBytes, FilenameSpoof (double ext, trailing dot/space, U+202E), ZipPeek, PdfActiveScan, ScriptSniffer
│       ├── endpoints/   EndpointExtractor (first/third-party buckets), HostsExporter
│       ├── rules/       RuleSet (JSON model), SignalCollector, ComboEvaluator, Scorer, Tier
│       ├── link/        UrlExtractor, UrlInspector, PublicSuffixList, IdnaView, Confusables, OfficialHosts
│       ├── report/      ScanReport, Finding, Coverage, Evidence, Explanation
│       └── Scanner.kt   facade: scanApk / scanBundle / scanAttachment / inspectLink
│   ├── src/main/resources/
│   │   ├── psl/public_suffix_list.dat
│   │   └── link/official_hosts.json, shorteners.json, confusables_min.json
│   └── src/test/kotlin/…          # fixture builders (synthetic ZIP/AXML/DEX/APK, signed with test keys) + rule tests
│
└── app/                           # Android application (Compose M3, MVVM + Repository, Room)
    └── src/main/
        ├── AndroidManifest.xml    # no INTERNET; tools:node="remove" guard
        ├── assets/rules/          # ← the externalized rule/weight JSON (spec requirement), loaded by engine
        │   ├── weights_v1_2.json          # rule IDs, points, tier, suppression lists
        │   ├── apk_signals.json           # API/permission/intent signatures → signal IDs
        │   ├── combos.json                # multi-signal combo definitions
        │   ├── attachments.json           # magic bytes, dangerous extensions, PDF tags, script markers
        │   ├── trackers_min.json          # small M1 tracker namespace list (Exodus-style; expanded in M3)
        │   └── settings_redirects.json    # sensitive Settings intents for startup-redirect rule
        └── kotlin/com/lam/sscanner/
            ├── LaMSScannerApp.kt · AppContainer.kt   # manual DI (no Hilt — lean)
            ├── data/db/        Room: ScanRecord, FindingRow, InstalledSnapshot, BaselineEntry, TrustedSigner
            ├── data/repo/      ScanRepository, InventoryRepository, LinkRepository
            ├── platform/       SafSource (ParcelFileDescriptor → RandomAccessSource), PackageInventory, SigningInfoReader
            ├── intake/         ShareReceiverActivity (ACTION_SEND/VIEW, text/plain + files)
            └── ui/             theme/, nav/, scan/, link/, installed/, report/, settings/ (M2: watchdog/, quarantine/)
```

Why the rules JSON lives in `app/src/main/assets/rules/` and not engine resources: the spec requires
`assets/rules/`. Engine tests read the same files via a Gradle source-set link, so one copy exists.

---

## 3. Gradle dependency table

**Verification status:** this session cannot reach Google Maven / Maven Central directly. The first commit
adds a `version-probe` CI job that reads `maven-metadata.xml` for every coordinate below from GitHub's
runners and prints the latest stable release. I will update this table with the probe output and
re-present it before you approve. Versions marked ✔ are confirmed from official release notes found today.

| Purpose | Coordinate | Pin (candidate) | Status / source |
|---|---|---|---|
| Gradle wrapper | — | 9.3.1 | ✔ AGP 9.1.1 minimum/default |
| Android Gradle Plugin | `com.android.tools.build:gradle` | 9.1.1 | ✔ Apr 2026, supports API ≤37 |
| Kotlin (built-in via AGP 9) + Compose compiler plugin | `org.jetbrains.kotlin.*` | 2.3.20 | ✔ Mar 2026 stable |
| KSP (Room codegen) | `com.google.devtools.ksp` | 2.3.x | probe |
| Compose BOM (Material 3, UI) | `androidx.compose:compose-bom` | 2026.08.00 | ✔ requires compileSdk 37 + AGP ≥9.1.1 |
| Activity Compose | `androidx.activity:activity-compose` | latest 1.x stable | probe |
| Lifecycle ViewModel/Runtime Compose | `androidx.lifecycle:*-compose` | latest 2.x stable | probe |
| Navigation Compose | `androidx.navigation:navigation-compose` | latest 2.x stable | probe |
| Room runtime/ktx/compiler | `androidx.room:*` | latest stable | probe |
| Core KTX | `androidx.core:core-ktx` | latest stable | probe |
| APK signature verification | `com.android.tools.build:apksig` | = AGP line (9.1.1) | probe |
| DEX reader | `com.android.tools.smali:smali-dexlib2` | 3.0.x latest | probe (Google-maintained fork of `org.smali:dexlib2`; old coordinate is unmaintained since 2.5.2) |
| Coroutines | `org.jetbrains.kotlinx:kotlinx-coroutines-*` | latest 1.x | probe |
| JSON rules | `org.jetbrains.kotlinx:kotlinx-serialization-json` | latest 1.x | probe |
| Tests | `junit:junit` 4.13.2 / `kotlin-test` | 4.13.2 | stable since 2021 |

**SDK levels:** `compileSdk = 37` (forced by Compose 1.12), **`targetSdk = 35`** (spec), `minSdk = 26`. JDK 17 toolchain.
No analytics, crash reporting, Firebase, OkHttp, Hilt, or any network library.

---

## 4. v1.3 risk-scoring JSON schema sample

`weights_v1_2.json` (excerpt):

```json
{
  "schema": "sscanner.rules/1.3",
  "weightsVersion": "1.2",
  "tiers": [
    { "id": "LOW",     "min": 0,  "max": 24,  "label": "Low risk" },
    { "id": "CAUTION", "min": 25, "max": 59,  "label": "Caution" },
    { "id": "HIGH",    "min": 60, "max": 100, "label": "High risk" }
  ],
  "clamp": { "min": 0, "max": 100 },
  "rules": [
    { "id": "MED_INSTALL_PKGS",  "points": 25, "kind": "single",
      "when": { "all": ["perm:REQUEST_INSTALL_PACKAGES"] } },
    { "id": "MED_VPN_SERVICE_UNEXP", "points": 30, "kind": "single",
      "when": { "all": ["perm:BIND_VPN_SERVICE"] } },
    { "id": "LOW_INTERNET", "points": 2, "kind": "single",
      "when": { "all": ["perm:INTERNET"] } },

    { "id": "CRIT_AUTO_INSTALL_DROP", "points": 90, "kind": "combo",
      "when": { "all": [ { "any": ["perm:REQUEST_INSTALL_PACKAGES", "api:PackageInstaller.createSession"] },
                         { "any": ["svc:AccessibilityService", "api:AccessibilityService.dispatchGesture",
                                   "api:AccessibilityNodeInfo.performAction"] } ] },
      "suppresses": ["MED_INSTALL_PKGS", "HIGH_SESSION_DROPPER"] },

    { "id": "CRIT_FAKE_VPN_BLIND", "points": 70, "kind": "combo",
      "when": { "all": ["api:VpnService.Builder",
                        { "any": ["str:com.android.vending", "perm:REQUEST_INSTALL_PACKAGES"] }] },
      "suppresses": ["MED_VPN_SERVICE_UNEXP", "MED_INSTALL_PKGS"] },

    { "id": "HIGH_NOTIF_WORM", "points": 50, "kind": "combo",
      "when": { "all": ["svc:NotificationListenerService", "perm:INTERNET"] },
      "suppresses": ["LOW_INTERNET"] },

    { "id": "LOW_TRACKER_SDK", "points": 3, "kind": "perMatch", "cap": 15,
      "when": { "all": ["tracker:*"] } }
  ]
}
```

**Engine semantics**
1. Analyzers emit **signals** (`perm:`, `api:`, `svc:`, `str:`, `intent:`, `tracker:`, `zip:`, `attach:`), each with
   evidence (file/class/method, first- or third-party origin).
2. All rules evaluate; a fired combo removes the points of every rule in `suppresses` (the finding stays visible,
   marked *covered by CRIT_…*). Suppression is transitive-safe: each rule's points count at most once.
3. `score = clamp(Σ unsuppressed points, 0, 100)`; tier from `tiers`.

**Report object (coverage is a separate field, never folded into score):**

```json
{
  "target": { "kind": "APK", "displayName": "app.apk", "sha256": "…" },
  "score": 55, "tier": "CAUTION",
  "headline": "Caution",
  "coverage": {
    "status": "INCOMPLETE",
    "checks": [
      { "id": "zip.headers",  "state": "COMPLETED" },
      { "id": "manifest",     "state": "COMPLETED" },
      { "id": "dex",          "state": "PARTIAL", "reason": "classes3.dex exceeds 64 MB cap" },
      { "id": "signature",    "state": "COMPLETED" },
      { "id": "splits",       "state": "SKIPPED", "reason": "split_config.arm64.apk is compressed inside .xapk and over in-memory limit" }
    ]
  },
  "findings": [
    { "ruleId": "HIGH_FCM_C2_COMBO", "points": 55, "suppressed": false, "origin": "FIRST_PARTY",
      "evidence": ["svc:FirebaseMessagingService", "perm:READ_SMS"],
      "why": "Remote push messages can wake the app and it can read SMS.",
      "next": "Do not install unless you trust the publisher; check whether an SMS permission makes sense for this app." }
  ],
  "quarantineEligible": false
}
```

`headline` rules: tier label normally; **"No suspicious indicators found"** only when `score ≤ 24`, no
non-low findings, *and* coverage is `COMPLETE`. `quarantineEligible` (M2) = `score ≥ 60` computed from
COMPLETED/PARTIAL-verified findings only — coverage `INCOMPLETE` alone never sets it.

**Link verdicts are independent (no numeric score):**

```json
{
  "input": { "host": "secure-maybank2u.com.verify-login.xyz", "registrableDomain": "verify-login.xyz",
             "unicode": null, "scheme": "https", "storedForm": "https://secure-maybank2u.com.verify-login.xyz/" },
  "verdict": "SUSPICIOUS_LINK",
  "reasons": ["BRAND_IN_SUBDOMAIN", "NOT_OFFICIAL_HOST"],
  "checksRun": ["parse", "psl", "idna", "confusables", "credentials", "scheme", "rawIp", "apkPath", "shortener", "official"],
  "officialAlternative": { "brand": "Maybank", "action": "OPEN_OFFICIAL_APP", "package": "com.maybank2u.life" },
  "browserHandoffAllowed": true
}
```
Verdict enum: `DESTINATION_UNKNOWN` (shortener/unresolvable) · `SUSPICIOUS_LINK` · `NO_SUSPICIOUS_INDICATORS_OFFLINE` ·
`UNSUPPORTED` (non-HTTP(S) scheme or malformed — shown as text, never dispatched). `storedForm` drops query,
fragment and userinfo.

---

## 5. Decisions on spec conflicts (owner may overrule any)

5.1 **Missing launcher icon.** `HIGH_SELF_HIDE` (+50) fires only on bytecode that disables the app's *own*
launcher component via `setComponentEnabledSetting(…DISABLED…)`. A manifest without a launcher activity becomes
an informational finding (0 pts) — in shared APKs and in the installed inventory alike. Reason: many legitimate
system/helper packages have no icon; v1.3 §7.1 already calls it context.

5.2 **Tampering vs. incomplete.** `CRIT_BADPACK_TAMPER` (+65) fires only on a *verified contradiction*: LFH vs
CDFH compression/size/name mismatch, duplicate entry names, or an AXML structure that is provably malformed
(e.g. chunk sizes exceeding file bounds, string-pool offsets out of range). Any exception with an uncertain
cause → coverage `INCOMPLETE` with reason. Spec §3's "any structural anomaly" wording is superseded.

5.3 **Scope alignment between the two documents.**
- M1 archive peek covers `.zip` (and APK-family bundles). `.rar`/`.7z`/`.img`/`.vhd` are *recognized by magic
  bytes* and reported as "archive type not inspected" (coverage) — deep peek deferred to M3.
- Rules that have weights but no M1 detection bullet are implemented in M1: `HIGH_NOTIF_WORM`, `HIGH_BG_EXFIL`,
  `HIGH_WEBHOOK_C2`, `HIGH_FIRST_PARTY_DROP`, `MED_WEAK_TLS`, `MED_OBFUSCATION`, `MED_NATIVE_SHELL`.
- Secrets: Telegram/Discord webhooks and `*.firebaseio.com` are found by the endpoint extractor (feeds
  `HIGH_WEBHOOK_C2`). Generic API-key/private-key detection is shown as info (0 pts). `FLAG_SECURE` and PII-in-logs
  checks are dropped — they judge developer hygiene, not threats to you.
- `.apkm` accepted as a bundle alongside `.xapk`/`.apks`.

5.4 **Certificate mismatch.** `CRIT_CERT_MISMATCH` (+90) fires only against (a) the installed package with the
same ID, using `SigningInfo` including verified rotation lineage, or (b) a signer you explicitly marked trusted
for that package in an earlier scan. Otherwise the report shows **No trusted baseline**.

5.5 **Category qualifiers** ("non-VPN app", "non-banking/wallet app", "utility"). Offline, LaM-SScanner cannot know an
app's real category. Rules fire on the technical signals; the explanation states the legitimate case
("expected only if this is a VPN/wallet you chose"). You can mark a package *expected* for a specific rule; that
suppresses the points for that package only and is shown in the report. Known false-positive risk: real wallets
with HCE + sockets will score High until marked.

5.6 **Nested split APKs inside `.xapk/.apks/.apkm`.** Inner APK stored uncompressed → zero-copy slice view.
Stored compressed → inflated in memory if ≤ 48 MB; otherwise that split is coverage `SKIPPED` with reason. No
untrusted bytes are written to disk.

5.7 **Own ZIP reader instead of `java.util.zip.ZipFile`.** `ZipFile` needs a filesystem path (SAF gives a
descriptor), and BadPack samples are built to break it. The engine reads the central directory itself over a
seekable channel and streams entries through `Inflater` with byte caps. Same "no extraction" guarantee.

5.8 **DEX memory bound.** dexlib2 reads one `classes*.dex` at a time into a buffer; per-DEX cap 64 MB, total
DEX budget per scan 256 MB sequential. Over cap → `PARTIAL` coverage, never a crash.

5.9 **Distribution.** `QUERY_ALL_PACKAGES` (M1) and `MANAGE_EXTERNAL_STORAGE` (M2) mean personal sideload only;
Play policy would reject it. Release APK signed with your own key stored as a GitHub Actions secret (debug-signed
until you provide one).

5.10 **Package/namespace.** `applicationId = com.lam.sscanner`, app label "LaM-SScanner".

5.11 **Install button (owner decision, 2026-11-26).** The report offers **Install** for APKs and bundles.
- Hidden when tier = HIGH. On CAUTION, an interstitial repeats the top findings with "Install anyway?".
- Before hand-off, LaM-SScanner re-reads the file and compares SHA-256 with the scanned hash; any mismatch → refuse
  and ask for a rescan (prevents swap-after-scan).
- Single APK and bundles (`.xapk/.apks/.apkm`) both use a `PackageInstaller` session streamed from the same
  descriptor; Android's own confirmation dialog always appears (no `INSTALL_PACKAGES`, no Accessibility).
  Bundles: base + splits matching device ABI/density/locale; `.xapk` OBB data is not handled (reported).
- Requires `REQUEST_INSTALL_PACKAGES` in LaM-SScanner's manifest and the user enabling "Install unknown apps".
  LaM-SScanner's About screen lists this power openly. Note: LaM-SScanner's own rules would score this +25 — accepted.

5.12 **Interface decisions (owner, 2026-11-26).**
- "Scan first, read before acting": a share opens the full report directly — no intermediate pop-up.
- Report style **A, plain language first**. Each finding = one everyday sentence + badge "Severity · +points"
  (e.g. "Critical · +85"; suppressed findings show "covered by …"). Under the score: "Points add up; the score
  stops at 100." Technical evidence behind **Show details** per finding; signer/endpoints in a lower section.
- Link findings use severity words only (no points); link verdicts never show a numeric score.
- Official-host seed list prioritises Malaysian scam lures: Maybank, CIMB, Public Bank, RHB, Hong Leong, AmBank,
  Bank Islam, BSN; Touch 'n Go, GrabPay, Boost, ShopeePay; Pos Malaysia, J&T, DHL, Ninja Van, GDEX, SPX; LHDN,
  KWSP, PDRM, JPJ/MyEG, Bank Negara; Shopee, Lazada; Google, Microsoft, Apple, WhatsApp. Owner reviews before
  release; user-added trusted sites supported.
- Mockups agreed: `report-options.html` (A), `link-result-mockup.html`, `home-mockup.html` (kept in `docs/mockups/`).

---

## 6. UI navigation map

```
                     ┌──────────────── Bottom navigation (M1: Scan · Installed · Settings) ┐
                     │  Scan (M1) │ Installed (M1) │ Watchdog (M2) │ Quarantine (M2) │
                     └────────────────────────────────────────────────────┘
Scan (home) ─┬─ [Scan an APK before installing] (hero; SAF picker opened at Downloads) ─► Scanning… ─► Report Detail
             ├─ [Check a link] paste field ─► Link picker (if >1 URL) ─► Link Result
             ├─ [Scan other file] (PDF/ZIP/docs) ─► Scanning… ─► Report Detail
             ├─ "Offline — nothing you scan leaves this phone" status line
             └─ Recent results (colour dot + verdict) ─► Report Detail

Share sheet ─► ShareReceiverActivity ─┬─ file  ─► Scanning… ─► Report Detail
                                      └─ text  ─► Link picker ─► Link Result

Installed ─┬─ Inventory list, newest install first (row: name · installer · install date · last result)
           │   filters: Not from Play Store · No icon · Never scanned · System
           ├─ [Save review baseline]  (M1)   ·  Changes since baseline (M2)
           └─ App detail ─► [Scan this app] (base + splits) ─► Report Detail

Report Detail ─ Verdict card (tier · score · "all checks completed" / Scan incomplete) ·
                Findings: plain sentence + "Severity · +pts" badge + [Show details] ·
                "What to do" box · Signer & baseline · Endpoints ─► [Copy hosts] [Share hosts file]
                Actions: [Delete file] · [Install] (not on HIGH; confirm on CAUTION; hash re-check) · [Full report]

Link Result ─ Host w/ registrable domain highlighted · Unicode/ASCII · reasons · checks run ·
              [Open official app/site] (if covered brand) · [Open in browser] (HTTP(S) only, explicit)

Watchdog (M2) ─ Special access status · Security checkup · Monitoring status/folders
Quarantine (M2) ─ Vault list ─► Item detail ─► [Restore] [Delete]
Settings ─ Theme · Trusted signers & expected-rule marks · About (offline statement, rules version)
```
In M1 the Watchdog and Quarantine tabs are **hidden**, not shown as disabled.

---

## 7. Edge-case & permission checklist

**BadPack / hostile archives**
- [ ] EOCD search bounded to last 64 KB + comment; ZIP64 honoured; multiple EOCDs → tamper evidence.
- [ ] Every CDFH cross-checked with its LFH: method, compressed/uncompressed size (unless data-descriptor bit), name.
- [ ] Duplicate names, entries overlapping each other, offsets outside file → `CRIT_BADPACK_TAMPER`.
- [ ] Unknown compression methods (Android treats them as STORED) recorded as evidence, not crash.
- [ ] Inflate with output cap per entry and per-scan ratio cap (zip-bomb defense).
- [ ] AXML: chunk headers bounds-checked; string pool count/offset caps; max depth; max attributes; manifest > 4 MB → incomplete.

**Bounded parsing**
- [ ] `.so` read in 64 KB chunks with overlap for strings crossing boundaries; per-file and per-scan byte budget.
- [ ] Entropy computed on sampled windows (first 1 MB) for assets.
- [ ] Scan runs on `Dispatchers.IO`, cancellable; per-scan wall-clock cap (e.g. 5 min) → incomplete.
- [ ] PDF scanner streams tokens; doesn't follow object streams beyond cap.

**Android 15 / storage onboarding (M1 needs SAF only)**
- [ ] SAF descriptors that aren't seekable → read via `FileInputStream` into a bounded in-memory buffer if ≤ 48 MB, else incomplete.
- [ ] Persisted URI permissions not used in M1 (single-shot reads).
- [ ] M2 plan noted: `FOREGROUND_SERVICE_SPECIAL_USE` + `<property PROPERTY_SPECIAL_USE_FGS_SUBTYPE>`, no FGS start from `BOOT_COMPLETED`, `POST_NOTIFICATIONS` runtime prompt, `MANAGE_EXTERNAL_STORAGE` onboarding screen, MagicOS battery-optimisation guidance.

**Package visibility**
- [ ] `QUERY_ALL_PACKAGES` declared; still handle `NameNotFoundException`, other profiles (work profile not visible → stated).
- [ ] Installer: `getInstallSourceInfo` (API 30+) else `getInstallerPackageName`; null → "Installer unknown".
- [ ] Signer: `GET_SIGNING_CERTIFICATES` (API 28+) with lineage; API 26–27 `GET_SIGNATURES` and lineage marked unavailable.
- [ ] `sourceDir`/`splitSourceDirs` unreadable → per-component coverage reason.

**Safe URL handling**
- [ ] Parsing is pure string work; no `URL.openConnection`, no DNS (`InetAddress` never called — CI grep).
- [ ] Only `http`/`https` get an "Open in browser" button; `intent:`, `javascript:`, `file:`, `content:`, custom schemes shown as text.
- [ ] Browser handoff via `ACTION_VIEW` with `CATEGORY_BROWSABLE` + chooser; never auto.
- [ ] History stores scheme+host+path only; no query, fragment, userinfo; full shared text discarded after the picker.
- [ ] IDN: show ASCII (punycode) and Unicode; flag mixed-script labels and confusables.

**Install hand-off (§5.11)**
- [ ] `REQUEST_INSTALL_PACKAGES` declared; `canRequestPackageInstalls()` checked → Settings shortcut if off.
- [ ] Hash re-check immediately before session write; session abandoned on any read error.
- [ ] Install button absent for HIGH; never offered for non-APK files.

**M1 manifest permissions (complete list):** `QUERY_ALL_PACKAGES`, `REQUEST_INSTALL_PACKAGES`. Nothing else.

**Internet-free core manifest**
- [ ] No `INTERNET` / `ACCESS_NETWORK_STATE` in `app/src/main/AndroidManifest.xml`; plus `<uses-permission android:name="android.permission.INTERNET" tools:node="remove"/>` to strip anything a library merges in.
- [ ] CI: `aapt2 dump permissions` on the built APK must not list `android.permission.INTERNET`; build fails otherwise.
- [ ] CI: `engine/` must not import `android.*`, `java.net.Socket`, `URLConnection`, `InetAddress`.

---

## 8. Testing approach

- Fixture builders in `engine/src/test` generate synthetic APKs at test time: ZIP writer with deliberate header
  contradictions, a minimal AXML encoder, DEX files written with dexlib2's `DexPool`, signed via apksig with
  throwaway keys (v1-only, v2+v3, debug-cert). **No real malware is committed to the repo.**
- Required acceptance tests from the prompt are encoded as named tests (e.g. `single55StaysCaution`,
  `incompleteAloneNotQuarantineEligible`, `confirmedHighSurvivesIncompleteCoverage`, link multi-URL / IDN / PSL /
  credentials / shortener / custom-scheme / no-query-retained).
- On-device checks (Share sheet, SAF providers, MagicOS behaviour) are a manual checklist you run on the Magic V3.

## 9. Left to the builder

Exact class/method signature lists in `apk_signals.json`; UI copy for explanations; tracker namespace seed list;
official-host list contents (Malaysian banks/couriers/e-wallets prioritised — you can review it before release).
