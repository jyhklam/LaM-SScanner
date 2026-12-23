# LaM-SScanner — Genuine-app check, New-app watch, PDF reports (design)

Status: **Draft for owner approval** · Date: 2026-12-23 · Builds on: `2026-11-26-sscanner-architecture-blueprint.md`

## 1. Intent and why

The owner's primary goal is to know whether an app is **genuine** or a scam / trojan / malware with hidden
functions, in two situations:

1. **APKs she downloads or receives herself** (WhatsApp, browser), checked before installing.
2. **Apps that appear on the phone without her knowing**, e.g. a trojan silently installing a second app.

Milestone 1 already analyses behaviour well (39 tested rules) but cannot say "this is not the real Maybank" for a
fresh APK, and only scans when asked. She also wants every scan result kept as a **PDF**.

This document covers three features, built in this order: **(1) Genuine-app check, (2) New-app watch,
(3) PDF reports**. Each ships as its own pull request (auto-merged when CI passes) and its own version.

## 2. Goals, non-goals, anti-goals

**Goals**
- An APK that claims to be a known Malaysian brand app but is not the official package, or is signed with a key
  different from the genuine store-installed copy, is reported **Critical**, in plain language.
- Within ~15 minutes (best effort; on every app launch at the latest) of any app being installed or updated,
  LaM-SScanner scans it and notifies her of the result and **which app installed it**.
- Every APK / attachment / installed-app report is saved automatically as a PDF in `Documents/LaM-SScanner`, and
  can be shared.

**Non-goals (this design)**
- Folder watcher and quarantine, special-access watchdog, security checkup (later Milestone 2 parts).
- Bundled signing-key fingerprints typed in by hand (rejected, see §4).
- Online lookups of any kind. Scanning stays offline; INTERNET remains for the updater only.
- PDFs of link checks (privacy rule: never store full URLs or messages).
- Automatic deletion of old PDFs.

**Anti-goals (failure even if it works)**
- A genuine store-installed app reported as fake (false "fake app" alarm).
- A flood of notifications for routine Play Store updates.
- Saying "safe" or "genuine" as a guarantee. Wording stays evidence-based ("matches the official app's key on
  this phone").
- A permanent notification or a constantly running service.

## 3. Constraints

- Existing hard rules (CLAUDE.md): engine pure Kotlin/JVM, no networking, Java 8 API; never write untrusted bytes
  to disk; bounded reads; "Scan incomplete" never raises the score; never say "safe".
- Target phone: HONOR Magic V3, MagicOS (Android 14/15). minSdk 26.
- MagicOS aggressively delays and kills background work; the design must recover from missed checks.
- Android does not deliver `ACTION_PACKAGE_ADDED` to manifest receivers of other apps (implicit broadcast limits).
- New permissions must be added to `scripts/check-apk-permissions.sh` explicitly. The owner approved
  notifications; WorkManager's standard merged permissions (`WAKE_LOCK`, `RECEIVE_BOOT_COMPLETED`,
  `FOREGROUND_SERVICE` if merged) are acceptable. `ACCESS_NETWORK_STATE` stays stripped.

## 4. Approaches (decided by the owner)

**Genuine-app check**
| | Approach | Trade-off | Decision |
|---|---|---|---|
| A | Bundle a list of official package names + signing-key fingerprints | Covers apps never installed, but keys cannot be verified from the build environment; a wrong key = false "fake" alarm | Rejected |
| B | Bundle brand names + official package names; learn the genuine signing key from apps installed on the phone by Play Store / HONOR App Market | Keys always come from a genuine store install; never-installed brands are checked by name/package only | **Chosen** |

**New-app watch**
| | Approach | Trade-off | Decision |
|---|---|---|---|
| A | Periodic check (~15 min, WorkManager) + check on every app launch, using `PackageManager.getChangedPackages` and a stored snapshot | Up to ~15 min late (more if MagicOS delays); no permanent notification, low battery | **Chosen** |
| B | Always-on foreground service with a dynamic package receiver | Instant, but permanent notification, battery, MagicOS kills it | Rejected |
| C | Only when the app is opened | No warning until opened | Rejected |

**PDF storage**
| | Approach | Decision |
|---|---|---|
| A | Save only when the user taps Save | Rejected |
| B | Save every report automatically to `Documents/LaM-SScanner`, plus Share | **Chosen** |

## 5. Feature 1 — Genuine-app check

### 5.1 What the APK claims to be
The engine derives the APK's **claimed identity** from:
- **App name (label).** The manifest's `android:label` is usually a reference to a string resource, so the engine
  needs a new **bounded `resources.arsc` reader** that resolves one string id (default configuration, then any
  English configuration). Bounds: reuse ScanBudget caps; a missing or malformed table records the label check as
  **incomplete**, never as tampering.
- **Package name.**
- **File name** of the shared APK (weak signal, only used to strengthen, never alone).

Brand matching reuses the link checker's brand list (`engine/src/main/resources/link/official_hosts.json`, 28
brands with `keywords` and `appPackage`) and its keyword logic (`LinkInspector.brandFor`), extended with Unicode
confusable folding (`Confusables`) so "Maybаnk" (Cyrillic а) matches.

### 5.2 Official package names
- Extend each brand with `appPackages: [...]` (a brand can have several apps, e.g. a bank's main and business
  apps). Only package names verified by the owner from a genuine store install go in; unknown stays empty.
- The app also **learns** packages: any app installed by Play Store or HONOR App Market whose label matches a
  brand keyword is recorded as an official package for that brand on this phone.

### 5.3 Genuine signing keys (learned)
- New Room table `official_refs(packageName, signerSha256s, lineage, installer, label, versionCode, firstSeen,
  lastSeen)`.
- Filled from every app whose installer is `com.android.vending` or `com.hihonor.appmarket` (inventory load and
  New-app watch). Kept after the app is uninstalled, so a later fake APK of an uninstalled bank app is still
  caught.
- A store-installed app's key changing is handled by signing lineage (existing `SignerBaseline` rotation logic);
  an unexplained change on a store install updates the reference but raises a New-app-watch alert (§6.4).

### 5.4 Verdicts (new rules, Critical)
| Rule | When | Weight |
|---|---|---|
| `CRIT_FAKE_BRAND_APP` | Claimed brand (name or package) matches, but the package is **not** an official package of that brand | +90 |
| `CRIT_FAKE_SIGNED_COPY` | Package is an official package, a learned genuine key exists, and the APK's key doesn't match (rotation-aware) | +90 (same evidence as `CRIT_CERT_MISMATCH`; the two never both count — suppression rule) |

Informational (no points): **Matches the official app on this phone** (official package + learned key match) and
**Official package, but no genuine copy on this phone to compare keys. Install it from Play Store instead.**

Report wording follows Option A: e.g. *"Critical · +90 — Pretends to be Maybank. This app calls itself
'Maybank2u' but isn't the official Maybank app. Don't install it. Get Maybank from Play Store."*

The same check runs on installed apps (Installed tab and New-app watch): an installed app *named* like a brand but
not an official package, and not installed by a store, is reported the same way.

### 5.5 False-alarm guards
- A store-installed app is never itself flagged `CRIT_FAKE_BRAND_APP` (it defines the reference).
- Brand keywords shorter than 5 characters (`m2u`, `pbe`, `rhb`, `tng`) only match the whole label word or a
  package segment, never a substring.
- Generic brands in the list (`google`, `microsoft`, `apple`, `whatsapp`) need an exact package-family rule
  (e.g. `com.google.`, `com.whatsapp`) rather than label match, because many genuine apps mention them.

## 6. Feature 2 — New-app watch

### 6.1 Detection
- Room table `app_snapshot(packageName, versionCode, lastUpdateTime, signerSha256s, installer, initiatingInstaller,
  firstSeen, lastScanId)`.
- **First run:** snapshot every visible package silently. No alerts for apps already present. The Installed tab
  keeps its existing filters for reviewing them.
- **Each check:** `PackageManager.getChangedPackages(lastSequence)`; if it returns null (reboot resets the
  sequence) or on first run after an update, fall back to a full inventory diff against `app_snapshot`
  (`firstInstallTime` / `lastUpdateTime` / versionCode / signer). Removed packages are marked removed.
- **When:** a WorkManager periodic job (15 min, no network or charging constraints) and on every app launch
  (`MainActivity` start). The worker is enqueued with `KEEP` on app start and after the updater installs a new
  version.

### 6.2 Who installed it
`getInstallSourceInfo` (API 30+): `installingPackageName` and `initiatingPackageName`, shown as "Installed by:
Play Store" / "Installed by: Chrome" / "Installed by: <unknown app label>". On API < 30, `getInstallerPackageName`.
New engine signal (informational in the report, used by alerting): **installed by an app that is not a store,
browser, file manager or the system package installer.**

### 6.3 Scanning
Each new or updated package is scanned with the same engine path as **Scan this app** (`InventoryRepository.
scanInstalled`), inside the worker, one package at a time, within the existing ScanBudget. If the worker is
stopped mid-scan, the package stays "pending" and is scanned next run. Results are saved like any scan (and as
PDF, §7).

### 6.4 When to notify
Notify (one notification per package, grouped when several):
- **Any newly installed package**, with its tier: "New app: *X* · installed by *Y* · High risk (72)".
- An **update** only if: signer changed without valid lineage, installer changed, or the tier rose to Caution or
  High, or a new Critical/High rule appeared versus the previous scan.
- Ordinary Play Store updates with nothing new are recorded silently.
- Notifications use Android's notification permission (`POST_NOTIFICATIONS`, asked once with an explanation the
  first time the watch is turned on). Tapping opens the report.

### 6.5 In the app
- **Installed tab:** a "New & changed" section at the top (last 30 days) listing each event with time observed,
  installer and tier.
- **Settings:** "New-app watch" on/off (default on after the first-run explanation), "Last checked: <time>", and
  MagicOS guidance (allow background activity / turn off battery optimisation for LaM-SScanner) with a button to
  the system settings page.

## 7. Feature 3 — PDF reports

- Generated with Android's built-in `android.graphics.pdf.PdfDocument` (no new library), A4 pages, from the stored
  `ScanReport`: verdict, score and tier badge, coverage (which checks completed), every finding with title / why /
  next step / evidence, target name, SHA-256, size, package, version, signer fingerprints and baseline result,
  genuine-app result, installer, scan time, LaM-SScanner version, rules/weights version. Text wraps across pages.
- **Saved automatically** after every APK, attachment and installed-app scan (manual and New-app watch) via
  MediaStore into `Documents/LaM-SScanner/` (API 29+, no storage permission). File name:
  `YYYY-MM-DD_HHmm_<name>_<tier>.pdf`, name sanitised to safe characters. On API 26–28, no auto-save; Share only.
- Report screen: "Saved to Documents/LaM-SScanner" line, **Share PDF** button (FileProvider/MediaStore URI via
  the share sheet), and "Open PDF".
- The PDF file is LaM-SScanner's own generated document (strings from the scanned APK are rendered as text only),
  so the "never write untrusted bytes to disk" rule is respected.
- Link checks get no PDF.

## 8. Testing

- Engine (test-first, JUnit, synthetic fixtures): arsc string resolution incl. malformed/huge tables; brand claim
  matching incl. confusables and short keywords; `CRIT_FAKE_BRAND_APP` / `CRIT_FAKE_SIGNED_COPY` and their
  suppression with `CRIT_CERT_MISMATCH`; snapshot diff logic (new / updated / removed / signer change / installer
  change) as pure functions; notify-or-silent decision table; PDF layout text model (line wrapping, pagination) as
  pure functions.
- CI permission guard updated for the new permissions.
- Device checklist (`docs/device-test-checklist.md`) gains items for each feature on the HONOR Magic V3: install
  an APK via a file manager and see the alert, reboot and confirm a missed install is still caught, a Play Store
  update stays silent, PDFs appear in Documents/LaM-SScanner.

## 9. Left to the builder

- Exact arsc parsing approach within the bounds above.
- Room migration details (schema version bump; existing data kept).
- Notification channel names and icons; PDF typography.
- How "browser / file manager" installers are recognised (a small bundled list, extendable).
- Exact wording of new findings, following Option A style.
