# LaM-SScanner — Genuine-app check and PDF reports (design)

Status: **Approved and built** · Date: 2026-12-23

> Built in v1.06 (genuine-app check) and v1.07 (PDF reports). Current version: **v1.19** (rules 1.4). Later changes: `2026-12-29-v109-v119-design.md`,
> `../../rules.md` and `../../../CHANGELOG.md`. · Builds on: `2026-11-26-sscanner-architecture-blueprint.md`

## 1. Intent and why

The owner's primary goal is to know whether an app is **genuine** or a scam / trojan / malware with hidden
functions, in two situations:

1. **APKs she downloads or receives herself** (WhatsApp, browser), checked before installing.
2. **Apps that appear on the phone without her knowing**, e.g. a trojan silently installing a second app.

Milestone 1 already analyses behaviour well (39 tested rules) but cannot say "this is not the real Maybank" for a
fresh APK, and only scans when asked. She also wants every scan result kept as a **PDF**.

This document covers two features, built in this order: **(1) Genuine-app check, (2) PDF reports**. Each ships as
its own pull request (auto-merged when CI passes) and its own version.

The owner considered and **cancelled** an automatic background "new-app watch": she will start every scan herself
(Scan tab for APKs, Installed tab for apps already on the phone). Apps installed without her knowledge are found by
her own review of the Installed tab (existing filters: Not from Play Store, No icon, Never scanned).

## 2. Goals, non-goals, anti-goals

**Goals**
- An APK that claims to be a known Malaysian brand app but is not the official package, or is signed with a key
  different from the genuine store-installed copy, is reported **Critical**, in plain language.
- Installed-app reports show **which app installed it** (store, browser, or an unknown app).
- Every APK / attachment / installed-app report she runs is saved automatically as a PDF in
  `Documents/LaM-SScanner`, and can be shared.

**Non-goals (this design)**
- Any background or automatic scanning: no new-app watch, no folder watcher, no notifications (owner decision).
- Quarantine, special-access watchdog, security checkup (later, if wanted).
- Bundled signing-key fingerprints typed in by hand (rejected, see §4).
- Online lookups of any kind. Scanning stays offline; INTERNET remains for the updater only.
- PDFs of link checks (privacy rule: never store full URLs or messages).
- Automatic deletion of old PDFs.

**Anti-goals (failure even if it works)**
- A genuine store-installed app reported as fake (false "fake app" alarm).
- Saying "safe" or "genuine" as a guarantee. Wording stays evidence-based ("matches the official app's key on
  this phone").
- Anything running in the background.

## 3. Constraints

- Existing hard rules (CLAUDE.md): engine pure Kotlin/JVM, no networking, Java 8 API; never write untrusted bytes
  to disk; bounded reads; "Scan incomplete" never raises the score; never say "safe".
- Target phone: HONOR Magic V3, MagicOS (Android 14/15). minSdk 26.
- No new permissions. PDFs are saved through MediaStore (no storage permission on API 29+).

## 4. Approaches (decided by the owner)

**Genuine-app check**
| | Approach | Trade-off | Decision |
|---|---|---|---|
| A | Bundle a list of official package names + signing-key fingerprints | Covers apps never installed, but keys cannot be verified from the build environment; a wrong key = false "fake" alarm | Rejected |
| B | Bundle brand names + official package names; learn the genuine signing key from apps installed on the phone by Play Store / HONOR App Market | Keys always come from a genuine store install; never-installed brands are checked by name/package only | **Chosen** |

**New-app watch**
| | Approach | Trade-off | Decision |
|---|---|---|---|
| A | Periodic background check (~15 min) + on launch, with notifications | Warns without her opening the app; background work, notification permission | Considered, then **cancelled by the owner** |
| B | Always-on foreground service | Instant, but permanent notification and battery | Rejected |
| C | None: owner scans manually | Nothing runs in the background; unexpected apps are found when she reviews the Installed tab | **Chosen** |

**PDF storage**
| | Approach | Decision |
|---|---|---|
| A | Save only when the user taps Save | Rejected |
| B | Save every report automatically to `Documents/LaM-SScanner`, plus Share | **Chosen** (all scans are manual, so this means every scan she runs) |

## 5. Feature 1 — Genuine-app check

### 5.1 What the APK claims to be
The engine derives the APK's **claimed identity** from:
- **App name (label).** The manifest's `android:label` is usually a reference to a string resource, so the engine
  needs a new **bounded `resources.arsc` reader** that resolves one string id (default configuration, then any
  English configuration). Bounds: reuse ScanBudget caps; a missing or malformed table records the label check as
  **incomplete**, never as tampering.
- **Package name.**
- **File name** of the shared APK (weak signal, only used to strengthen, never alone).

Brand identity reuses the link checker's brands (`engine/src/main/resources/link/official_hosts.json`: id, name),
but app-name matching uses its **own stricter keyword list** per brand (`appKeywords`, builder's call), because
link keywords such as "boost", "grab", "pos" or "hasil" are ordinary words in app names. Link-check results must
not change. Matching folds Unicode confusables (`Confusables`) so "Maybаnk" (Cyrillic а) matches.

### 5.2 Official package names
- Extend each brand with `appPackages: [...]` (a brand can have several apps, e.g. a bank's main and business
  apps). Only package names verified by the owner from a genuine store install go in; unknown stays empty.
- The app also **learns** packages: any app installed by Play Store or HONOR App Market whose label matches a
  brand's `appKeywords` is recorded as an official package for that brand on this phone. Learning happens when
  the Installed tab loads its list (no background work).

### 5.3 Genuine signing keys (learned)
- New Room table `official_refs(packageName, signerSha256s, lineage, installer, label, versionCode, firstSeen,
  lastSeen)`.
- Filled from every app whose installer is `com.android.vending` or `com.hihonor.appmarket`, each time the
  Installed tab loads its list or an installed app is scanned. Kept after the app is uninstalled, so a later fake APK of an uninstalled bank app is still
  caught.
- A store-installed app's key changing is handled by signing lineage (existing `SignerBaseline` rotation logic);
  an unexplained change on a store install keeps the old key as the reference and shows a Critical finding the next
  time she scans that app.

### 5.4 Verdicts (new rules, Critical)
| Rule | When | Weight |
|---|---|---|
| `CRIT_FAKE_BRAND_APP` | Claimed brand (name or package) matches, the brand **has** known official packages (bundled or learned), and this package is not one of them | +90 |
| `MED_UNVERIFIED_BRAND_APP` | Claimed brand matches, but the brand has **no** known official package yet (bundled or learned) | +30 (Caution) |
| `CRIT_FAKE_SIGNED_COPY` | Package is an official package, a learned genuine key exists, and the APK's key doesn't match (rotation-aware) | +90 (same evidence as `CRIT_CERT_MISMATCH`; the two never both count — suppression rule) |

`MED_UNVERIFIED_BRAND_APP` wording: *"Claims to be CIMB. LaM-SScanner can't confirm it's the official CIMB app.
Banks publish their apps on Play Store, so get it there."* (Builder's call on exact text.) Rationale (Claude's
call, owner may revise): a genuine APK from a bank's own website must not be called fake, while a fake bank app
nearly always also triggers trojan rules, so the total still reaches High.

Informational (no points): **Matches the official app on this phone** (official package + learned key match) and
**Official package, but no genuine copy on this phone to compare keys. Install it from Play Store instead.**

Report wording follows Option A: e.g. *"Critical · +90 — Pretends to be Maybank. This app calls itself
'Maybank2u' but isn't the official Maybank app. Don't install it. Get Maybank from Play Store."*

The same check runs when she scans an installed app: an installed app *named* like a brand but
not an official package, and not installed by a store, is reported the same way.

### 5.5 False-alarm guards
- A store-installed app is never itself flagged `CRIT_FAKE_BRAND_APP` (it defines the reference).
- Brand keywords shorter than 5 characters (`m2u`, `pbe`, `rhb`, `tng`) only match the whole label word or a
  package segment, never a substring.
- Generic brands in the list (`google`, `microsoft`, `apple`, `whatsapp`) need an exact package-family rule
  (e.g. `com.google.`, `com.whatsapp`) rather than label match, because many genuine apps mention them.

## 6. Installer shown on installed-app reports

`getInstallSourceInfo` (API 30+): `installingPackageName` and `initiatingPackageName`, shown on installed-app
reports as "Installed by: Play Store" / "Installed by: Chrome" / "Installed by: <unknown app label>"
(`getInstallerPackageName` below API 30). An app installed by an app that is not a store, browser, file manager or
the system package installer gets an informational finding: *"Installed by another app (X), not by you through a
store or browser. If you don't recognise it, uninstall it."* (no points; browsers/file managers from a small
bundled list, builder's call).

The existing "Save review baseline" button stays. Its confirmation text must no longer promise automatic alerts.
It should say the baseline lets her see later which apps are new since she saved it. The Installed tab gains a
"New since baseline" filter (comparison happens only when she opens the tab).

## 7. Feature 2 — PDF reports

- Generated with Android's built-in `android.graphics.pdf.PdfDocument` (no new library), A4 pages, from the stored
  `ScanReport`: verdict, score and tier badge, coverage (which checks completed), every finding with title / why /
  next step / evidence, target name, SHA-256, size, package, version, signer fingerprints and baseline result,
  genuine-app result, installer ("Installed by"), scan time, LaM-SScanner version, rules/weights version. Text wraps across pages.
- **Saved automatically** after every APK, attachment and installed-app scan via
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
  suppression with `CRIT_CERT_MISMATCH`; `MED_UNVERIFIED_BRAND_APP` vs `CRIT_FAKE_BRAND_APP` once a package is
  learned; store-installed apps never flagged; "New since baseline" diff as a pure function; PDF layout text
  model (line wrapping, pagination) as pure functions.
- CI permission guard unchanged (no new permissions).
- Device checklist (`docs/device-test-checklist.md`) gains items for each feature on the HONOR Magic V3: install
  a fake-named test APK gets Critical once the real app is installed from Play Store, an installed app shows
  "Installed by", PDFs appear in Documents/LaM-SScanner and can be shared.

## 9. Left to the builder

- Exact arsc parsing approach within the bounds above.
- Room migration details (schema version bump; existing data kept).
- PDF typography.
- The `appKeywords` per brand, keeping §5.5 guards.
- Exact wording of new findings, following Option A style.
