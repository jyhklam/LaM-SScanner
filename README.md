# LaM-SScanner

**Version v1.19** (rules 1.4) · Dec 2026 · Android 8.0+ (minSdk 26, target 35) · built for the HONOR Magic V3 (MagicOS)

An offline, non-root Android security scanner. Share an APK, file or link from WhatsApp to LaM-SScanner, or pick an
installed app, and read a plain-language report **before** you install or open anything. The main question it answers:
is this app genuine, or does it hide scam, trojan or malware functions?

## What it does

**Scanning (always offline)**
- **APK & bundles** (.apk .xapk .apks .apkm): deliberate damage (BadPack), manifest, code behaviour (dexlib2), native
  libraries, hidden payloads, signature (apksig), trackers and internet addresses (with hosts-file export).
- **Deeper scanning (v1.11):**
  - apps hidden inside apps, scanned one level deep;
  - Flutter, React Native, Unity and .NET code read for web addresses;
  - protection wrappers ("packers") named;
  - signing keys made in the last 30 days;
  - fake Malaysian bank and official websites inside the app.
- **Known-malware list (v1.11+):** every scanned file is compared with the SHA-256 fingerprints of Android malware from
  [MalwareBazaar](https://bazaar.abuse.ch/). The list is downloaded on GitHub when the app is built, packed inside the
  app, and grows with every release. The phone never contacts MalwareBazaar. The current count is in
  Settings → About and in each release's notes.
- **Genuine-app check:** warns when an APK or installed app uses a Malaysian bank, e-wallet or courier name but isn't
  the official app. Genuine keys are learned from apps you installed from Play Store or HONOR App Market. It also
  catches re-packed apps signed with another developer's key.
- **Attachments:** disguised programs, dangerous files inside ZIPs, active PDFs.
- **Links:** real owner of the address, look-alike names, short links, Malaysian bank/courier/e-wallet impersonation.
  Nothing opens automatically.

**Installed apps**
- A list of all apps, including system and icon-less ones, showing who installed each app, its signer, and an
  on-demand scan. There's also a review baseline.
- **Phone checkup (v1.10):** Installed tab → **Phone checkup**. It shows which apps hold the powerful permissions:
  - Accessibility;
  - Device admin;
  - Notification access;
  - Default SMS app;
  - Draw over other apps;
  - Install other apps.

  It also lists new or hidden apps (recent, from outside a store, no icon) and what changed since the last saved
  baseline. Apps worth a look are marked **Check**.

**Reports**
- Plain language with badges like "Critical · +85". Low 0–24 · Caution 25–59 · High 60–100.
- "Scan incomplete" is shown separately and never raises the score by itself. The app never says "safe".
- Every APK, attachment and installed-app scan is saved as a PDF in Documents/LaM-SScanner, with Share and Open
  buttons on the report.
- **Install button:** hidden for High risk; a confirmation step for Caution; the file fingerprint is re-checked; Android
  always asks you to confirm.

**Updates**
- Settings → App updates → **Check for updates**. This is the only use of the internet permission. The new APK is
  checked against the release's `SHA256SUMS.txt`, and Android asks you to confirm. Every version is signed with the same
  permanent key, so it updates in place.

The full rule list with points is in [`docs/rules.md`](docs/rules.md). The change history is in
[`CHANGELOG.md`](CHANGELOG.md).

## Project layout

| Path | What |
|---|---|
| `engine/` | Pure Kotlin/JVM scanning engine (no Android code, no network code). Rules, parsers, scoring, report layout. 301 unit tests. |
| `app/` | Android app (Jetpack Compose, Room DB v4). 19 unit tests. |
| `app/src/main/assets/rules/` | Rule weights (rules 1.4) and signal tables (JSON). |
| `engine/src/main/resources/identity/` | Brand list for the genuine-app and fake-website checks. |
| `scripts/` | CI guards and the known-malware list download. |
| `docs/superpowers/specs/` | Designs: architecture blueprint, genuine-app & PDF, v1.09–v1.19. |
| `docs/superpowers/plans/` | Build plans. |
| `docs/mockups/` | Agreed screen mockups. |
| `docs/device-test-checklist.md` | What to test on the phone. |
| `sscanner_*_v1_3.md` | The original specification and build prompt (v1.3). |

## How a new version is made

1. Every change is made on a `claude/*` branch and opened as a pull request.
2. `.github/workflows/build-apk.yml` runs these checks:
   - offline guard (no network code in the engine);
   - engine tests;
   - app tests;
   - known-malware list download;
   - release build;
   - permission guard (only INTERNET, QUERY_ALL_PACKAGES, REQUEST_INSTALL_PACKAGES);
   - "not debuggable" check.
3. When every check passes, `.github/workflows/auto-merge.yml` merges the pull request.
4. The build on `main` becomes the next version (v1.19, v1.20, …), published in **Releases**. Each release contains:
   - `LaM-SScanner-vX.YY.apk`;
   - `SHA256SUMS.txt`;
   - `known-malware-sha256.txt`.
5. Build files on the Actions page are kept for 1 day only. Releases keep every version.

**Repository secrets** (GitHub → Settings → Secrets and variables → Actions):
- `LAMSS_KEYSTORE_BASE64` and `LAMSS_KEYSTORE_PASSWORD`: the permanent signing key. Release notes say
  "Signing key: permanent". Without these, a build uses a temporary key and can't update an installed copy.
- `ABUSECH_AUTH_KEY`: the free abuse.ch Auth-Key for the known-malware list. Without it, release notes say
  "Known-malware list: not included".

**Full malware history (optional):** Actions → build-apk → **Run workflow** → tick *full_malware_list*. This downloads
MalwareBazaar's whole history once. It is slow, and MalwareBazaar limits how often it can be done.

## Getting the app onto the phone

- **Already installed:** Settings → App updates → Check for updates → Download & update.
- **First install:** open **Releases** on GitHub, download `LaM-SScanner-vX.YY.apk` from the latest release, open it
  and allow "Install unknown apps" for your browser or file manager once.

If a check fails, open the failed step, copy the red error text and paste it into the Claude conversation.
