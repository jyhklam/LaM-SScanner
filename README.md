# LaM-SScanner

An offline, non-root Android security scanner (spec v1.3, **Milestone 1**).
Share an APK, file or link from WhatsApp to LaM-SScanner and read a plain-language report **before** you install or open anything.

- **Offline scanning:** files, apps and links you check never leave the phone. The scanning engine has no network code (CI checks this).
- **Genuine-app check:** warns when an APK or installed app uses a Malaysian bank, e-wallet or courier name but isn't the official app. Genuine keys are learned from apps you installed from Play Store or HONOR App Market. Installed-app reports show who installed the app.
- **PDF reports:** every APK, attachment and installed-app scan is saved as a PDF in Documents/LaM-SScanner, with Share and Open buttons on the report.
- **Updates from GitHub:** Settings → App updates → **Check for updates**. This is the only use of the internet permission. The new APK is checked against the release's `SHA256SUMS.txt`, and Android asks you to confirm.
- **APK & bundle scan** (.apk .xapk .apks .apkm): tampering (BadPack), manifest, code behaviour (dexlib2), native libraries, hidden payloads, signature (apksig), trackers and internet addresses (with hosts-file export).
- **Attachments:** disguised programs, dangerous files inside ZIPs, active PDFs.
- **Links:** real owner of the address, look-alike names, short links, Malaysian bank/courier/e-wallet impersonation. Nothing opens automatically.
- **Installed apps:** list (incl. system and icon-less apps), installer, signer, on-demand scan, review baseline.
- **Install button:** hidden for High risk, confirmation for Caution, file fingerprint re-checked; Android always asks you to confirm.

Scores use the calibrated v1.2 weights in `app/src/main/assets/rules/`. Low 0–24 · Caution 25–59 · High 60–100. "Scan incomplete" is shown separately and never raises the score by itself.

## Project layout

| Path | What |
|---|---|
| `engine/` | Pure Kotlin/JVM scanning engine (no Android code). All rules, parsers and scoring. ~160 unit tests. |
| `app/` | Android app (Jetpack Compose, Room). |
| `app/src/main/assets/rules/` | Rule weights and signal tables (JSON). |
| `docs/superpowers/specs/` | Architecture blueprint. |
| `docs/superpowers/plans/` | Milestone 1 build plan. |
| `docs/mockups/` | Agreed screen mockups. |
| `docs/device-test-checklist.md` | What to test on the phone. |
| `.github/workflows/build-apk.yml` | CI: offline guard → engine tests → APK build → permission guard → artifact. |

## Pushing changes with GitHub Desktop (first time)

1. Install **GitHub Desktop** (desktop.github.com) and sign in as `jyhklam`.
2. **File → Add local repository…** → choose `D:\jyhklam\Desktop\LaM-SScanner`.
   It is already a git repository (the `.git` folder is included), so it opens directly.
3. **Repository → Repository settings… → Remote** → set the URL to `https://github.com/jyhklam/LaM-SScanner.git` → Save.
4. Make sure the branch at the top says **main**, then click **Publish branch** (or **Push origin**). The `milestone-1` branch holds the same work and can be ignored.
5. On GitHub, open the repo → **Actions** → the `build-apk` run.

Later updates: when files change, GitHub Desktop shows them — write a short summary, click **Commit to main**, then **Push origin**.

## Updating the app

On the phone: **Settings → App updates → Check for updates → Download & update**, then confirm on Android's screen.

In-place updates need every version signed with the same permanent key. CI uses it when these four repository
secrets exist (GitHub → Settings → Secrets and variables → Actions): `LAMSS_KEYSTORE_BASE64` and `LAMSS_KEYSTORE_PASSWORD`
(optional: `LAMSS_KEY_ALIAS`, default `lamss`; `LAMSS_KEY_PASSWORD`, default the keystore password). Without them a build uses a temporary key and can't update an installed copy.

## Getting the APK onto the phone

1. In GitHub → **Actions** → the latest green `build-apk` run → **Artifacts** → download **LaM-SScanner-debug-apk** (a zip).
2. Unzip it to get `LaM-SScanner-debug.apk`, copy it to the phone (or open the run page on the phone).
3. Install it (allow "Install unknown apps" for your file manager once). It is debug-signed until a release key is set up.

If a CI step fails, open the failed step, copy the red error text and paste it into the Claude conversation.
