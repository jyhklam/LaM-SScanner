# LaM-SScanner — notes for Claude Code

Offline-scanning, non-root Android security scanner for the owner's HONOR Magic V3 (MagicOS). Owner: Jenny (jyhklam).
Spec v1.3: `sscanner_on_device_android_security_scanner_specification_v1_3.md` and
`sscanner_comprehensive_engineering_build_prompt_v1_3.md` (repo root). Approved design: `docs/superpowers/specs/`
(blueprint) and `docs/superpowers/plans/` (Milestone 1 plan). Agreed screen mockups: `docs/mockups/`.

## Status (Dec 2026) — current version v1.19 (rules 1.4)
- History: `CHANGELOG.md`. Rule list with points: `docs/rules.md`. Latest design record:
  `docs/superpowers/specs/2026-12-29-v109-v119-design.md`.
- Milestone 1 is built. Engine: 301 JUnit tests. App: 19 unit tests (both run in CI; the app module can't build in a
  Claude container because Google Maven is blocked).
- Genuine-app check (v1.06) and PDF reports (v1.07), spec/plan `2026-12-23-genuine-app-pdf`. Brand list:
  `engine/src/main/resources/identity/`. Learned genuine keys: Room table `official_refs`.
- v1.08 (rules 1.3): false-alarm fixes, a re-packed-app check (`identity/SharedKeyCheck.kt`), `SafetyNetTest`
  (malware samples must stay High), release builds (`scripts/check-apk-not-debuggable.sh`).
- v1.09: root commands as whole words; `ReportDocument.storeNote` for store-installed apps.
- v1.10: Phone checkup (`app/.../data/repo/Checkup.kt`, `platform/SpecialAccess.kt`, `ui/installed/CheckupScreen.kt`).
  Room DB v4 (`MIGRATION_3_4`, `baseline.permissions`). Migrations are explicit and never destructive.
- v1.11 (rules 1.4):
  - known-malware fingerprints (`rules/KnownMalware.kt`);
  - apps hidden inside apps;
  - `identity/FakeSiteCheck.kt` (brand word + lure, official domains skipped);
  - packers;
  - new signing key;
  - framework code.
- v1.13–v1.17: known-malware list pipeline (`scripts/fetch-known-malware.sh`, secret `ABUSECH_AUTH_KEY`).
  - Each build on main adds MalwareBazaar's last 48 hours to the previous release's `known-malware-sha256.txt`.
  - The full history only comes from a manual run with `full_malware_list`. It is rate-limited and hasn't succeeded
    yet.
- v1.18: Actions artifacts are kept for 1 day. v1.19: documentation brought up to date with the build.
- In-app updates (Settings → App updates) have worked since v1.04: GitHub Releases, SHA-256 check, permanent key. The
  repository is Public so the app can read its Releases.
- Next: owner tests with `docs/device-test-checklist.md`, then Milestone 2 (folder watcher, quarantine, change alerts).

## Layout
- `engine/`: pure Kotlin/JVM library. All parsing, rules, scoring and link checks. No `android.*`, no networking
  (CI `scripts/check-engine-imports.sh`). Java 8 API only (`-Xjdk-release=1.8`), because minSdk is 26.
  `engine/.../adapters/` wraps apksig and smali-dexlib2.
- `app/`: Compose + Room shell. Manual DI in `AppContainer.kt`, no ViewModels.
- `app/src/main/assets/rules/`: rule weights (`weights_v1_2.json`, `weightsVersion` 1.4, `EngineInfo.WEIGHTS_VERSION`;
  table in `docs/rules.md`) and signal tables (JSON). Known-malware list: `app/src/main/assets/known/` (generated, git-ignored).

## Hard rules
- Scanning stays offline: nothing scanned (files, apps, links) is ever sent anywhere, and the engine has no network
  code (`scripts/check-engine-imports.sh`). INTERNET is allowed only for the owner-approved updater
  (`app/.../platform/AppUpdater.kt`, checks only when the user taps). CI checks the APK's permissions
  (`scripts/check-apk-permissions.sh`). Allowed: INTERNET, QUERY_ALL_PACKAGES, REQUEST_INSTALL_PACKAGES.
  Never add any other network use without the owner's approval.
- Never write untrusted bytes to disk. Use bounded reads only (64 KB chunks for .so files, caps in Scanner.kt).
- "Scan incomplete" is a separate status and never raises the score by itself. Never say "safe".
- User-facing name: **LaM-SScanner**. Kotlin identifiers use `LaMSScanner`.
- Report style: Option A (plain language) with badges like "Critical · +85". Link results use severity words only.
- Install button: hidden on High risk or when the manifest/archive couldn't be read; confirmation step on Caution
  or an incomplete scan; the hash is re-checked while copying into the installer.

## Build, version, release
- CI: `.github/workflows/build-apk.yml` runs guards → engine-test → build-apk.
- Every successful build on `main` becomes the next version (v1.01, v1.02, … from git tags), with its own GitHub
  Release containing `LaM-SScanner-vX.YY.apk`, `SHA256SUMS.txt` and `known-malware-sha256.txt`. Gradle reads
  `-PappVersionCode` / `-PappVersionName`. Release notes also state the known-malware list count or "not included".
- When a change alters features, also update `README.md`, `CHANGELOG.md` (next version number) and `docs/rules.md`.
- Signing: one permanent key from repo secrets `LAMSS_KEYSTORE_BASE64` + `LAMSS_KEYSTORE_PASSWORD` (alias `lamss`).
  Release notes say "Signing key: permanent"; "temporary" means the secrets are missing and updates in place will fail.
  Never commit key material. The owner holds the only backup of the key.
- Write tests first for engine changes (`./gradlew :engine:test`).

## Working with the owner
- She is not a developer. Explain in plain language, step by step, and keep replies short.
- She works on the GitHub website (not GitHub Desktop). Open a PR from a `claude/*` branch for each change she asks for.
  `.github/workflows/auto-merge.yml` merges it by itself once build-apk passes, then starts the release build on main.
  A failing check means no merge: fix it on the same branch. PRs from other branches still need her manual merge.
