# LaM-SScanner — notes for Claude Code

Offline, non-root Android security scanner for the owner's HONOR Magic V3 (MagicOS). Owner: Jenny (jyhklam).
Spec v1.3: `sscanner_on_device_android_security_scanner_specification_v1_3.md` and
`sscanner_comprehensive_engineering_build_prompt_v1_3.md` (repo root). Approved design: `docs/superpowers/specs/`
(blueprint) and `docs/superpowers/plans/` (Milestone 1 plan). Agreed screen mockups: `docs/mockups/`.

## Status (Dec 2026)
- Milestone 1 is built. Engine: 174 JUnit tests pass in CI. App compiles in CI.
- Open item: `app/.../ui/settings/SettingsScreen.kt` failed to compile at line 54 after a hand paste
  (a string was broken). Restore it so the About section shows `Version <versionName>`.
- Next: owner tests on the phone with `docs/device-test-checklist.md`, then Milestone 2 (folder watcher, quarantine,
  change alerts, security checkup).

## Layout
- `engine/`: pure Kotlin/JVM library. All parsing, rules, scoring and link checks. No `android.*`, no networking
  (CI `scripts/check-engine-imports.sh`). Java 8 API only (`-Xjdk-release=1.8`), because minSdk is 26.
  `engine/.../adapters/` wraps apksig and smali-dexlib2.
- `app/`: Compose + Room shell. Manual DI in `AppContainer.kt`, no ViewModels.
- `app/src/main/assets/rules/`: rule weights (v1.2, exact table in the plan) and signal tables (JSON).

## Hard rules
- The app must never get the INTERNET permission. CI checks the built APK (`scripts/check-apk-permissions.sh`).
  Allowed permissions: QUERY_ALL_PACKAGES, REQUEST_INSTALL_PACKAGES.
- Never write untrusted bytes to disk. Use bounded reads only (64 KB chunks for .so files, caps in Scanner.kt).
- "Scan incomplete" is a separate status and never raises the score by itself. Never say "safe".
- User-facing name: **LaM-SScanner**. Kotlin identifiers use `LaMSScanner`.
- Report style: Option A (plain language) with badges like "Critical · +85". Link results use severity words only.
- Install button: hidden on High risk or when the manifest/archive couldn't be read; confirmation step on Caution
  or an incomplete scan; the hash is re-checked while copying into the installer.

## Build, version, release
- CI: `.github/workflows/build-apk.yml` runs guards → engine-test → build-apk.
- Every successful build on `main` becomes the next version (v1.01, v1.02, … from git tags), with its own GitHub
  Release containing `LaM-SScanner-vX.YY.apk`. Gradle reads `-PappVersionCode` / `-PappVersionName`.
- Write tests first for engine changes (`./gradlew :engine:test`).

## Working with the owner
- She is not a developer. Explain in plain language, step by step, and keep replies short.
- She works on the GitHub website (not GitHub Desktop). Prefer opening PRs she can merge with one click.
