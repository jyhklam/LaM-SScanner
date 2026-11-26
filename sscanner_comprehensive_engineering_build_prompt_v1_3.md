# Comprehensive Engineering Prompt — SScanner (On-Device Android Security Scanner, v1.3)

> **How to use this prompt:** Copy the full prompt into your development workflow. v1.3 keeps the v1.2 detection weights, moves offline link inspection and the manual installed-app inventory into Milestone 1, and expands change alerts and phone security checks in Milestone 2. The confirmation gate still requires an architecture proposal and your approval before implementation.

## ROLE & MISSION

Act as a **Principal Android Security Engineer and Kotlin Systems Architect**. Design and build **SScanner**, a personal Android security scanner that runs on a non-rooted phone. Keep the core APK offline and produce a build through **GitHub Actions**.

The app must protect a non-rooted Android device by:

1. Performing deep **static security analysis** on standalone `.apk`, `.xapk`, `.apks`, and `.zip` files *before* sideloading—specifically catching file-reading/exfiltration code, banking trojans, AI-assisted live RATs, session-based & auto-clicking `PackageInstaller` droppers, NFC relay ("ghost tapping") malware, defense-blinding fake VPNs, Wireless Debugging/ADB hijacks, silent background hardware/sensor spying, silent SMS/call manipulation, staged droppers (Anatsa/TeaBot), trojanized third-party SDKs (SpinOk/Necro), repackaged mods (GravityRAT), silent FCM C2 utilities (MobSTSPY/Fake Billers), first-run pop-up traps, and ZIP/manifest tampering.

2. Monitor accessible, user-configured **WhatsApp, WhatsApp Business, Telegram, and Download folders** in Milestone 2. Scan new files, quarantine eligible high-risk attachments, and explain monitoring coverage.

3. Review and scan **already-installed apps** in Milestone 1. In Milestone 2, compare package and sensitive access snapshots to show new installs, updates, and verifiable access changes. Help the user check permissions and phone security settings.
4. Inspect links shared from messaging apps, browsers, or email, and links the user pastes. Show the destination and explain findings before any handoff. Preserve the offline default across all core scanning features.

## NON-NEGOTIABLE ARCHITECTURAL GUARDRAILS

1. **Offline core:** Omit `android.permission.INTERNET` from the core APK manifest. Keep APKs, attachments, package inventories, and shared message text on-device. Place optional online link actions in a separately installed companion or separate network-capable build in Milestone 3. Show what an online action contacts and require per-link consent.

2. **Non-Root Only:** Rely strictly on standard Android user-space APIs (`PackageManager`, `ZipFile`, `FileObserver`, Storage Access Framework, `MANAGE_EXTERNAL_STORAGE`, `QUERY_ALL_PACKAGES`). Never assume root or Shizuku.

3. **OOM-Safe Streaming Architecture:** Never extract untrusted APKs/ZIPs to disk and never load entire multi-DEX APKs into memory at once. Stream ZIP entries lazily, iterate DEX classes via streaming readers, and scan native `lib/*.so` binaries in fixed **64 KB byte buffers**.

4. **Android 15+ Background Compliance:** Implement the real-time folder watcher inside a `specialUse` Foreground Service (`FOREGROUND_SERVICE_SPECIAL_USE`) using event-driven `FileObserver` (`CLOSE_WRITE`). Handle Android 14/15 permission and foreground service restrictions cleanly without crashing on boot.

5. **Anti-Analysis Resilience (BadPack Defense):** Check raw ZIP Local File Header (`0x04034b50`) versus Central Directory File Header (`0x02014b50`). Confirmed compression or size contradictions, duplicate records, and verified corrupt manifest structures retain `CRIT_BADPACK_TAMPER` (+65). Show **Scan incomplete** when access, unsupported formats, or a parser limitation prevents a check from completing. Preserve independently verified findings.

6. **Lean & Modular Codebase:** Use Kotlin, Jetpack Compose (Material 3), Coroutines/Flow, Room, and MVVM + Repository architecture. Keep analytics out of the app. Use the Sharesheet and paste entry points for link review. Do not request SMS, Notification Listener, or Accessibility capabilities solely to capture links from other apps.

## REQUIRED TECH STACK & LIBRARIES

* **Language / Build:** Kotlin, Gradle Kotlin DSL (`build.gradle.kts`), targeting Android 15 (API 35) with `minSdk = 26`.

* **UI:** Jetpack Compose (Material 3) with clean dark/light theme support.

* **Signature Verification:** Google's `com.android.tools.build:apksig` for v1/v2/v3/v4 scheme checks, debug-key detection, and SHA-256 signer fingerprints.

* **DEX Bytecode Scanner:** `org.smali:dexlib2` (preferred for pure-JVM/Kotlin reliability in CI builds).

* **Binary Manifest & Raw ZIP Header Parser:** Lightweight pure-Kotlin/Java AXML binary parser reading `AndroidManifest.xml` directly from `ZipFile`, paired with a raw ZIP header inspector for BadPack detection.

* **Persistence:** Room (SQLite) for scan history, quarantine vault records, and installed-app baseline snapshots.

* **CI/CD:** Provide `.github/workflows/build-apk.yml` to compile, test static analysis, score/coverage handling, offline link parsing and package baselines, and upload the APK as an artifact. Verify the merged core manifest omits `INTERNET`.

## PHASED FUNCTIONAL REQUIREMENTS (v1.3)

### Milestone 1 — Offline Static Scanner, Installed Apps & Link Check (MVP)

Build and verify these features first:

1. **Entry Triggers:**

   * File Picker (SAF) + Android Share-to-Scan (`ACTION_SEND` / `ACTION_VIEW`) supporting `.apk`, `.xapk`, `.apks`, `.pdf`, `.zip`, `.vbs`, and generic documents.

2. **Intake, Integrity & Anti-Tamper Layer:**

   * Compute SHA-256 hash of the target file.

   * **BadPack ZIP Tamper Check:** Compare ZIP Local File Headers vs. Central Directory File Headers for compression method or size mismatches; flag confirmed structural tampering as `CRIT_BADPACK_TAMPER` (+65), and record parser failures with uncertain causes as **Scan incomplete**.

   * **Hidden Asset, Child APK & Non-DEX Bundle Check:** Scan `assets/` and `res/raw/` (including nested/Unicode-obfuscated paths) for hidden `.apk`/`.dex` magic bytes or high-entropy blobs (>7.5 Shannon entropy), and note React Native/Hermes bundles (`assets/index.android.bundle`) when paired with sensitive capabilities like NFC HCE.

   * Verify available signing evidence with `apksig`, flag v1-only or debug keys, display signer SHA-256 fingerprints, and scan readable split APKs. For comparisons, handle verified signing rotation and multi-signer sets. Flag an unexplained mismatch against a trusted baseline appropriate to the release channel. Show **No trusted baseline** when applicable.

3. **Manifest & Attack Surface Parser:**

   * Flag dangerous file permissions (`MANAGE_EXTERNAL_STORAGE`, `READ_EXTERNAL_STORAGE`, `READ_MEDIA_*`) and high-privilege permissions (`BIND_ACCESSIBILITY_SERVICE`, `SYSTEM_ALERT_WINDOW`, `BIND_NOTIFICATION_LISTENER_SERVICE`, `REQUEST_INSTALL_PACKAGES`, `BIND_DEVICE_ADMIN`, `BIND_VPN_SERVICE`, `QUERY_ALL_PACKAGES`, `NFC` + `HostApduService` payment AID groups).

   * Flag `debuggable="true"`, `allowBackup="true"`, `usesCleartextTraffic="true"`, unprotected `exported="true"` components, and missing launcher icons.

   * Detect background persistence triggers: `BOOT_COMPLETED`, `LOCKED_BOOT_COMPLETED`, `USER_PRESENT`, `SMS_RECEIVED`, `FirebaseMessagingService`, `WAKE_LOCK`, `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`, and `SyncAdapter` / `AccountManager` persistence.

4. **DEX Bytecode, SDK Isolation & v1.2 Behavioral Scanner (`dexlib2`):**

   * Classify every DEX class as **First-Party** (matching root package) or **Third-Party SDK**.

   * **Session & Auto-Click Dropper Detection (v1.2):** Detect `REQUEST_INSTALL_PACKAGES` (or `PackageInstaller.createSession`/`openWrite`/`commit`) + `AccessibilityService` (`CRIT_AUTO_INSTALL_DROP`, +90), and `PackageInstaller.createSession`/`commit` + `INTERNET`/`DownloadManager` (`HIGH_SESSION_DROPPER`, +55), plus `ACTION_INSTALL_PACKAGE` (`application/vnd.android.package-archive`).

   * **NFC Relay / "Ghost Tapping" (v1.2):** Detect `NFC` + `HostApduService` (`processCommandApdu`) or `IsoDep` paired with `WebSocket` or raw `Socket` calls (`CRIT_NFC_RELAY`, +85).

   * **Defense-Blinding Fake VPN (v1.2):** Detect `VpnService.Builder` in non-VPN apps targeting `com.android.vending` or paired with `REQUEST_INSTALL_PACKAGES` (`CRIT_FAKE_VPN_BLIND`, +70), plus standalone unexpected `BIND_VPN_SERVICE` (`MED_VPN_SERVICE_UNEXP`, +30).

   * **Wireless Debugging & Local ADB Hijack (v1.2):** Detect `APPLICATION_DEVELOPMENT_SETTINGS` / Wireless Debugging intents paired with loopback `127.0.0.1` sockets or `Runtime.exec` (`CRIT_ADB_WIRELESS_HIJACK`, +80).

   * **AI-Assisted Live RAT & Banking Trojan Signatures:** Detect `MediaProjection` + `AccessibilityService` (`getRootInActiveWindow`/`dispatchGesture`/`performGlobalAction`) (`CRIT_RAT_COMBO`, +90), `AccessibilityService` + `SYSTEM_ALERT_WINDOW` + `INTERNET` (`CRIT_BANK_OVERLAY`, +85), and `DeviceAdminReceiver`.

   * **Background Hardware/Sensor Spying & SMS/Call Abuse (v1.2):** Detect `MediaRecorder`, `AudioRecord`, `Camera2`, or `ACCESS_BACKGROUND_LOCATION` invoked inside a `Service`/`WorkManager`/`BroadcastReceiver` (`HIGH_BG_SENSOR_SPY`, +55), and `SmsManager.sendTextMessage()` or `CallScreeningService` wired to `INTERNET` (`HIGH_SMS_CALL_ABUSE`, +50).

   * **SpinOk / Necro SDK Audit:** Inspect all `@JavascriptInterface` methods inside third-party SDKs for `File`, `Environment`, or `ClipboardManager` access (`CRIT_SDK_JS_BRIDGE`, +80). Flag `DexClassLoader`, `InMemoryDexClassLoader`, or invisible JS WebViews inside third-party ad/marketing SDKs (`CRIT_SDK_DYN_LOAD`, +75).

   * **Entry-Point & Mod Wrapper Audit:** Inspect `<application>` and launcher `<activity>` classes for foreign package namespaces (`HIGH_FOREIGN_STARTUP`, +40), startup `AlertDialog`/`WebView` + external URLs, and Settings intent redirects (`ACCESSIBILITY_SETTINGS`, `MANAGE_APP_ALL_FILES_ACCESS_PERMISSION`, `MANAGE_OVERLAY_PERMISSION`, `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`, `MANAGE_UNKNOWN_APP_SOURCES`, `APPLICATION_DEVELOPMENT_SETTINGS`).

   * **Silent FCM C2 & OTP Exfiltration (MobSTSPY / Fake Billers):** Flag `FirebaseMessagingService` paired with `READ_SMS`/`READ_CALL_LOG`/`ClipboardManager`/file upload (`HIGH_FCM_C2_COMBO`, +55), and `RECEIVE_SMS`/`READ_SMS` wired to outbound HTTP or non-official WebView domains (`HIGH_OTP_EXFIL`, +55).

   * **File I/O, Persistence & Evasion:** Cross-reference `FileInputStream`/`ContentResolver.query`/`ClipboardManager` with network sinks (`OkHttp`, `HttpURLConnection`, `Socket`); detect `WorkManager`, `JobScheduler`, `AlarmManager`, `START_STICKY`, dynamic `registerReceiver`, and self-hiding `setComponentEnabledSetting`.

5. **Native `.so` Chunked String Scanner:**

   * List all `lib/*/*.so` binaries and scan them in 64 KB chunks for URLs, raw IPs, `/system/bin/sh`, `su`, `adb`, and `getevent`.

6. **Non-APK Attachment & PDF Scanner:**

   * Magic-byte verification (`%PDF-`, `PK`, `MZ`, plaintext script detection) vs. file extension; flag double extensions (`.pdf.vbs`), trailing dots, and Unicode RTLO (`U+202E`) as `CRIT_DISGUISED_EXEC` (+95).

   * Zero-extraction `.zip` table peek flagging inner dangerous extensions (`.vbs`, `.vbe`, `.js`, `.jse`, `.ps1`, `.bat`, `.cmd`, `.exe`, `.msi`, `.scr`, `.lnk`, `.hta`, `.apk`, `.xapk`) as `CRIT_ZIP_DANGEROUS` (+65).

   * Scan valid PDFs for `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile` (`MED_PDF_ACTIVE`, +30).

7. **Network Endpoint Extractor & Firewall Export:**

   * Extract deduplicated domains, URLs, raw IPs, and suspicious webhooks (Telegram/Discord/Firebase) separated into **First-Party** vs. **Third-Party SDK** buckets.

   * Provide one-tap export/copy in standard `hosts` format (`0.0.0.0 domain.com`) for immediate firewall/DNS pre-blocking.

8. **Calibrated JSON Risk Scoring & Coverage (v1.3):**

   * Externalize all rules and weights in `assets/rules/` JSON files using the **v1.2 Calibrated Weights**:

     * **Critical (Instant High Risk):** Disguised Exec (+95), Cert Mismatch (+90), RAT Combo (+90), Auto-Click Dropper (+90), NFC Relay (+85), Banking Overlay Combo (+85), Third-Party SDK JS Bridge (+80), Wireless ADB Hijack (+80), Third-Party SDK Dynamic Loader (+75), Hidden Asset Dropper (+75), Fake VPN Blinding (+70), BadPack Tamper (+65), Dangerous Inner ZIP (+65).

     * **High-Risk Combos:** Session Dropper (+55), FCM C2 Combo (+55), OTP Exfil (+55), Background Sensor Spy (+55), SMS/Call Abuse (+50), Background Exfil (+50), Notification Listener Worm (+50), Self-Hiding Icon (+50), First-Party Dropper (+45), Startup Settings Redirect (+45), Webhook/Raw-IP C2 (+45), Foreign Startup Package (+40).

     * **Medium:** Active PDF (+30), Unexpected VPN Service (+30), All Files Access (+25), Install Unknown Apps (+25), Debug Build/Key (+25), Native Shell Strings (+25), Heavy Obfuscation (+20), Weak TLS (+20), Cleartext/Unprotected IPC (+15), v1-only Signing (+15).

     * **Low (Capped):** WorkManager Sync (+5), allowBackup (+5), Third-Party Trackers (+3 each, max +15), INTERNET (+2).

   * **Implement Double-Counting Suppression:** When a multi-signal Combo Rule fires, suppress redundant base points from its constituent signals. Clamp total score to **0–100**.

   * Preserve the existing ranges. Show **Low risk (0–24)**, **Caution (25–59)**, and **High risk (60–100)**. Use **No suspicious indicators found** when applicable checks completed without findings. Show **Scan incomplete** separately from the risk tier when checks were unavailable or skipped. Explain the evidence, its significance, and the next action. An incomplete scan alone never qualifies an attachment for quarantine. A single +50 or +55 rule stays in Caution unless the total reaches 60.

9. **Manual Installed Apps Inventory:**

   * Enumerate packages visible to the current user or profile, including system packages and apps without launcher icons. Show name, package ID, version, install date, last update, signer when readable, and Android-reported installer or **Installer unknown**. Let the user sort and review the initial inventory and save a local baseline. Treat missing icons or unknown installers as context.
   * Support on-demand scanning of readable base APKs and splits. Where coverage is limited, show which component could not be inspected and why.

10. **Check Link Before Opening (Offline):**

   * Accept shared plain text and user-pasted URLs. Offer selection if several links are present. Keep the initial check offline and explicit. Do not assume interception of clicks or visibility into message sender identity.
   * Parse the actual host and highlight the registrable domain with a bundled Public Suffix List. Show Unicode/ASCII forms where relevant. Surface deceptive hostnames, embedded credentials, plain HTTP, raw IPs, visible APK downloads, malformed inputs, and unsupported schemes as applicable. Match curated official hosts exactly or with explicitly approved subdomains.
   * Report **Destination unknown** for unresolved short links, **Suspicious link** with reasons, or **No suspicious indicators found (offline)**. Offer **Open official app** or a separately verified official site for covered banking, courier, payment or sign-in brands. Only allow explicit browser handoff for HTTP(S). Do not auto-open, prefetch, execute custom schemes, or retain full pasted messages or token-bearing URL components by default.

### Milestone 2 — Folder Quarantine, Package Alerts & Phone Security Checkup

1. **Folder Watcher Foreground Service:**

   * Monitor `/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents/`, `/Android/media/com.whatsapp.w4b/...`, and `/Download/` via `FileObserver` (`CLOSE_WRITE`).

   * Watch explicitly enabled, verified accessible folders. Scan observed files once written, and quarantine eligible attachments with independently verified findings scoring **60 or more**. Move the file to the private vault, log the outcome in Room, and explain any failures. Show whether monitoring is active and which folders are accessible.

   * Include a **Quarantine Vault** screen to inspect, restore, or permanently delete quarantined files.

2. **New Install, Update and Access Change Alerts:**

   * Compare Room baselines using package ID, version, signer or verified lineage, installer information, core scan findings, and verifiable sensitive access. Use `ACTION_PACKAGE_ADDED` and `ACTION_PACKAGE_REPLACED` when delivered. Reconcile on launch and during supported background work to catch missed events. Deduplicate alerts and show what changed and when SScanner observed it.
   * Include findings for new dynamic loaders, installation capabilities, Accessibility or Notification Listener components, payment HCE, and unexplained signer changes in the update review. Surface **Declared by app**, **Enabled on device**, or **Check in Settings** as supported. Manifest services indicate capability. Android limits access to a live list of other apps' running services.

3. **Special Access Watchdog and Security Checkup:**

   * Report enabled Accessibility Services and other states supported by public APIs. Provide Settings shortcuts or directions for Notification Access, Device Admin, overlays, unknown app installs, all-files access, NFC payment defaults, and VPN where direct evidence is unavailable. Link to Android's Privacy Dashboard for recent camera, microphone, and location activity.
   * Add checkup items for Android patches, Google Play system updates, Play Protect, screen lock, Theft Protection, user-installed CA certificates, and USB/Wireless Debugging. Use **Check in Settings** when a state cannot be verified.
   * Validate monitoring and permission coverage on HONOR Magic V3 / MagicOS 10 if available, including background interruptions, missed events, folder access, and manual-scan recovery.

### Milestone 3 — QR and Optional Online Link Inspection, Trackers & Sanitization

1. **Expanded Offline Tracker Database:** Enrich `assets/rules/` with comprehensive Exodus-style tracker signatures.

2. **Safe PDF-to-Image Viewer & Outbound EXIF Stripper:** Sandboxed `PdfRenderer` viewer for risky PDFs + photo/PDF metadata stripper.

3. **Local QR and Opt-In Online Link Checks:** Decode camera QR payloads locally. Route web links to Check Link Before Opening and display other payloads as text. In a separate network-capable companion or build, offer explicitly triggered redirect resolution and threat reputation checks. Explain the information shared and the risk of contacting shorteners. Recommend skipping online actions for password-reset, sign-in, and private one-time links. Use bounded HTTP(S) requests, reject local/private-network targets at every hop, and avoid cookies, rendering, automatic downloads, or browser handoff. Present the observed redirect chain, report **Destination unknown** on incomplete resolution, and use **Known threat reported**, **No known threat found**, or **Reputation unavailable** for current reputation checks. Apply the provider's privacy and usage terms.

## ACCEPTANCE CHECKS

* Verify shared text with multiple URLs, lookalike Unicode names, public suffix boundaries, misleading official-brand subdomains, embedded credentials, shortened links, unsupported schemes, and a private one-time link. Confirm offline mode makes no requests, retained history contains no full query strings, and nothing opens automatically.
* Verify an installed package without a launcher icon, an unavailable installer, verified signer rotation, an unreadable APK split, periodic inventory reconciliation after a missed event, and a newly enabled Accessibility Service. Confirm context and coverage are reported without overstating what Android exposes.
* Verify that a +55 finding stays in **Caution** and incomplete coverage alone does not trigger quarantine. Verify a confirmed high-risk finding remains visible even with incomplete coverage and can trigger quarantine for an eligible watched attachment.

## MANDATORY CONFIRMATION GATE (DO NOT SKIP)

**STOP before writing any Kotlin source code or Gradle files.**

Your **first response** must ONLY deliver the following architectural blueprint for my review:

1. **Proposed Project Directory Structure** (packages, modules, `assets/rules/` layout, and GitHub Actions workflow path).

2. **Exact Gradle Dependency Table** (pinned versions verified in Google Maven or Maven Central as applicable, compatible with Kotlin and Android API 35).

3. **v1.3 Risk Scoring JSON Schema Sample** (retain v1.2 weights and combo suppression, demonstrate scan coverage as a separate field, and describe independent link verdicts).

4. **UI Navigation Map** (Scan with File and Link entry points, Installed with baseline review, Watchdog with the security checkup, Quarantine, and Report Detail; identify milestone availability).

5. **Edge-Case & Permission Checklist** (BadPack resilience, Android 15 foreground-service and storage onboarding behavior, bounded parsing, package visibility, safe URL handling, and the internet-free core manifest).

End your first response by asking: **"Do you approve this architecture to begin generating Milestone 1 (MVP)?"** Wait for my explicit confirmation before writing implementation code.
