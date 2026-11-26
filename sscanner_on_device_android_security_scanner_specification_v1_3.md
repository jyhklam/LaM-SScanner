# SScanner — On-Device Android Security Scanner Specification (v1.3)

> **Version 1.3 Changelog**
> * Moved offline **Check Link Before Opening** and manual installed-app inventory into Milestone 1.
> * Expanded Milestone 2 alerts for new packages, app updates, and verifiable changes to sensitive access. Added a phone security checkup with Android Settings shortcuts.
> * Clarified the difference between a link destination, its reputation, and the identity of its sender. Kept online redirect and reputation checks opt-in in Milestone 3.
> * Replaced **SAFE** with evidence-based wording and added a separate **Scan incomplete** status. Retained the existing numeric APK and attachment scoring thresholds.

> **Version 1.2 Changelog:**
> * Adopted **SScanner** as the project working name.
> * Added **NFC Relay / "Ghost Tapping"** detection (`HostApduService`, payment AID groups, `IsoDep` + WebSocket/Socket) to **Milestone 1**.
> * Added **Session-Based Dropper & Restricted-Settings Bypass** detection (`PackageInstaller.createSession`/`commit`, `REQUEST_INSTALL_PACKAGES` + `AccessibilityService` auto-clicker, `ACTION_INSTALL_PACKAGE`) to **Milestone 1**.
> * Added **Defense-Blinding Fake Local VPN** detection (`BIND_VPN_SERVICE` / `VpnService.Builder` in non-VPN apps) to **Milestone 1**.
> * Added **Wireless Debugging / Local ADB Persistence** detection (`APPLICATION_DEVELOPMENT_SETTINGS` + loopback `127.0.0.1` socket / `Runtime.exec`) to **Milestone 1**.
> * Added **AI-Assisted Live RAT Control**, **Silent Background Hardware/Sensor Spying** (`MediaRecorder`, `AudioRecord`, `Camera2`, `ACCESS_BACKGROUND_LOCATION`), and **Silent SMS / Call Manipulation** (`SmsManager.sendTextMessage`, `CallScreeningService`) rules to **Milestone 1**.
> * Added **Post-Install Dropper & Package-Added Monitoring** (`ACTION_PACKAGE_ADDED`) to **Milestone 2** alongside the Update-Drift Monitor.
> * Updated the **Calibrated Weighted Risk Scoring Matrix (v1.2)** with all new rule IDs and point weights.

---

## 1. Executive Summary & Core Design Principles

SScanner is a non-root Android security scanner built in Kotlin for personal sideloading. It scans APKs and suspicious attachments locally, previews links before they open, and helps the user review installed apps and sensitive settings. The scan report explains the evidence behind each result, which checks completed, and what the user can do next.

### Non-Negotiable Architectural Guardrails
* **Offline default:** The core APK omits `android.permission.INTERNET`. APKs, attachments, installed-app inventories, and pasted messages stay on-device. Milestone 3 online link features belong in an opt-in companion or separate build with a clear data disclosure and a per-link confirmation.
* **Non-Root Compatibility:** Every feature operates within standard Android user-space APIs (`PackageManager`, `FileObserver`, Storage Access Framework, and `MANAGE_EXTERNAL_STORAGE` for personal sideloaded builds).
* **Memory-Safe Streaming:** Never unpack or load entire APKs, split bundles, or multi-DEX archives into RAM. Stream ZIP entries lazily and read native `.so` binaries in fixed 64 KB byte buffers to prevent `OutOfMemoryError` crashes on 100 MB+ apps.
* **Android 15+ Background Compliance:** Use event-driven `FileObserver` monitoring inside a `specialUse` Foreground Service with a quiet persistent notification, avoiding restricted `BOOT_COMPLETED` foreground service launches.
* **Scan coverage and tampering:** Confirmed structural anomalies such as contradictory ZIP headers or malformed manifests retain the existing tampering rule. Record unsupported formats, lost read access, or parsing that could not complete as **Scan incomplete** and preserve any findings already verified.

---

## 2. Entry Triggers & Input Sources

SScanner accepts targets from five local entry points:

1. **Share-to-Scan Receiver (`ACTION_SEND` / `ACTION_VIEW`):** Registered in Android's Share sheet so the user can share any `.apk`, `.xapk`, `.apks`, `.pdf`, `.zip`, or document directly from a browser, file manager, or chat app before opening or installing it.
2. **Manual File & Folder Picker:** Standard Storage Access Framework (SAF) picker for ad-hoc scanning of individual files or directories.
3. **Real-Time Folder Watcher (Foreground Service):** Monitors incoming chat and browser download folders using `FileObserver` (`CLOSE_WRITE` event):
   * `/storage/emulated/0/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents/`
   * `/storage/emulated/0/Android/media/com.whatsapp.w4b/WhatsApp Business/Media/WhatsApp Business Documents/`
   * `/storage/emulated/0/Download/`
   * Configurable Telegram / custom download directories.
4. **Installed App Inventory (Milestone 1) and Change Monitoring (Milestone 2):** List packages Android exposes to the current user or profile, including packages without a launcher icon. Read base and split APKs from the paths supplied by Android when accessible. Milestone 2 adds package lifecycle events plus inventory reconciliation.
5. **Check Link Before Opening (Milestone 1):** Accept shared text via Android's Sharesheet or user-pasted links or message text. Show a preview before any browser or app opens. Milestone 3 adds camera QR input and optional online checks.

---

## 3. Module 1: Safe Intake, Integrity & Anti-Tamper Layer

Before analyzing behavior, every file passes through an integrity and anti-evasion gate:

* **Split-APK & Bundle Streaming:** Natively opens `.apk`, `.xapk`, `.apks`, `.apkm`, and `.zip` archives read-only via `java.util.zip.ZipFile` without extracting untrusted files to disk. Secondary split APKs (which often hide extra `.dex` files or native `.so` libraries) are scanned alongside `base.apk`.
* **BadPack & Anti-Parser ZIP Tampering Check (Defeats Anatsa / TeaBot):**
  * Performs a raw byte pass comparing **ZIP Local File Headers (`0x04034b50`)** against **Central Directory File Headers (`0x02014b50`)** for mismatched compression methods, forged uncompressed sizes, duplicate entry names, or abnormal general-purpose bit flags.
  * Detects intentionally corrupted binary XML ("manifest bombs") or ZIP exceptions designed to crash static analyzers while Android's installer still runs the APK. Any structural anomaly triggers an automatic **High Risk (+65)** verdict.
* **Hidden Child APK, Encrypted Asset & Non-DEX Bundle Check:**
  * Inspects `assets/` and `res/raw/` (including deeply nested or Unicode-obfuscated subdirectories) for embedded secondary `.apk`/`.dex` files (via `PK` / `dex\n` magic bytes regardless of filename) or suspiciously high-entropy binary blobs (> 7.5 Shannon entropy) paired with dynamic class loaders.
  * Flags React Native / Hermes JS bundles (`assets/index.android.bundle`) when paired with high-risk manifest capabilities (such as NFC payment HCE), since attackers increasingly hide logic outside standard DEX bytecode.
* **Cryptographic Fingerprinting:** Computes local **SHA-256** checksums of the file for manual verification against official GitHub/developer releases.
* **APK Signature Scheme & Certificate Audit (`apksig`):**
  * Verifies APK Signature Schemes **v1, v2, v3, and v4**.
  * Flags outdated **v1-only** signatures (vulnerable to Janus/ZIP tampering).
  * For version comparisons, check verified signing lineage and multi-signer sets as applicable. Report an unexplained mismatch against the appropriate release-channel baseline. Report **No trusted baseline** when one is unavailable.
  * Flags APKs signed with known **Android Debug Keys**.
  * Extracts and displays the signer's **SHA-256 certificate fingerprint**, Issuer, Subject, and validity dates.
* **Version Diffing (Delta Scan):** Compares an incoming APK against a previously scanned copy or the currently installed version (if the package name matches). Immediately flags signing certificate mismatches, newly added dangerous permissions, or newly introduced remote domains/native libraries.

---

## 4. Module 2: Deep APK Static Analysis Engine

### 4.1 Manifest & Attack Surface Audit (`AndroidManifest.xml`)
* **File Access Permissions:** Flags `MANAGE_EXTERNAL_STORAGE`, `READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE`, `READ_MEDIA_IMAGES`, `READ_MEDIA_VIDEO`, and `READ_MEDIA_AUDIO`.
* **High-Privilege / Hidden Access Permissions:**
  * `BIND_ACCESSIBILITY_SERVICE` (screen reading & gesture injection).
  * `SYSTEM_ALERT_WINDOW` (screen overlays & phishing).
  * `BIND_NOTIFICATION_LISTENER_SERVICE` (OTP interception & auto-reply abuse).
  * `REQUEST_INSTALL_PACKAGES` (dropper behavior).
  * `BIND_DEVICE_ADMIN` (uninstall prevention / remote wipe).
  * `BIND_VPN_SERVICE` (local traffic interception / Play Protect blinding).
  * `QUERY_ALL_PACKAGES` (installed app & banking app profiling).
  * `NFC` + `<service>` with `BIND_NFC_SERVICE` / `HostApduService` (`android:category="payment"`).
* **Security Misconfigurations:**
  * `android:debuggable="true"` in non-debug releases.
  * `android:allowBackup="true"` (local data extraction risk).
  * `android:exported="true"` on Activities, Services, Broadcast Receivers, or Content Providers without `android:permission` guards.
  * Unprotected deep links and `usesCleartextTraffic="true"`.

### 4.2 First-Run Pop-up & Entry-Point Analysis
Specifically inspects the `<application>` class (`onCreate()`) and the launcher `<activity>` (`MAIN` + `LAUNCHER`) declared in the manifest:
* **Social-Engineered Settings Redirects:** Scans startup bytecode for intents funneling users directly into sensitive Android toggles:
  * `android.settings.ACCESSIBILITY_SETTINGS`
  * `android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION`
  * `android.settings.action.MANAGE_OVERLAY_PERMISSION`
  * `android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`
  * `android.settings.MANAGE_UNKNOWN_APP_SOURCES`
  * `android.settings.APPLICATION_DEVELOPMENT_SETTINGS` (Developer Options / Wireless Debugging lure).
* **Startup Pop-ups & Remote Droppers:** Flags `AlertDialog`, `WebView`, or `Toast` calls in startup classes paired with external URLs, Telegram/Discord invites, or `DownloadManager` + `ACTION_INSTALL_PACKAGE`.
* **Foreign Startup Package Injection (Defeats GravityRAT & Modded APKs):** Flags when the `<application>` or launcher `<activity>` belongs to a completely different package namespace than the app's declared `package` ID (e.g., `np.manager.*`, `com.mod.*`, or an injected wrapper class).

### 4.3 DEX Bytecode, SDK Isolation & Behavioral Detection (`dexlib2`)
Walks all `classes*.dex` files, tagging every class as **First-Party** (matching the app's root package) or **Third-Party SDK**, to detect dangerous APIs and **high-risk behavioral combinations**:

* **Session-Based Droppers & Secret-Install Mechanics (v1.2):**
  * Flags `PackageInstaller.createSession()`, `openWrite()`, and `Session.commit()`—the exact session-install pattern droppers use to install a stage-2 APK that bypasses Android 13–15 Restricted Settings.
  * Flags `ACTION_INSTALL_PACKAGE` (`application/vnd.android.package-archive`) and `MANAGE_UNKNOWN_APP_SOURCES` redirects paired with `INTERNET` / `DownloadManager`.
  * Flags the **Auto-Clicking Dropper Combo**: `REQUEST_INSTALL_PACKAGES` (or `PackageInstaller`) + `AccessibilityService` (`dispatchGesture` / `performAction`), used by trojans to silently approve and install secondary APKs behind a fake loading screen.
* **NFC Relay / "Ghost Tapping" Detection (v1.2 — Defeats WindRelay, NGate, RelayNFC):**
  * Flags `android.permission.NFC` combined with `HostApduService` (`processCommandApdu`), `IsoDep`, or `NfcAdapter` wired to `WebSocket` or raw TCP/TLS `Socket` calls—especially when registering a payment AID group (`aid-group` `category="payment"`).
* **Defense-Blinding Fake Local VPN (v1.2):**
  * Flags `VpnService.prepare()` / `VpnService.Builder` in non-VPN apps, especially when paired with `addAllowedApplication("com.android.vending")` or `addDisallowedApplication()` (used to drop Google Play Protect packets during sideloading) or combined with `REQUEST_INSTALL_PACKAGES`.
* **Wireless Debugging & Local ADB Persistence (v1.2 — Defeats RatHat-style Persistence):**
  * Flags redirects to `APPLICATION_DEVELOPMENT_SETTINGS` / Wireless Debugging combined with loopback (`127.0.0.1` / `localhost`) socket connections or `Runtime.getRuntime().exec()`.
* **AI-Assisted Live RAT Control & Banking Trojans (v1.2):**
  * Live screen & hierarchy streaming: `MediaProjection` + `AccessibilityService` (`getRootInActiveWindow`, `dispatchGesture`, `performGlobalAction`), optionally paired with `DeviceAdminReceiver` (anti-uninstall).
  * Overlay phishing: `SYSTEM_ALERT_WINDOW` + `WebView` / custom overlay views.
  * OTP theft: `RECEIVE_SMS` / `READ_SMS` / `BIND_NOTIFICATION_LISTENER_SERVICE`.
  * Keylogging: `AccessibilityService` listening to `TYPE_VIEW_TEXT_CHANGED` or `TYPE_WINDOW_STATE_CHANGED`.
* **Silent Background Hardware & Sensor Spying (v1.2):**
  * Flags `MediaRecorder`, `AudioRecord`, `CameraManager` (`Camera2`), or `ACCESS_BACKGROUND_LOCATION` invoked directly inside a `Service`, `WorkManager` worker, or `BroadcastReceiver` class without foreground UI context.
* **Silent SMS & Call Manipulation (v1.2):**
  * Flags `SmsManager.sendTextMessage()` / `sendMultipartTextMessage()` (premium SMS fraud / silent spreading) and `CallScreeningService` / `TelecomManager` call interception paired with `INTERNET`.
* **Third-Party SDK JS-Bridge & Hidden Loader Audit (Defeats SpinOk & Necro):**
  * Inspects every class invoking `WebView.addJavascriptInterface()` and scans all `@JavascriptInterface`-annotated methods for calls to `java.io.File`, `Environment`, `ClipboardManager`, or file upload routines—applying a critical multiplier when found inside a **third-party SDK package**.
  * Flags `DexClassLoader`, `InMemoryDexClassLoader`, or invisible/zero-dimension WebView JavaScript execution originating inside third-party ad or marketing SDK namespaces.
* **File-Reading & Exfiltration Chains:**
  * Direct I/O: `java.io.File`, `FileInputStream`, `FileReader`, `Environment.getExternalStorageDirectory()` paired with paths like `/DCIM`, `/Download`, `/Documents`, `/WhatsApp`.
  * Content Providers: `ContentResolver.query()` targeting `ContactsContract`, `CallLog`, `Telephony.Sms`, `MediaStore`, or `ClipboardManager`.
  * Exfiltration Sinks: Cross-references file/data-reading classes with `OkHttp`, `HttpURLConnection`, `Retrofit`, or `java.net.Socket`.
* **Silent FCM C2 & Capability-Mismatch Detection (Defeats MobSTSPY & Fake Billers):**
  * Flags `FirebaseMessagingService` paired with silent data harvesting (`READ_SMS`, `READ_CALL_LOG`, `ClipboardManager`, or file upload) inside simple utilities.
  * Flags `RECEIVE_SMS` / `READ_SMS` wired to outbound HTTP requests or WebView forms targeting non-official domains or raw IP addresses.
* **Dynamic Code Loading & Evasion:**
  * Droppers: `DexClassLoader`, `PathClassLoader`, `InMemoryDexClassLoader` combined with `INTERNET`.
  * Reflection: Heavy `Class.forName()` and `Method.invoke()` hiding API calls.
  * Obfuscation & Packers: High-entropy string pools, custom XOR/AES decryption loops near network calls, and known packer signatures (e.g., Jiagu, Bangcle, DexGuard, JSONPacker).

### 4.4 Native Binary (`lib/*.so`) Inspection
* Enumerates all native `.so` files across ABI folders (`arm64-v8a`, `armeabi-v7a`, etc.).
* Performs chunked (64 KB buffer) ASCII/UTF-8 string extraction to flag hardcoded URLs, raw IPs, shell commands (`/system/bin/sh`, `su`, `adb`, `getevent`), or suspicious file paths hidden outside DEX bytecode.

### 4.5 Background Execution & Persistence Auditor
Detects every mechanism that allows an app to run without user interaction:
* **Auto-Start & System Broadcasts:** `<receiver>` tags for `BOOT_COMPLETED`, `LOCKED_BOOT_COMPLETED`, `USER_PRESENT`, `PACKAGE_ADDED`, `SMS_RECEIVED`, plus dynamic `context.registerReceiver()` calls in DEX.
* **Periodic Schedulers & Sync Adapters:** `WorkManager` (`PeriodicWorkRequest`), `JobScheduler` (`JobService`), `AlarmManager` (`setRepeating`, `setExactAndAllowWhileIdle`, `SCHEDULE_EXACT_ALARM`), and `AccountManager` / `SyncAdapter` persistence loops.
* **Remote Silent Wake-Up:** `FirebaseMessagingService` (`com.google.firebase.MESSAGING_EVENT`) or third-party push receivers.
* **Persistent Services & Doze Bypass:** `START_STICKY` services, `FOREGROUND_SERVICE`, `WAKE_LOCK`, and `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`.
* **Hidden App Icons:** Flags manifests lacking a `LAUNCHER` activity, or DEX code calling `PackageManager.setComponentEnabledSetting()` with `COMPONENT_ENABLED_STATE_DISABLED` to hide its own icon after first launch.

---

## 5. Module 3: Privacy, Trackers, Network & Secrets Auditing

* **Offline Tracker & Ad SDK Fingerprinting:** Matches DEX package namespaces against a bundled local JSON ruleset (modeled on Exodus Privacy signatures) to list all embedded ad networks, analytics SDKs, and device fingerprinters.
* **First-Party vs. Third-Party Separation:** Tags every finding (permission usage, URL, JS bridge, dynamic loader, tracker) as originating from the app's **first-party package** or a **third-party SDK**, reducing false positives during manual review.
* **Hardcoded Secrets & Weak Hygiene:**
  * Scans DEX strings and `res/values/strings.xml` for leaked API keys, OAuth secrets, private keys, exposed `.firebaseio.com` URLs, and Telegram/Discord bot webhook endpoints.
  * Flags custom `X509TrustManager` / `HostnameVerifier` implementations that blindly trust all SSL certificates (MITM vulnerability).
  * Flags risky `WebView` configurations (`setJavaScriptEnabled(true)` paired with `addJavascriptInterface()` or `setAllowFileAccess(true)`).
  * Flags missing `FLAG_SECURE` on sensitive screens or PII logged via `android.util.Log`.
* **Domain & IP Extractor (Firewall Export):** Extracts a deduplicated list of all URLs, domains, and raw IP addresses found in the APK and exports them in standard **`hosts` format** (`0.0.0.0 tracker.example.com`) or plain-text IP lists for immediate pre-blocking in local firewalls (such as NetGuard) or DNS filters (such as NxFilter).

---

## 6. Module 4: Chat App Attachment Scanner & Auto-Quarantine

Protects against disguised executables and script payloads arriving via WhatsApp, WhatsApp Business, Telegram, or browser downloads.

### 6.1 Detection Rules for Non-APK Attachments
* **Magic-Byte (File Header) Verification:** Reads the first 16–32 bytes of every file and compares them against the claimed file extension:
  * PDF: `%PDF-` (`25 50 44 46 2D`)
  * ZIP / APK / Office OOXML: `PK` (`50 4B 03 04`)
  * Windows PE Executable (`.exe` / `.dll`): `MZ` (`4D 5A`)
  * Plaintext Scripts (`.vbs`, `.js`, `.ps1`, `.bat`): No binary document header; scanned for script indicators (`WScript.Shell`, `CreateObject`, `powershell`, `cmd.exe`, `curl`, `bitsadmin`, `eval(`).
* **Filename Spoofing & Unicode Tricks:**
  * Double extensions (e.g., `Invoice.pdf.vbs`, `Receipt.pdf.exe`).
  * Trailing dots or excessive whitespace padding (`Bill..vbs`, `Invoice.pdf        .vbs`).
  * Unicode Right-to-Left Override (`U+202E`) spoofing.
* **Zero-Extraction Archive & Disk-Image Peek:** Reads the central directory/file table of `.zip`, `.rar` (header), `.7z` (header), `.img`, and `.vhd` files without extracting them, flagging any inner file matching dangerous extensions: `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.bat`, `.cmd`, `.ps1`, `.exe`, `.msi`, `.scr`, `.pif`, `.lnk`, `.hta`, `.apk`, `.xapk`.
* **Active PDF Structure Scan:** Scans valid `%PDF-` files for risky active tags: `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, and `/EmbeddedFile`.

### 6.2 Auto-Quarantine Vault Workflow
When the enabled `FileObserver` detects an eligible high-risk attachment or dropped `.apk` in an accessible watched folder (on `CLOSE_WRITE`):
1. Immediately moves the file from shared storage (`WhatsApp Documents/` or `Download/`) into SScanner's private sandbox: `context.filesDir/quarantine/<uuid>.quarantine`.
2. Strips the original extension so neither Android nor a synced Windows PC can accidentally execute it.
3. Logs the original filename, original path, SHA-256 hash, timestamp, and triggered rule(s) in a local Room database.
4. Fires a **High-Importance Alert Notification** explaining what was quarantined and why.
5. Provides an in-app **Quarantine Manager** allowing the user to inspect details, permanently shred the file, or restore it to its original location if it was a false positive.

A chat message remains in WhatsApp after file quarantine. If WhatsApp downloads the attachment again, the watcher can rescan it when the new file appears in an accessible watched folder. The vault records whether the move succeeded.

---

## 7. Module 5 — Installed Apps, Change Alerts & Phone Security Checkup

### 7.1 Manual inventory and APK scan (Milestone 1)

* Enumerate packages through `PackageManager` with the planned `QUERY_ALL_PACKAGES` declaration, within the visibility of the current user or profile. Include system and user apps and apps without a launcher icon. Label system packages and missing icons as context. Either can be normal.
* Show app label, package ID, app version, first install and last update times, installer as reported by Android, and signer when readable. Use **Installer unknown** when Android provides no reliable source. Scan readable installed APKs and splits on demand with the same engine as shared APKs. Show **Scan incomplete** when a required component is inaccessible.
* Let the user review the initial inventory and sort by installation date. Save a local review baseline. The first snapshot reflects what is present when scanned. It does not establish who approved an earlier install.

### 7.2 Package and access changes (Milestone 2)

* Save local package and access snapshots in Room. Compare package ID, version, signer or verified signing lineage, installer information, and sensitive findings. Use `ACTION_PACKAGE_ADDED` and `ACTION_PACKAGE_REPLACED` where received. Reconcile the inventory on launch and during permitted background work to detect changes missed while monitoring was unavailable.
* Alert on newly observed packages, meaningful app changes, and newly enabled sensitive access that a supported API confirms. For each alert, show what changed and the time SScanner observed it. Deduplicate alerts for the same change. Preserve update-review rules for new dynamic loaders, package installation capabilities, Accessibility or Notification Listener components, payment HCE, and unexplained signing changes.
* Separate **Declared by app**, **Enabled on device**, and **Check in Settings** statuses. Inspect manifest-declared services and background capabilities through static analysis. Use supported APIs to verify enabled access, such as Accessibility Services. Link to system settings for checks that cannot be confirmed, including where applicable Notification Access, Device Admin, overlay, unknown app installs, all-files access, NFC payment defaults, and VPN. A non-root scan does not provide a complete live list of other apps' services, their private data, or system processes.

### 7.3 Phone security checkup (Milestone 2)

* Provide shortcuts or device-specific directions for Android security updates, Google Play system updates, Play Protect, screen lock, Theft Protection, and the Android Privacy Dashboard. Use **Check in Settings** where SScanner lacks a reliable API. Offer manual review of user-installed CA certificates and USB or wireless debugging where direct checks are unavailable.
* Test real-world coverage on HONOR Magic V3 / MagicOS 10 if available. Display monitoring status, last successful inventory check, and which configured folders are readable. Enable automatic quarantine only for explicitly watched folders whose access has been verified. The app should continue to offer manual review and scanning when background monitoring is unavailable.

---

## 8. Module 6 — Check Link Before Opening

### 8.1 Offline inspection (Milestone 1)

* Accept a link or message via **Share to SScanner** or a dedicated paste field. If a message contains several URLs, show each for selection before inspection. Work within what the originating app actually shares. SScanner does not receive all links or clicks inside other apps.
* Use a standards-aware parser to show the actual hostname and highlight the registrable domain using a bundled Public Suffix List. Display Unicode and ASCII forms when relevant. Treat malformed URLs, embedded credentials, lookalike domains, raw IP addresses, plain HTTP, and visible download paths as explainable signals. Only HTTP(S) links may receive an explicit **Open in browser** action. Never dispatch custom schemes or start downloads from the inspection screen.
* Compare domains against a small curated list of verified official organisations and optional user-saved trusted destinations. Use exact host or explicitly approved subdomain matches. A domain match identifies the destination compared with the list. It does not authenticate the sender, the message, or the page's content. For banking, courier, payment, or password requests, offer **Open official app** or a curated **Open official site** where verified, independent of the shared URL.
* Show **Destination unknown** for recognised shorteners or unresolved destinations, **Suspicious link** when specific indicators are present, and **No suspicious indicators found (offline)** when the checks complete without findings. State which checks ran. Never label a link safe from HTTPS, a familiar domain, or a clean local check alone. Avoid storing full shared messages, URL query strings, fragments, or private tokens by default.

### 8.2 Online checks and QR input (Milestone 3)

* Put optional **Resolve redirects** and **Check threat reputation** actions behind explicit consent in the separate network-capable build or companion. Explain that lookup can contact a reputation provider and that resolving a short link contacts the redirecting sites and can register a visit. Recommend skipping online lookup or resolution for password-reset, sign-in, and private one-time links.
* Resolve with bounded HTTP(S) requests, without rendering pages, sending cookies or credentials, or downloading files. Reject local/private-network targets and unsupported schemes at every hop. Report the observed chain and final domain, or **Destination unknown** when resolution is incomplete. The observed destination can vary when opened in a browser.
* Use a supported reputation provider in accordance with its terms. Show **Known threat reported** or **No known threat found** only when a current check completes, and **Reputation unavailable** on failure. Preserve offline findings. Never auto-open a link after an online check.
* Decode camera QR payloads locally and route HTTP(S) links to the same preview. Display Wi-Fi, payment, or custom-scheme payloads as text pending user review.

### 8.3 Additional tools (Milestone 3)

* Retain the expanded offline tracker database, isolated PDF-to-image viewer, outbound photo and PDF metadata stripping, and optional local script explanation. Render suspicious PDFs with `PdfRenderer` into non-interactive page images.

---

## 9. Calibrated Weighted Risk Scoring Engine (v1.3)

Keep the v1.2 weights and double-counting suppression for APKs and attachments. The score ranges from 0 to 100 and describes weighted evidence. Link findings use their own statuses.

> **Double-Counting Suppression Rule:** Whenever a multi-signal **Combo Rule** fires (e.g., `AccessibilityService` + `REQUEST_INSTALL_PACKAGES`), the engine awards the combo's full weight and suppresses the redundant individual base points from its constituent signals.

### 9.1 Critical / Hard-Block Triggers (Instant High Risk: +65 to +95)
| Rule ID | Trigger Signal / Behavioral Combo | Points | Target Threat |
| :--- | :--- | :---: | :--- |
| `CRIT_DISGUISED_EXEC` | Disguised executable/script claiming to be PDF/doc (magic-byte mismatch, double extension, or RTLO spoof) | **+95** | Fake-PDF `.vbs` / `.exe` |
| `CRIT_CERT_MISMATCH` | Signing certificate SHA-256 mismatch vs. installed app or known baseline | **+90** | Modded / Hijacked APK |
| `CRIT_RAT_COMBO` | `MediaProjection` + `AccessibilityService` (`getRootInActiveWindow` / `dispatchGesture` / `performGlobalAction`) | **+90** | AI-Assisted / Live RAT |
| `CRIT_AUTO_INSTALL_DROP` | `REQUEST_INSTALL_PACKAGES` (or `PackageInstaller.createSession`) + `AccessibilityService` | **+90** | Silent Auto-Click Dropper |
| `CRIT_NFC_RELAY` | `NFC` + `HostApduService` (or `IsoDep`) + `WebSocket` / raw `Socket` (non-banking/wallet app) | **+85** | WindRelay / NGate NFC Relay |
| `CRIT_BANK_OVERLAY` | `AccessibilityService` + `SYSTEM_ALERT_WINDOW` + `INTERNET` (or JS WebView) | **+85** | Anatsa / Banking Trojan |
| `CRIT_SDK_JS_BRIDGE` | Third-party SDK `@JavascriptInterface` accessing `File`, `Environment`, or `ClipboardManager` | **+80** | SpinOk-style SDK Trojan |
| `CRIT_ADB_WIRELESS_HIJACK` | `APPLICATION_DEVELOPMENT_SETTINGS` / Wireless Debugging redirect + loopback `127.0.0.1` socket or `Runtime.exec` | **+80** | RatHat / Local ADB Persistence |
| `CRIT_SDK_DYN_LOAD` | `DexClassLoader` / `InMemoryDexClassLoader` or hidden JS WebView inside third-party ad/marketing SDK | **+75** | Necro-style SDK Loader |
| `CRIT_HIDDEN_ASSET_DROP` | Embedded secondary `.apk`/`.dex` or high-entropy blob (>7.5) in `assets/` + dynamic loader or `REQUEST_INSTALL_PACKAGES` | **+75** | Staged Dropper |
| `CRIT_FAKE_VPN_BLIND` | `VpnService.Builder` in non-VPN app targeting `com.android.vending` or paired with `REQUEST_INSTALL_PACKAGES` | **+70** | Play Protect Blinding Dropper |
| `CRIT_BADPACK_TAMPER` | BadPack ZIP header mismatch (Local vs. Central Directory), malformed XML, or manifest bomb | **+65** | Anatsa Anti-Analysis |
| `CRIT_ZIP_DANGEROUS` | Archive (`.zip`/`.img`/`.vhd`) containing inner `.vbs`, `.exe`, `.ps1`, `.bat`, `.scr`, `.lnk`, or `.apk` | **+65** | Chat Archive Malware |

### 9.2 High-Risk Behavioral Combos (+40 to +55)
| Rule ID | Trigger Signal / Behavioral Combo | Points | Target Threat |
| :--- | :--- | :---: | :--- |
| `HIGH_SESSION_DROPPER` | `PackageInstaller.createSession` / `Session.commit` + `INTERNET` / `DownloadManager` (non-store app) | **+55** | Restricted-Settings Dropper |
| `HIGH_FCM_C2_COMBO` | `FirebaseMessagingService` + (`READ_SMS` / `READ_CALL_LOG` / `ClipboardManager` / File upload) in utility | **+55** | MobSTSPY Silent C2 |
| `HIGH_OTP_EXFIL` | `RECEIVE_SMS` / `READ_SMS` wired to outbound HTTP or WebView pointing to non-official domain/raw IP | **+55** | Fake Biller / OTP Stealer |
| `HIGH_BG_SENSOR_SPY` | `MediaRecorder` / `AudioRecord` / `Camera2` / `ACCESS_BACKGROUND_LOCATION` inside background `Service`/`WorkManager` | **+55** | Silent Audio/Cam Spyware |
| `HIGH_SMS_CALL_ABUSE` | `SmsManager.sendTextMessage()` or `CallScreeningService` wired to `INTERNET` / remote commands | **+50** | Premium SMS / Call Hijack |
| `HIGH_BG_EXFIL` | `BOOT_COMPLETED` or `START_STICKY` + silent File/SMS/Clipboard read + network upload | **+50** | Background Spyware |
| `HIGH_NOTIF_WORM` | `BIND_NOTIFICATION_LISTENER_SERVICE` + `INTERNET` | **+50** | WhatsApp Auto-Reply Worm |
| `HIGH_SELF_HIDE` | Launcher icon missing or `setComponentEnabledSetting(DISABLED)` on own launcher activity | **+50** | Stealth Background App |
| `HIGH_FIRST_PARTY_DROP` | First-party `DexClassLoader` / `InMemoryDexClassLoader` + `INTERNET` | **+45** | Staged Dropper |
| `HIGH_STARTUP_REDIRECT` | Startup class redirecting to `ACCESSIBILITY_SETTINGS`, `ALL_FILES_ACCESS`, `OVERLAY_PERMISSION`, or `MANAGE_UNKNOWN_APP_SOURCES` | **+45** | First-Run Pop-up Trap |
| `HIGH_WEBHOOK_C2` | Hardcoded Telegram/Discord bot webhook or raw IP C2 endpoint | **+45** | Data Stealer |
| `HIGH_FOREIGN_STARTUP` | `<application>` or launcher `Activity` belongs to an unrelated package namespace | **+40** | GravityRAT / Mod Wrapper |

### 9.3 Medium-Risk Signals (+15 to +30)
| Rule ID | Trigger Signal | Points |
| :--- | :--- | :---: |
| `MED_PDF_ACTIVE` | Valid `%PDF-` containing `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, or `/EmbeddedFile` | **+30** |
| `MED_VPN_SERVICE_UNEXP` | Standalone `BIND_VPN_SERVICE` declared in an app without VPN/firewall category | **+30** |
| `MED_ALL_FILES` | `MANAGE_EXTERNAL_STORAGE` without clear file-manager/backup role | **+25** |
| `MED_INSTALL_PKGS` | `REQUEST_INSTALL_PACKAGES` standalone | **+25** |
| `MED_DEBUG_BUILD` | `android:debuggable="true"` or signed with shared Android Debug Key | **+25** |
| `MED_NATIVE_SHELL` | Native `.so` containing `/system/bin/sh`, `su`, `adb`, or `getevent` | **+25** |
| `MED_OBFUSCATION` | High-entropy obfuscated strings or XOR/AES loops near network sinks | **+20** |
| `MED_WEAK_TLS` | Custom `X509TrustManager` / `HostnameVerifier` accepting all certificates | **+20** |
| `MED_CLEARTEXT_IPC` | `usesCleartextTraffic="true"` or unprotected `exported="true"` components | **+15** |
| `MED_V1_SIGNING` | Outdated v1-only APK signature scheme | **+15** |

### 9.4 Low-Risk / Informational (+2 to +10, Capped)
| Rule ID | Trigger Signal | Points |
| :--- | :--- | :---: |
| `LOW_BG_SYNC` | Standard `WorkManager` / `JobScheduler` background sync | **+5** |
| `LOW_ALLOW_BACKUP` | `android:allowBackup="true"` | **+5** |
| `LOW_TRACKER_SDK` | Bundled third-party analytics/ad SDK detected (**+3 each, capped at +15 max**) | **+3 (max +15)** |
| `LOW_INTERNET` | Standard `INTERNET` permission | **+2** |

### 9.5 Risk Tiers and Scan Coverage
* **0–24 — LOW RISK:** Use **No suspicious indicators found** when all applicable checks complete without suspicious findings. Otherwise show **Low risk** alongside the findings.
* **25–59 — CAUTION (Amber):** Notable privacy trackers, over-privileged permissions, or weak app hygiene. Review findings and consider pre-blocking extracted domains before install.
* **60–100 — HIGH RISK:** Show what reached the threshold and recommend leaving the file unopened. An eligible file in an enabled watched folder may be quarantined at this threshold.
* **Scan incomplete:** Display as a coverage status alongside any verified findings. Explain which checks failed or were skipped. An incomplete scan alone does not trigger auto-quarantine. Independently verified high-risk evidence still applies.
* Every warning states what was found, why it matters, and the next action. A single +50 or +55 finding remains in **Caution** unless the total reaches 60.

---

## 10. Technical Stack & 3-Milestone Build Roadmap

### Recommended Kotlin Stack
* **Language & UI:** Kotlin, Jetpack Compose (Material 3), Coroutines + Flow.
* **Database:** Room (SQLite) for scan history, quarantine vault metadata, and installed-app baseline snapshots.
* **APK Signature Verification:** `com.android.tools.build:apksig`
* **DEX Bytecode Analysis:** `org.smali:dexlib2` (pure JVM/Kotlin, easy Gradle/CI integration) or `org.luckypray:dexkit` (C++ native speed).
* **Binary XML & Raw ZIP Parsing:** Lightweight Kotlin/Java AXML parser + raw ZIP Local/Central Directory header validator streaming directly from `ZipFile`.
* **Local Rulesets:** Bundled JSON files in `assets/rules/` (behavioral rules, v1.2 weights, dangerous extensions, tracker signatures).

### Build Milestones
* **Milestone 1 (MVP):** Keep the existing offline APK/attachment analyzer and rule set, signature checks, split APK support, scorecard, and domain export. Add manual installed-app inventory and on-demand scans, a review baseline, Share/Paste link inspection, and scan coverage reporting.
* **Milestone 2:** Add package and verified access change alerts, inventory reconciliation, the Special Access Watchdog, and the phone security checkup. Add the foreground folder watcher and quarantine vault after validating storage and background behavior on the target phone.
* **Milestone 3:** Add camera QR inspection and opt-in online redirect and threat reputation checks in a separate network-capable companion or build. Keep the planned tracker, sanitization, and advanced posture tools.

### Android references

* [Share text from other apps](https://developer.android.com/develop/ui/compose/sharing/receive)
* [Package visibility](https://developer.android.com/training/package-visibility/declaring) and [running service API limits](https://developer.android.com/reference/android/app/ActivityManager#getRunningServices(int))
* [APK signing history](https://developer.android.com/reference/android/content/pm/SigningInfo)
* [Android security updates](https://support.google.com/android/answer/7680439), [Play Protect](https://support.google.com/android/answer/2812853), and [Privacy Dashboard](https://support.google.com/android/answer/13530434)
