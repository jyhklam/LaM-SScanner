# LaM-SScanner — device checklist (HONOR Magic V3 / MagicOS)

For **v1.19** (rules 1.4). Update first: Settings → App updates → Check for updates.
Settings should show "Known-malware list: MalwareBazaar APK SHA-256 · DATE · N fingerprints".

Tick each item on the phone. Note anything odd with a screenshot.

## Install & permissions
- [ ] The app installs; its name is **LaM-SScanner** and the icon is a shield.
- [ ] Settings → About LaM-SScanner lists three permissions: see installed apps, install apps you approve, internet (only for "Check for updates").
- [ ] Turn on **Airplane mode** and repeat a scan below — results are identical (scanning never uses the internet).

## Share from WhatsApp
- [ ] Share an APK from a WhatsApp chat → **Scan with LaM-SScanner** → report opens straight away (no extra pop-up). Header says "WhatsApp".
- [ ] Share a message containing one link → link result opens directly.
- [ ] Share a message with two or more links → a list appears to pick one.
- [ ] Share a PDF / ZIP → attachment report opens.

## Scan tab
- [ ] "Scan an APK before installing" opens the file picker in **Downloads**.
- [ ] Pick a large APK (≥150 MB, e.g. a game) → scan finishes without the app closing.
- [ ] Recent results show colour dots and open the right report.
- [ ] "Check a link" → paste → result; "Paste from clipboard" works.

## Reports
- [ ] Each finding shows a badge like "Critical · +85" and "Show details" expands evidence.
- [ ] "Points add up; the score stops at 100." appears under the score.
- [ ] A clean, complete scan says "No suspicious indicators found".
- [ ] "Copy hosts" puts a `0.0.0.0 host` list on the clipboard.

## Install button
- [ ] Low-risk APK → **Install** → first time Android asks to allow "Install unknown apps" for LaM-SScanner → tap Install again → Android's own confirmation appears.
- [ ] Caution APK → **Install…** → "Install anyway?" dialog listing reasons.
- [ ] High-risk APK → no Install button.
- [ ] Rename/replace the file after scanning, then tap Install → "The file changed after it was scanned".

## Installed tab
- [ ] List appears, newest first; filters work (Not from Play Store, No icon, Never scanned, Show system apps).
- [ ] "New since baseline" appears only after a baseline is saved, and lists an app installed after saving it.
- [ ] Installer shows "Play Store", "HONOR App Market", a package name, or "Installer unknown".
- [ ] App detail → **Scan this app** → report opens; apps with split APKs scan without errors.
- [ ] **Save review baseline** → confirmation (mentions the "New since baseline" filter) → "Saved … (N apps)".

## Genuine-app check
- [ ] Open the Installed tab once (this teaches LaM-SScanner your genuine store apps).
- [ ] Scan an installed bank or e-wallet app from Play Store → "Matches the official app on this phone" and "Installed by: Play Store".
- [ ] Scan an app installed from WhatsApp, Chrome or a file manager → "Installed by: …" names it.
- [ ] Rename any harmless APK to "Maybank2u.apk" and scan it → no fake-app alarm (the file name alone never counts).
- [ ] An APK whose app name is a bank's but isn't from that bank → "Pretends to be a known app" (Critical · +90) or "Claims to be a known app" (Medium · +30).

## PDF reports
- [ ] Scan an APK → Files app → Documents → LaM-SScanner has a new PDF named like `2026-12-24_0930_<name>_<risk>.pdf`.
- [ ] The report screen says "Saved as PDF in Documents/LaM-SScanner"; **Open PDF** shows every finding, the fingerprint and the signer.
- [ ] **Share PDF** to WhatsApp works.
- [ ] Scanning an installed app also saves a PDF.
- [ ] A report from before this update shows **Save PDF**, and it works.
- [ ] Delete a PDF in Files, then tap **Open PDF** on its report → a new PDF is saved and opens.
- [ ] Checking a link creates no PDF.

## Fewer false alarms (v1.08, rules 1.3)
- [ ] Scan Claude, MyDigital ID and Voi2Tx again → no longer High risk only because of "su", public DNS addresses,
      compressed files, Google Play protection, widgets or share screens.
- [ ] Facebook stays High: it really carries a disguised code file (`helium_standalone.dex.force-store`) that it loads later.
- [ ] Flexcil stays High: its Facebook ad add-on can load extra code later ("Hidden add-on loads extra code").
- [ ] OsmAnd+ and PlayerPro from Mobilism → "Signed with another developer's key" (High · +50), naming the other app.
- [ ] Copy text from a PDF report (for example "Service") → nothing is missing.
- [ ] Scan LaM-SScanner itself → no "Test build, not a release".

## Phone checkup (v1.10)
- [ ] Installed tab → **Phone checkup** opens and finishes in a few seconds.
- [ ] Turn on Accessibility for any app you trust (for example a password manager) → it appears under "Can read your screen and tap for you".
- [ ] "Can read your notifications" lists your smartwatch or similar app if you have one.
- [ ] "Can draw over other apps": note whether the title says "Can" or "Asks to" (this tells me how much MagicOS reveals).
- [ ] "Installed in the last 30 days" and "Installed from outside a store" match what you remember installing.
- [ ] Save a baseline, update any app, then open the checkup again → nothing wrong is listed under "Changed since your saved baseline".
- [ ] An old baseline, scan history and trusted signers are still there after the update.

## Deeper scanning (v1.11, rules 1.4)
- [ ] Settings → About shows "Known-malware list: MalwareBazaar APK SHA-256 · <date> · <number> fingerprints".
- [ ] Re-scan your usual apps: no new High risk from "Contains a fake bank or official website", "Wrapped by a protection tool"
      or "Signing key made recently".
- [ ] A Flutter, React Native or Unity game shows "Built with a cross-platform toolkit" under "For your information".
- [ ] Scanning is still offline (no data is used while scanning).
- [ ] Scanning LaM-SScanner itself may show "Signing key made recently" (Low · +10) until about 30 days after its
      permanent key was made. That is expected.

## After updating from an older version
- [ ] Scan history, the saved baseline and trusted signers are still there.

## Links
- [ ] `https://maybank2u.com.my-secure.verify-login.xyz/login` → Suspicious link, real owner `verify-login.xyz`, "Open official Maybank app".
- [ ] `https://bit.ly/3Pk9xQ2` → Destination unknown, "Choose official app…".
- [ ] `https://www.pos.com.my/` → No suspicious indicators found (offline), "Open in browser".
- [ ] `intent://scan/#Intent;scheme=zxing;end` → shown as text only, no open button.
