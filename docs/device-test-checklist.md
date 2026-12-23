# LaM-SScanner — Milestone 1 device checklist (HONOR Magic V3 / MagicOS)

Tick each item on the phone. Note anything odd with a screenshot.

## Install & permissions
- [ ] The app installs; its name is **LaM-SScanner** and the icon is a shield.
- [ ] Settings → About LaM-SScanner lists exactly two permissions (see installed apps, install apps you approve).
- [ ] Android Settings → Apps → LaM-SScanner → Permissions shows **no** internet/network permission.
- [ ] Turn on **Airplane mode** and repeat a scan below — results are identical.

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
- [ ] Installer shows "Play Store", "HONOR App Market", a package name, or "Installer unknown".
- [ ] App detail → **Scan this app** → report opens; apps with split APKs scan without errors.
- [ ] **Save review baseline** → confirmation → "Saved … (N apps)".

## Links
- [ ] `https://maybank2u.com.my-secure.verify-login.xyz/login` → Suspicious link, real owner `verify-login.xyz`, "Open official Maybank app".
- [ ] `https://bit.ly/3Pk9xQ2` → Destination unknown, "Choose official app…".
- [ ] `https://www.pos.com.my/` → No suspicious indicators found (offline), "Open in browser".
- [ ] `intent://scan/#Intent;scheme=zxing;end` → shown as text only, no open button.
