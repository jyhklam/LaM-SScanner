# LaM-SScanner — change history

Every successful build on `main` becomes the next version, with its own GitHub Release (APK, `SHA256SUMS.txt` and,
from v1.13, `known-malware-sha256.txt`). All versions are signed with the same permanent key from v1.03 onward.

| Version | Date | Rules | What changed |
|---|---|---|---|
| **v1.19** | 2026-12-29 | 1.4 | Documentation updated to match the current build: README, project notes, this change history, rule list (`docs/rules.md`), design for v1.09–v1.19, checklist. No app changes. |
| v1.18 | 2026-12-29 | 1.4 | Build files on the Actions page are kept for 1 day (APKs stay in Releases). Known-malware list: 274 fingerprints. |
| v1.17 | 2026-12-24 | 1.4 | Known-malware list: MalwareBazaar's full history is fetched only when a person starts the build with *full_malware_list*, resumed in parts. Release re-published by hand on 2026-12-28 with the original APK after it was deleted by accident. |
| v1.16 | 2026-12-24 | 1.4 | Known-malware list: unpack the full download with 7-Zip. |
| v1.15 | 2026-12-24 | 1.4 | Known-malware list: unpack the password-protected full download; log its size. |
| v1.14 | 2026-12-24 | 1.4 | Known-malware list: ignore stray spaces in the key. First release with the list (49 fingerprints). |
| v1.13 | 2026-12-24 | 1.4 | Known-malware list: fall back to the last-48-hours export; each release adds to the previous release's list. |
| v1.12 | 2026-12-23 | 1.4 | Rebuild of v1.11 after the abuse.ch key was saved (download still refused). |
| v1.11 | 2026-12-23 | 1.4 | **Deeper scanning:** known-malware fingerprints, apps hidden inside apps, fake bank/official websites, protection wrappers (packers), new signing keys, Flutter/React Native/Unity/.NET code. |
| v1.10 | 2026-12-23 | 1.3 | **Phone checkup:** apps holding powerful permissions, new or hidden apps, changes since the last baseline. Room DB v4. |
| v1.09 | 2026-12-23 | 1.3 | Root commands must be whole words ("which supports" no longer counts). Store-installed reports say "this is the developer's own copy". |
| v1.08 | 2026-12-23 | 1.3 | 18 false-alarm fixes from real reports; re-packed-app check (signed with another developer's key); malware safety-net tests; release (not debug) builds. |
| v1.07 | 2026-12-23 | 1.2 | **PDF reports** saved to Documents/LaM-SScanner, with Share/Open/Save on the report. |
| v1.06 | 2026-12-23 | 1.2 | **Genuine-app check** for Malaysian bank, e-wallet and courier apps; "Installed by" on reports; "New since baseline" filter. |
| v1.05 | 2026-12-23 | 1.2 | Claude's pull requests merge automatically once all checks pass. |
| v1.04 | 2026-12-23 | 1.2 | Updater explains GitHub errors. In-app updates confirmed working on the phone. |
| v1.03 | 2026-12-23 | 1.2 | **In-app updates** from GitHub Releases with SHA-256 check; permanent signing key. |
| v1.02 | 2026-12-23 | 1.2 | Files uploaded by the owner. |
| v1.01 | 2026-11-26 | 1.2 | Milestone 1: APK/bundle, attachment, link and installed-app scanning; plain-language reports; install button. |
