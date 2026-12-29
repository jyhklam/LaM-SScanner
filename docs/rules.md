# LaM-SScanner — rule list (rules 1.4)

Current as of **v1.19**. Source of truth: `app/src/main/assets/rules/weights_v1_2.json` (the file name is kept from v1.2;
`weightsVersion` inside it is 1.4). `RuleSetFileTest` pins these numbers.

Score = sum of points of the rules that fire, capped at 100. **Low 0–24 · Caution 25–59 · High 60–100.**
A *combo* rule needs several signals together; *perMatch* adds points per match. Some rules cancel weaker ones
(`suppresses`), so the same evidence is not counted twice. "Scan incomplete" never adds points.

## Scored rules

| Rule | Points | Kind | Shown as |
|---|---|---|---|
| `CRIT_KNOWN_MALWARE` | 100 | single | Known malware |
| `CRIT_DISGUISED_EXEC` | 95 | single | Disguised program |
| `CRIT_FAKE_SIGNED_COPY` | 90 | single | Fake copy of an official app |
| `CRIT_FAKE_BRAND_APP` | 90 | single | Pretends to be a known app |
| `CRIT_CERT_MISMATCH` | 90 | single | Signed by someone else |
| `CRIT_RAT_COMBO` | 90 | combo | Can watch and control your phone |
| `CRIT_AUTO_INSTALL_DROP` | 90 | combo | Can secretly install other apps |
| `CRIT_NFC_RELAY` | 85 | combo | Can relay your card taps |
| `CRIT_BANK_OVERLAY` | 85 | combo | Can take over your banking apps |
| `CRIT_SDK_JS_BRIDGE` | 80 | single | Hidden add-on can read your files |
| `CRIT_ADB_WIRELESS_HIJACK` | 80 | combo | Tries to use Developer Options against you |
| `CRIT_SDK_DYN_LOAD` | 75 | single | Hidden add-on loads extra code |
| `CRIT_HIDDEN_ASSET_DROP` | 75 | combo | Hides another app inside |
| `CRIT_FAKE_VPN_BLIND` | 70 | combo | Fake VPN that blinds protection |
| `CRIT_BADPACK_TAMPER` | 65 | single | File is deliberately damaged |
| `CRIT_ZIP_DANGEROUS` | 65 | single | Archive hides a program |
| `HIGH_NESTED_DANGER` | 60 | single | The app hidden inside is dangerous |
| `HIGH_SESSION_DROPPER` | 55 | combo | Can download and install apps |
| `HIGH_FCM_C2_COMBO` | 55 | combo | Can be woken remotely to collect data |
| `HIGH_OTP_EXFIL` | 55 | combo | Can steal SMS codes (OTP) |
| `HIGH_BG_SENSOR_SPY` | 55 | single | Records in the background |
| `HIGH_ENCRYPTED_CODE` | 55 | combo | Loads code from a scrambled file |
| `HIGH_FAKE_SITE` | 55 | single | Contains a fake bank or official website |
| `HIGH_SMS_CALL_ABUSE` | 50 | combo | Can send SMS or intercept calls |
| `HIGH_BG_EXFIL` | 50 | combo | Collects data in the background |
| `HIGH_NOTIF_WORM` | 50 | combo | Reads all your notifications |
| `HIGH_SELF_HIDE` | 50 | single | Hides its own icon |
| `HIGH_SHARED_KEY` | 50 | single | Signed with another developer's key |
| `HIGH_FIRST_PARTY_DROP` | 45 | combo | Loads extra code later |
| `HIGH_STARTUP_REDIRECT` | 45 | single | Pushes you into risky settings |
| `HIGH_WEBHOOK_C2` | 45 | single | Reports to a hidden server |
| `HIGH_FOREIGN_STARTUP` | 40 | single | Wrapped by someone else |
| `MED_UNVERIFIED_BRAND_APP` | 30 | single | Claims to be a known app |
| `MED_PDF_ACTIVE` | 30 | single | PDF contains actions |
| `MED_VPN_SERVICE_UNEXP` | 30 | single | Can see your internet traffic |
| `MED_ALL_FILES` | 25 | single | Wants access to all your files |
| `MED_INSTALL_PKGS` | 25 | single | Can install other apps |
| `MED_DEBUG_BUILD` | 25 | single | Test build, not a release |
| `MED_NATIVE_SHELL` | 25 | single | Hidden system commands |
| `MED_RAW_IP` | 20 | single | Talks to a bare internet address |
| `MED_OBFUSCATION` | 20 | single | Heavily disguised code |
| `MED_WEAK_TLS` | 20 | single | Weak connection security |
| `MED_PACKER` | 20 | single | Wrapped by a protection tool |
| `MED_CLEARTEXT_IPC` | 15 | single | Loose security settings |
| `MED_V1_SIGNING` | 15 | single | Old signature format |
| `LOW_NEW_KEY` | 10 | single | Signing key made recently |
| `LOW_BG_SYNC` | 5 | single | Runs scheduled background tasks |
| `LOW_ALLOW_BACKUP` | 5 | single | App data can be backed up |
| `LOW_TRACKER_SDK` | 3 | perMatch | Contains trackers |
| `LOW_INTERNET` | 2 | single | Uses the internet |

## Information only (0 points)

| Item | Shown as | Why |
|---|---|---|
| `INFO_NO_LAUNCHER` | No app icon | It has no icon in your app list. Normal for some helper and system apps; unusual for an app someone sent you. |
| `INFO_AUTOSTART` | Starts automatically | It can start on its own, for example after the phone restarts or when an SMS arrives. |
| `INFO_HERMES` | Uses a JavaScript bundle | Part of its logic is in a React Native/Hermes bundle, which this scan doesn't fully inspect. |
| `INFO_DEVICE_ADMIN` | Can become device admin | If you allow it, it can lock the screen and resist being uninstalled. |
| `INFO_HCE_PAYMENT` | Registers as a tap-to-pay app | It can act as a payment card for NFC taps. |
| `INFO_SYNC_ADAPTER` | Uses account sync | It can run periodically through Android's account sync. |
| `INFO_OFFICIAL_MATCH` | Matches the official app on this phone | It has the same package and signing key as the copy installed from the store. |
| `INFO_NO_OFFICIAL_COPY` | Official package, but nothing to compare with | There's no copy from Play Store on this phone to compare signing keys with. Install it from Play Store instead. |
| `INFO_INSTALLED_BY_OTHER_APP` | Installed by another app | Not by you through a store, browser or file manager. If you don't recognise it, uninstall it. |
| `INFO_FRAMEWORK` | Built with a cross-platform toolkit | Part of its code is in Flutter, React Native, Unity or .NET files. LaM-SScanner reads the web addresses in them, but can't check everything that code does. |

## Added in rules 1.4 (v1.11)

`CRIT_KNOWN_MALWARE` 100, `HIGH_NESTED_DANGER` 60, `HIGH_FAKE_SITE` 55, `MED_PACKER` 20 (cancels `MED_OBFUSCATION`),
`LOW_NEW_KEY` 10, and the information item `INFO_FRAMEWORK`.
