# Worked example — 3 Logitech Android APKs, static-only engagement

Task shape: static analysis of `com.logitech.circle` (existing base APK), `com.logitech.logue` (Logi Tune),
`com.logitech.ueboom`. Rules: python stdlib only, no app execution, **no network probing of Logitech hosts**.

## Download (worked)
```bash
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36'
curl -sL -A "$UA" -o com.logitech.logue.dl  "https://d.apkpure.com/b/APK/com.logitech.logue?version=latest"
curl -sL -A "$UA" -o com.logitech.ueboom.dl "https://d.apkpure.com/b/APK/com.logitech.ueboom?version=latest"
```
- `com.logitech.logue` → **XAPK** (`application/octet-stream`): base APK is the inner entry literally named
  `com.logitech.logue.apk` (38.7 MB) plus `config.arm64_v8a.apk`, `config.en.apk`, `config.mdpi.apk`,
  `manifest.json`. Extract that inner entry to `logue_base.apk`.
- `com.logitech.ueboom` → **plain APK** (`application/vnd.android.package-archive`, `AndroidManifest.xml`
  at zip root, 3404 entries). No extraction needed.

## Findings that mattered (and the exact evidence)

### com.logitech.circle — OAuth is fully self-describing
| Fact | Evidence |
|---|---|
| public client, no secret | `assets/lids_config.json:0x2: "client_id": "0499da51-621f-443f-84dc-5064f631f0d0"` (only 3 keys in file, **no** `client_secret`) |
| custom-scheme redirect | `assets/lids_config.json:0x39: "redirect_uri": "com.logitech.circle://lids"` |
| **broad scope** | `assets/lids_config.json`: `"scope": "circle:all"` |
| token/revoke endpoints | `classes.dex:0x60cf54: https://accounts.logi.com/identity/oauth2/token` ; `0x60cf22: .../revoke` ; `0x60cf06: https://accounts.logi.com/` |
| **PKCE present client-side** | `code_challenge`(0x5f93b6) `code_challenge_method`(0x5f93c6) `code_verifier`(0x5f93dd) `S256`(0x5d5abc) `pkceGenerator`(0x61ce44) |
| auth-code flow params | `authorization_code`(0x5f5a9d) `refresh_token`(0x621a27) `response_type`(0x6231bb) `state`(0x62c016) `grant_type`(0x60bc39) `redirect_uri`(0x621890) |
| log redaction (privacy-aware) | `classes.dex:0x62189f: redirect_uri":"***"` and `0x6218b4: redirect_uri":"[^"]+"` (regexes to scrub the redirect_uri out of logs) |
| authorize endpoint | **NOT a literal string** — only `token`/`revoke` are. Report as "authorize endpoint not present as a literal; likely composed at runtime" rather than inventing `.../authorize`. |

Exported component carrying the redirect: `com.logitech.lids.android.ui.LIDSAuthActivity` `exported=true`,
`intent-filter` VIEW + DEFAULT + BROWSABLE, `<data android:scheme='com.logitech.circle' android:host='lids'>`
(manifest offset `0x4f78`). SplashActivity also exported → `logitechcircle://accessories`, `logitechcircle://open`.

Other exported items worth reporting (no permission):
`com.logitech.circle.util.DebugGeoFenceIntentService` exported=true, actions
`com.logitech.circle.debug.geofence_in` / `..._out`; `com.google.firebase.iid.FirebaseInstanceIdReceiver`
(perm `com.google.android.c2dm.permission.SEND`); `GcmGeofenceService` (perm `BIND_JOB_SERVICE`).

`<application>`: `allowBackup=false` (good), `networkSecurityConfig=@ref/0x7f120000` →
resolves via `arsc.py` to `res/xml/debug_network_security_config.xml` (**debug-only NSC shipped in release —
worth a look**), `requestLegacyExternalStorage=true`, `extractNativeLibs=false`.

### com.logitech.logue (Logi Tune) — AppAuth, App Links, leaked debug activity
- OAuth via **`net.openid.appauth`**: `code_verifier` `classes3.dex:0x5af6d8`, `client_id` `:0x5af2e8`,
  `offline_access` `:0x5c844b`, `openid` `:0x5c9e56`, `RS256` id-token check `classes2.dex:0x120023`.
  No `client_secret` string anywhere.
- Redirect receiver `net.openid.appauth.RedirectUriReceiverActivity` exported=true → scheme
  `com.logue.tunescheduler` (manifest off `0x5f88`).
- App Link: `com.logitech.logue.activity.SchedulerActivity` exported=true, `<data scheme='https'
  host=@ref/0x7f140000>` → **`arsc.py logue_base.apk 0x7f140000` → `tune.logi.com`** (key `DEEP_LINKS_HOST`).
- **Leaked debug artifact**: `androidx.compose.ui.tooling.PreviewActivity` exported=true — means full
  `ui-tooling` (not `ui-tooling-preview`) shipped in release. Report as an exported debug activity.
- App-integrity wrapper: `application android:name='com.pairip.application.Application'`,
  `com.pairip.licensecheck.LicenseActivity` (Google Play Automatic Protection — note it, not a vuln).
- Hosts: `meetioapi.vc.logitech.com` (+ `/auth/api/`, `/maps/site/v3/`), `raiden.vc.logitech.com`,
  `updates.vc.logitech.com`, `sync.logitech.com/tune/{privacy-policy,terms-of-use}`,
  `graph.microsoft.com` with scopes `Calendars.Read`, `User.Read`.
- Obfuscated asset names (`8gwG8MHoLyh7iFfP`, `1xnd51gHx…`) and R8 identifiers (`bwXzTxaaDNcBdgp`,
  `cNzLWNgAsnPfgt`) are **not** credentials — do not report them as such.

### com.logitech.ueboom — two third-party OAuth SDKs, cleartext allowed
- Amazon LWA: `com.amazon.identity.auth.device.workflow.WorkflowActivity` exported=true → scheme `amzn`,
  host `com.logitech.ueboom` (off `0x6790`).
- Spotify SDK: `com.spotify.sdk.android.auth.browser.RedirectUriReceiverActivity` exported=true →
  `spotify-sdk://auth/callback` (off `0x8284`); `...auth.LoginActivity` exported=false.
- `com.logitech.ue.howhigh.receivers.BluetoothReceiver` exported=true, **no permission**
  (action `android.bluetooth.device.action.ACL_CONNECTED`).
- `<application>`: **`usesCleartextTraffic=true`**, `requestLegacyExternalStorage=true`,
  `appComponentFactory='whateverString'` (placeholder junk left in a release build). `allowBackup=false`.
- `com.logitech.ue.howhigh.test.ui.TestCaseActivity` exported=false (good).
- Hosts: `mobileupdate.ultimateears.com` (+ `dev-mobileupdate.`), `www.ultimateears.com`.

## Secret sweep result (circle)
Ran `rawscan.py` + `scan_strings.py` over circle: **NO** `AKIA…`/`ASIA…`, **NO** `AIza…`,
**NO** Slack webhooks, **NO** PEM private keys, **NO** `client_secret`. Non-secret infra observed:
Adobe `970FAA6357F533BB0A495CC8@AdobeOrg`, `logitech.sc.omtrdc.net`, `api.video.logi.com` (+`debug-`/`staging-`),
`id.logi.com`, `apim.workato.com`, `in.appcenter.ms`, `alexa.amazon.com`,
`mobile.events.data.microsoft.com/OneCollector/1.0`. Report as `NO FINDING` + this inventory.

## Honest gaps recorded (do not paper over)
- `arsc.py` resolved logue refs correctly but **most circle string entries stayed unresolved** (only 14/1480
  for tid 15), so `@ref 0x7f0f016a` (Google Maps API-key value), `0x7f0f0119` (FileProvider authority) and
  `0x7f0f0041` (app label) were reported **UNRESOLVED**, not guessed. Debug attempt showed the string-type
  chunk carries only a handful of non-empty entries — a still-open parser gap for that package.
- The secret-pattern sweep ran fully on **circle only**; logue/ueboom got URL dumps + targeted greps.
- circle's authorize endpoint and `state`/PKCE *enforcement* are bytecode-level questions, not answerable
  from strings alone — flagged as unconfirmed rather than asserted.
