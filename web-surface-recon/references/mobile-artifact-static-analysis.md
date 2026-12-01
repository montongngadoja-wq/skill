# Mobile Artifact (APK) Static Analysis — Passive Recon

Use when a program's scope includes an **iOS/Android app** and the vendor does *not*
publish source (so the "public source beats decompiling" route in SKILL.md is closed).
Read this alongside `authorized-bug-bounty` Phase 3.5/3.6.

**Absolute rule for this workflow:** download the artifact from a public mirror, then
analyse bytes on disk. Discovery inside an APK is **not authority to test** any host you
find. Non-prod hosts (`-dev`, `-staging`, `test1`) enumerated in the binary are
**list-only, never probe** — they are almost always out of scope. State this explicitly
in your report so the user doesn't act on it.

---

## 1. Decide where the logic lives BEFORE searching

Grepping the dex is only correct for native apps. Cross-platform frameworks ship the
real code as an asset bundle, and the dex holds glue only:

| Framework | Bundle path | Dex holds |
|---|---|---|
| React Native (bare) | `assets/index.android.bundle` | glue only |
| React Native / Expo | `assets/index.android.bundle` + `assets/app.config` (JSON) | glue only |
| Flutter | `assets/flutter_assets/kernel_blob.bin`, `libapp.so` | glue only |
| Cordova / Ionic | `assets/www/*` | glue only |
| Unity | `assets/bin/Data/*` | glue only |
| Native Android | `classes*.dex` | everything |

**Observed failure mode:** a ClickTime (RN + Expo SDK 52) APK returned **zero** ClickTime
strings from `classes.dex` / `classes2.dex`. Every API route, host, and key lived in
`assets/index.android.bundle` and `resources.arsc`. Searching only the dex produces a
**false "nothing found"** — the worst outcome, because it looks like a clean result.

```bash
ls ex/assets/                 # index.android.bundle? flutter_assets? www?
du -sh ex/assets/* | sort -h
```

---

## 2. Hermes bytecode: do NOT hand-parse the header

Magic `c6 1f bc 03` = compiled Hermes bytecode. The header layout is **version-dependent**;
a naive struct unpack misaligns and emits hundreds of MB of garbage (one attempt produced
a 79 MB junk "string table" that had to be deleted, and the misparse also blew the output
budget). Use printable-run extraction — Hermes stores strings contiguously, so runs
recover essentially everything:

```python
import re
data = open("ex/assets/index.android.bundle", "rb").read()
runs = [r.decode("latin-1") for r in re.findall(rb"[\x20-\x7e]{5,400}", data)]
```

If the true table is genuinely needed, use `hbctool` / `hermes-dec` — never guess offsets.

### The gluing gotcha (the single most important pitfall here)

Hermes concatenates literals with no separator, so adjacent strings appear **fused**:

```
/v2/Internal/ConfigsaveUpdateEntryGetAnimationConfigUpdated
                 ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ real value ends at Config
```

Reporting fused tokens as real endpoints is the main way this analysis produces garbage.
Curate, and keep provenance:

```python
raw = sorted(set(re.findall(
    r"/v[0-9]+/[A-Za-z0-9_./-]{2,70}|/Login/[A-Za-z0-9_./-]{1,40}", text)))

# validate: base segment must exist verbatim in the bundle
verified = [r for r in candidates if r.split("/")[1] in text]
```

Better: bound the regex so it stops at the CamelCase boundary — a capitalised run after a
lowercase word is glue, not path:
`/v[0-9]+/(?:[A-Z][A-Za-z0-9_]*)(?:/[A-Z][A-Za-z0-9_]*){0,2}`

Write BOTH a curated list and the raw glued tokens under a `## provenance` heading.

---

## 3. Secrets: `resources.arsc` and Expo `app.config`, not the dex

Compiled resources carry the Firebase/Google config under well-known **string names**.
Grep the names, then read neighbouring values:

```
google_api_key      google_app_id       firebase_database_url
gcm_defaultSenderId project_id          google_storage_bucket
google_crash_reporting_api_key
```

```python
("GOOGLE_API_KEY", rb"AIza[0-9A-Za-z_\-]{35}")
("GOOGLE_APP_ID",  rb"1:[0-9]{6,14}:android:[0-9a-f]{16,40}")
("GOOGLE_OAUTH",   rb"[0-9]{10,14}-[a-z0-9]{20,40}\.apps\.googleusercontent\.com")
("FIREBASE_RTDB",  rb"https?://[a-z0-9-]{3,50}\.firebaseio\.com")
("GCP_APP_HOST",   rb"[a-z0-9-]{3,50}\.appspot\.com")
("AWS",            rb"(?:AKIA|ASIA)[0-9A-Z]{16}")
("JWT",            rb"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}")
("PRIVATE_KEY",    rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
```

**Expo `assets/app.config` is JSON — parse it, don't grep it.** Its `extra` block often
holds client tokens verbatim, and `associatedDomains` / `intentFilters` enumerate *every*
deep-link host including non-prod:

```json
{"owner":"clicktimeinc","extra":{"CT_ROLLBAR_ACCESS_TOKEN_CLIENT":"<32-hex>",
  "CT_LIVE_GOOGLE_WEB_CLIENT_ID":"...apps.googleusercontent.com"},
 "ios":{"appleTeamId":"...","associatedDomains":["applinks:link.example.com",
   "applinks:linktest1.example.com","applinks:linkdev99.example.com"]}}
```

App-defined config keys carry app-specific prefixes — `CT_*`, `EXPO_*`, `APP_*` — and are
the highest-signal hits. **Non-prod applink hosts inside a production build** are worth
noting (list only; do not test).

---

## 4. Provenance: prove the APK is the genuine signed build

Mirrors re-host the store artifact, which still carries the store's signing cert. Confirm
before trusting anything, or you are auditing someone's repack:

```bash
ls ex/META-INF/ | grep -iE '\.(RSA|DSA|EC)$'
openssl pkcs7 -inform DER -print_certs -in ex/META-INF/GOOGPLAY.RSA
# subject/issuer O=Google Inc., OU=Android, CN=Android  => genuine Play-signed artifact
```

`GOOGPLAY.RSA` = Google Play App Signing. An unknown-CN self-signed cert on a
Play-distributed package is a red flag worth raising with the user.

---

## 5. Network security config — inspect it, and be willing to call it clean

`AndroidManifest.xml` is binary AXML but string-scannable. The config resource is
**renamed** (`res/8G.xml` and similar), so scan every `res/` file rather than guessing:

```python
for root, _, files in os.walk("ex/res"):
    for f in files:
        b = open(os.path.join(root, f), "rb").read()
        if b"domain-config" in b or b"cleartextTrafficPermitted" in b:
            print(os.path.join(root, f))
```

RN/Expo apps ship a dev-shaped config permitting cleartext for **`localhost` and
`10.0.2.2` only** (`10.0.2.2` = Android emulator host loopback).

> That is **correct behaviour, not a finding.** Report it as "checked, not a finding" so
> the user knows the ground was covered. Only flag cleartext when a *real* host (the
> program's domain) sits in a `domain-config` with `cleartextTrafficPermitted="true"`.

---

## 6. Noise filtering — do this before writing any candidate file

Minified bundles and resource archives are mostly false positives. One session produced
49 raw `[0-9a-f]{32,40}` "secrets" (all font/asset data) and ~40 fake "internal hosts"
that were Kotlin/Java package names.

- **Generic hex runs are assets, not keys.** Drop the catch-all entirely and rely on the
  specific AWS/JWT/Stripe/Slack/Google patterns above.
- **Package namespaces are not hosts.** `kotlin.jvm.internal`,
  `com.google.android.gms.signin.internal`, and fused variants like
  `99com.google.android.material.internal` are not hostnames. A real host ends in a TLD.
  Also filter `*.internal` / `*.local` when the app is JVM-based.
- **Fragments of glue inflate host counts** — count occurrences per host and eyeball the
  long tail before believing it.
- Apply a noise allowlist (`example|placeholder|your_|dummy|sample|xxxx|%s|${`) and put
  `# ALL UNVERIFIED` as the first line of every candidates file.

---

## 7. Verdict rules — mobile-specific correct-by-design

Add these to the SKILL.md verdict list when assessing a mobile binary:

- **Google/Firebase API key in `resources.arsc`** = public client SDK key, present in
  every Firebase app. Restricted-by-default. Not a bug. (Same discipline as the Algolia
  key rule in SKILL.md.)
- **`xx.auth0.com`-style OAuth client IDs, Apple Team ID, EAS project UUID** = public
  identifiers by design.
- **Rollbar/Sentry/Crashlytics client tokens** = write-only DSNs. Low/no impact.
- **Cleartext permitted for `localhost` / `10.0.2.2`** = dev emulator loopback. Correct.
- **The `api.` / `system.` / `link.` subdomains a mobile app actually calls** are commonly
  **not the in-scope hosts** — mobile apps are in scope, their backend hosts may not be.
  Check the scope sheet before treating any discovered endpoint as testable.
- **Firebase RTDB URLs are the one genuinely interesting hit** — if rules are open it is
  real customer-data exposure, but that needs an authorised network test and the host is
  almost always out of scope. Mark `[UNVERIFIED]` and do not test it.

**Honest negative is a valid deliverable.** "No vulnerability verified; surface mapped"
with the artifact list, raw commands, and `[UNVERIFIED]`-tagged candidates is a complete
result. Do not manufacture a finding from a public key.

---

## 8. Windows / git-bash tooling notes

- `strings` is often **absent** in git-bash. Use Python printable-run extraction — it also
  handles Hermes gluing better.
- `curl -o /dev/null` can fail with `client returned ERROR on write`. Write to a real file
  (`-o app.apk`) or use a shell redirect.
- Always verify magic bytes rather than trusting the download: `xxd app.apk | head -2`
  → `504b 0304` (`PK\x03\x04`).
- `search_files` can fail under `%TEMP%`; walk trees with `os.walk` from `execute_code`.
