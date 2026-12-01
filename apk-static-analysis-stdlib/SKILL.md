---
name: apk-static-analysis-stdlib
description: Static APK reversing with python stdlib (AXML/ARSC/DEX).
version: 1.0.0
author: hermes-curator
license: MIT
metadata:
  hermes:
    tags: [android, apk, reverse-engineering, static-analysis, axml, arsc, dex, oauth, mobilesec]
    related_skills: [android-pentesting-tricks, mobile-ssl-pinning-bypass, api-sec]
---

# APK / XAPK Static Analysis with Python Stdlib Only

> **AI LOAD INSTRUCTION**: For authorized static mobile assessment. Use when the environment has NO Android
> reverse-engineering binaries (`aapt`, `apktool`, `jadx`, `dex2jar`, `7z`) and you must not install anything.
> Base models fumble the binary formats and silently emit garbage. This skill ships working parsers in
> `scripts/` — copy them, do not rewrite from memory.

## When to Use
Trigger this skill when any of these is true:
- You must answer questions about an APK's **manifest, exported components, deep links, OAuth config, or
  hardcoded secrets** and `aapt` / `apktool` / `jadx` / `dex2jar` are **not installed** and cannot be installed.
- You are handed a raw `AndroidManifest.xml` / `resources.arsc` / `classes*.dex` and need to read them.
- You need reproducible `entry:hexoffset` evidence rather than a tool's summary output.
- Do NOT use this for dynamic testing (Frida / pinning / root bypass) — route to `android-pentesting-tricks`.

## 0. ROUTING
- Deeper Android attack surface / component abuse / Frida / SSL pinning → `security/android-pentesting-tricks`.
- Backend API testing once traffic is understood → `api-sec`.
- This skill is the **no-tool binary-format layer** those skills assume away.

## 1. GET THE ARTIFACT (free, no account)
APKPure direct pattern (send a browser User-Agent; result is often an **XAPK**, i.e. a zip-of-zips):
```bash
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/120 Safari/537.36'
curl -sL -A "$UA" -o app.dl "https://d.apkpure.com/b/APK/<package>?version=latest"
file app.dl        # "Zip archive" = XAPK,  "Android package" = plain APK
```
If XAPK: open the **outer** zip and read the entry literally named `<package>.apk` (the base APK) plus
`config.*.apk` (split APKs) and `manifest.json`. Write the base APK to disk before analyzing.
Metadata-only lookup (Aptoide): `https://ws75.aptoide.com/api/7/apps/search?query=<pkg>&limit=2` →
`datalist.list[]`.
An empty `datalist.list` means **not hosted there**, not a bad query — finance/exchange apps are often
absent from Aptoide. On APKPure, `/b/APK/...` and `/b/XAPK/...` are different deliverables; when the APK
link returns a stub or 403, request the XAPK (the CDN then serves a 150–250 MB zip). If the artifact
CDN's TLS chain fails locally, disable verification for **that download only** and record the `sha256`
of what landed — never carry the unverified context into calls against the target's own API.

## 2. WORKFLOW (each step has a ready script in `scripts/`)
Run from the directory holding the APK.
1. **Extract `AndroidManifest.xml`** from the base APK (it is binary AXML). `axml.py` renders it with
   `[off=0x...]` evidence markers.
2. **Inventory components / intent-filters / exported flags** → `analyze_manifest.py` (layered on axml).
3. **DEX strings** for OAuth params, URLs, keys → `dexstr.py`, then grep the
   `dex<TAB>hexoff<TAB>idx<TAB>string` dump (`g.py` is a tiny regex-on-dump helper).
4. **Raw `entry:offset` evidence** across *all* zip entries incl. `assets/`, `res/`, `resources.arsc` →
   `rawscan.py` (catches literals the DEX extractor misses).
5. **Resolve `@ref/0x7f...`** (deep-link hosts, API-key values, authorities) → `arsc.py <apk> 0x7f140000`.

## 3. WHAT TO REPORT
- **(a) OAuth/identity**: `client_id`, `redirect_uri` (custom scheme / App Link host), `scope`, presence of
  `client_secret` (public clients legitimately have none), and **PKCE evidence**: strings
  `code_challenge`, `code_challenge_method`, `code_verifier`, `S256`, `pkceGenerator`; plus
  `authorization_code`, `refresh_token`, `response_type`, `state`, `grant_type`. Endpoints: full URLs like
  `https://<id-host>/identity/oauth2/{authorize,token,revoke}`. A client-side PKCE absence on a
  custom-scheme redirect with a broad scope is the headline risk — see §5.
- **(b) Exported surface**: every `activity/service/receiver/provider` with `android:exported="true"` **and**
  effective-exported-by-intent-filter defaults, with `permission` / `readPermission` / `writePermission`.
  Flag: exported with **no permission**, `*Debug`/`*Test`/`Secure` components, leaked debug artifacts
  (e.g. `androidx.compose.ui.tooling.PreviewActivity`, `com.<pkg>.test.ui.TestCaseActivity`), and
  `allowBackup` / `usesCleartextTraffic` from `<application>`.
- **(c) Secrets/endpoints**: regex sweep for `AKIA[0-9A-Z]{16}`, `AIza[0-9A-Za-z_\-]{35}`,
  `hooks.slack.com`, `-----BEGIN .* PRIVATE KEY-----`, `firebaseio.com`, `amazonaws.com`, JWTs
  (`eyJ...eyJ...`), and any `client_secret` / `api_key` assignment.

## 4. PITFALLS (learned the hard way — do not skip)
1. **AXML attribute stride = `attributeSize` (almost always 20), NOT the inner `Res_value.size` (8).**
   Attribute record = `ns(4) name(4) rawValue(4) size(2) res0(1) dataType(1) data(4)`. Advance by
   `attributeSize`. Using the inner size walks off into garbage and throws
   `unpack_from requires a buffer of at least N bytes` with a nonsense offset. This is THE classic bug.
2. **Guard nil namespace/name**: chunk indices use `0xffffffff` for "absent" (e.g. the root element has no
   ns). `pool[0xffffffff]` must return `None`, and the renderer must tolerate `None` prefixes.
3. **ARSC type-ids repeat once per resource config** (default + locale/density variants). If you overwrite
   `types[tid]` per chunk you keep the *last/sparsest* variant and resolve almost nothing. **Merge, keeping
   the variant with the most non-empty entries.**
4. **ARSC `FLAG_SPARSE` (type-flags bit `0x01`)** changes the index layout from `uint32 offset` to
   `uint16 idx` + `uint16 offset` (offset is in **4-byte units**, `0xffff` = absent). Handle both or
   sparse-resource APKs return zeros.
5. **DEX `string_ids`** entries are `ULEB128 utf16_length` then `ULEB128 utf8_byte_length` then MUTF-8
   bytes (or a 2-byte length + UTF-16 when the pool's `UTF8` flag bit `0x100` is clear). Do not naively
   `decode('utf-8')` the raw blob; validate lengths. Header offsets: `string_ids_size`@`0x38`,
   `string_ids_off`@`0x3C`.
6. **Some ARSC/format corner cases stay unresolved.** When a parser fails to resolve a ref, report it as
   **UNRESOLVED**, never guess the value. Fabricating a resolved secret/URL is worse than a gap. (Field
   case: a package whose type chunks merge poorly left most string entries unresolved — report it honestly.)
7. **Long 16–48 char mixed-case-alnum strings in obfuscated apps are usually R8 identifiers or obfuscated
   asset filenames, not credentials.** Corroborate with context (neighbour strings, prefix `AKIA`/`AIza`)
   before calling anything a key.
8. **Do not fabricate findings.** Absence of matches = `NO FINDING` + the inventory of what you actually
   inspected, and state the scope of the sweep you ran.
9. **Static analysis only.** Do not send requests to the target's hosts unless the task explicitly authorizes
   live probing; "the redirect is hijackable" is a *static* claim about client config, not a network test.
10. **A `-----BEGIN … PRIVATE KEY-----` hit is nothing until the PEM parses.** Load it with
    `cryptography.hazmat.primitives.serialization.load_pem_private_key`; DEX string pools carry Kotlin/Java
    doc fragments (a one-line 87-byte match reading `-----BEGIN PUBLIC KEY-----` inside a comment block).
    When parsing raises, record `FALSE POSITIVE` with the byte length and the neighbouring strings — never
    "hardcoded private key".
11. **`AIza[0-9A-Za-z_\-]{35}` in a dense constant pool is a public-by-design Firebase/Analytics key.**
    Tell-tale neighbours are device-detection tables (`AFTM`, `AFTT`, `AD_REVENUE`, `AES256_GCM`). Reuse ≠
    escalation, and Google Maps keys are explicitly ineligible on most programs — only a key whose presence
    changes one call's answer is a lead.

## 5. OAUTH CUSTOM-SCHEME VERDICT TEMPLATE
When you find an exported redirect receiver + custom scheme + broad scope:
1. Confirm the redirect component is `exported=true` (any app/browser can launch it with an attacker
   `?code=` / `?error=`).
2. Confirm whether the client generates PKCE (`code_verifier`/`S256` strings) and any `state` handling.
3. State the residual risk honestly: with PKCE-S256 the hijacked code is worthless without the in-memory
   verifier; the exposure that **remains** is (a) unsolicited launches of the exported activity,
   (b) `code_challenge_method=plain` or a token endpoint that does not *require* PKCE, and
   (c) unconfirmed `state` enforcement. Say what is unconfirmed rather than asserting exploitability.

## 6. EVIDENCE FORMAT
Every claim is backed by a raw quote + location: `classes.dex:0x60cf54: https://…/identity/oauth2/token`
or `assets/lids_config.json:0x2: "client_id": "…"`. Keep `entry:hexoffset` — it is the reproducible anchor.

## 7. VERIFICATION
- Render the manifest and eyeball the root `<manifest package=...>` + `<uses-sdk>` — coherent `android:`
  attributes and sane offsets mean the AXML parse is good.
- Resolve one *known* ref (the app label / `app_name`) before trusting other `@ref` resolutions.
- Cross-check a DEX URL hit against a `rawscan.py` hit on the same string (two independent paths agree).

## 7b. REPORTABILITY TRIAGE — a static lead is not a finding

A static sweep reliably produces 3–5 "leads" (exported debug service, leaked
`PreviewActivity`, `usesCleartextTraffic=true`, exported receiver). Established 2026-10-07 on a
3-app engagement: **every one of them was un-reportable**, and the honest answer was NONE.
Decide reportability BEFORE spending budget on write-up:

1. **Does the PoC need a device/emulator?** Component abuse (launching an exported
   activity/service with attacker extras) does. With no device/emulator you can prove only that
   the component is exported — you cannot show impact, and a triager will close it as
   informational / needs-PoC. Say "existence proven, impact unproven" and stop.
2. **Does arguing impact need a decompiler?** A DEX string dump yields the class NAME
   (`Lcom/x/util/DebugGeoFenceIntentService;`) and its action strings — not the method body.
   Without `jadx` you cannot say what the component DOES, so you cannot build the impact chain.
   Do not fill the gap with inference about "what a debug component probably does".
3. **Check the program policy for the class first.** Debug/tooling artifacts are commonly
   Low/Informative; cleartext-traffic belongs to the MITM class, which many programs exclude
   outright (e.g. Logitech's policy: *"attacks requiring MITM or physical access"* OOS). Grep
   the policy for the class before drafting, not after.
4. **The bar:** a reportable lead needs attacker steps + a concrete impact that the triager can
   reproduce *with the evidence you have*. If your best sentence is "the component is exported
   and a malicious app could call it", that is a lead, not a finding — record it as a residual
   with its blocking dependency (device, decompiler, or out-of-scope class) and move on.

Same discipline for a hardcoded credential found in a bundle: a program that excludes
*"API key disclosure without proven business impact"* cannot be satisfied by using the key —
and using it is usually out of scope anyway. Report the class, name the missing proof, submit
nothing.

## 8. SUPPORT FILES
- `scripts/axml.py` — binary AndroidManifest (AXML) parser + renderer (header 0x0003, pool 0x0001,
  resource map 0x0180, start element 0x0102).
- `scripts/analyze_manifest.py` — component/intent-filter/exported/permission extractor, emits JSON tree.
- `scripts/arsc.py` — `resources.arsc` parser (RES_TABLE 0x0002, package 0x0200, type 0x0201; sparse +
  config-merge aware).
- `scripts/dexstr.py` — DEX `string_ids` extractor → TSV.
- `scripts/g.py` — regex search over a dexstr TSV dump.
- `scripts/rawscan.py` — printable-run scanner over every zip entry, emits `entry:hexoffset` evidence.
- `references/logitech-3app-engagement.md` — worked example: 3 Logitech APKs, OAuth config, exported
  surface, and the exact strings that answered each question.
