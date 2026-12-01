# Hardcoded-credential triage in JS bundles

Companion to this skill's JS-bundle mining workflow. Turns "I found a key in the bundle" into a
defensible verdict. Written after a Logitech engagement (logiq.logitech.io / circle.logi.com /
sync.logitech.com) where the ONLY real hardcoded credential in ~14 MB of bundles was one Workato
API token, and **nothing was reportable**.

## The gate that decides everything

Most mature programs (Logitech/H1 among them) state a policy line like:

> **"API key disclosure without proven business impact" = OUT OF SCOPE.**

Read it literally. It means **disclosure alone is never a finding**. Before you spend any time
packaging a leaked key, answer three questions in writing:

1. **Is it actually a credential** (grants access/action), or a public-by-design identifier?
2. **Where would you have to send it** to prove impact — is that host in scope?
3. **Are you permitted** to use it (RoE: many engagements forbid using discovered credentials and
   forbid non-GET verbs)?

If (2) or (3) is no, the candidate is **NOT REPORTABLE**, regardless of how juicy the key looks.
Write the missing proof out as a documented gap — that is the deliverable — instead of attempting it.

## Triage table — public-by-design, DO NOT REPORT

| Value | Why it is not a credential |
|---|---|
| OAuth `client_id` / `clientId` in a SPA (auth-code + PKCE) | Public by design, RFC 6749 §2.1 / RFC 7636. No secret exists to leak. |
| AWS Cognito `userPoolId`, `userPoolWebClientId` / app-client IDs, identity-pool IDs | Inherently public in browser apps. Not secrets. Valid ones still look like `us-west-2_cDrqcC2md`, `6cde6vb781teigpljr75874s62`. |
| reCAPTCHA **site** key (`6L…`) | Site keys are rendered into the page by design. Only the *secret* key matters. |
| Sentry DSN (`https://<32hex>@oNNN.ingest.sentry.io/NNN`) | Public by design; write-only ingest. The finding is *serverside* PII in the DSN payload, not the DSN. |
| Amplitude / Segment **write** keys, PostHog `phc_`, Datadog client token | Client-side ingest keys, public by design. |
| Google Maps JS API key (`AIzaSy…`) | Embedded in every Maps page by design. Only an *unrestricted* key with billed APIs enabled is a (low) finding. |
| GTM container (`GTM-XXXX`), Adobe Launch property id, PushAlert/Interdeal `sitekey`, Novu `appId`, TipTap `appId`, Fullstory `orgId`, Algolia **search** key | Public widget/tenant identifiers. |
| Bitmovin/Bitdash player licence key (a UUID) | A *licence* key, not an authorisation credential; domain-locked and shipped in every player. No security impact. |
| Firebase `apiKey` + `authDomain` | Public by design; the finding starts at Firestore/RTDB rules. |
| Internal/staging hostnames (`dev-*.np.corp.io`, `sandbox-*`, `*.vc.corp.io`) and internal UUIDs (connector IDs) | Info disclosure with no demonstrated access. Inventory only. |
| Vendor-template config on a hosted docs portal | A ReadMe.io-style `dev.<brand>.com` bundle carries **ReadMe's own** amplitude/sentry/recaptcha values, not the brand's. Verify ownership before ever attributing. |

## DO look harder at these (real credential shapes)

| Pattern | Class |
|---|---|
| `API-TOKEN`, `X-API-Key`, `Authorization: Bearer <literal>` **hardcoded in the client** | CWE-798 |
| Long random hex/base64 assigned to `*Token`/`*Key`/`*Secret` and then attached to a request header | CWE-798 → CWE-200 |
| Third-party gateway token (Workato `apim.workato.com`, Zapier, Make webhooks, Twilio SID+auth) | CWE-798, often high-impact if the workflow writes to CRM/ticketing |
| `Basic` creds inside a URL (`https://user:pass@host`) | CWE-798/CWE-522 |
| Server-side secret leaking into the client build (`sk_live_`, AWS secret, PEM) | CWE-798/CWE-321 |

Verbatim example of a *real* one — a case-creation gateway token, sent as `API-TOKEN`:

```js
this._caseCreationUrl="https://apim.workato.com/web-to-case-v1/prod/circle",
this._caseCreationApiToken="be2f17f6e00d68557192efbad585ae8f09655d7c7fb3711c3be118c811e9a228"
// ...usage:
var i=new o.Headers,a=this.config.caseCreationApiToken;
a&&i.append("API-TOKEN",a);
var s=this.http.post(r,n,{withCredentials:!1,headers:i}).timeout(6e4)
```
Verdict here: genuine **CWE-798**, but impact proof = a `POST` using the token to an
**out-of-scope third-party host** + use of a leaked credential → forbidden by RoE →
**NOT REPORTABLE**. Eligible *only if* the program confirms the gateway call counts as in-scope impact.

## Per-candidate write-up template (what the parent/user actually wants)

For every candidate, emit exactly this:

```
Value:        <verbatim string>
File:         <path> (bundle + webpack module id if known)
Usage:        <verbatim code showing how it is sent — header name, verb, destination>
CWE:          CWE-798 / CWE-200 / ...
Impact path:  <what an attacker would do with it>
Proof needed: <the exact request that would demonstrate impact>
Provable without an account?  yes|no — and is it *permitted*?
Verdict:      REPORTABLE | TIDAK LAYAK DILAPORKAN (reason)
```

The "provable without an account vs needs an account" column is the one people skip. An
unauthenticated gateway token is *technically* provable without an account but may be *forbidden*;
a good write-up states both, and says which is the blocker.

## Regex discipline (a real false negative from this engagement)

A fixed-length key regex **silently misses placeholders and stubs**:

- Pattern `AIza[0-9A-Za-z_\-]{35}` did not match the shipped literal `` X=`AIzaSy...ROqs` `` — an
  **elided/redacted key** (8 chars + `...` + `ROqs`) that looks alarming in a `grep` but is worthless.
- Same class: Angular CLI dev builds emitting `buildNumber:'develop-2177'` (a build stamp, not a secret),
  and `algoliaIndex:"readme_search_v2"`.
- → Always (a) run a **loose** variant (`AIza\w{0,45}`, `[A-Za-z0-9+/]{40,}`) alongside the strict one,
  and (b) **validate the regex against a known-present sample** before trusting a nil result. A regex
  that matches nothing looks identical to "clean".
- Treat any value containing `...`, `<`, `>`, `your_`, `xxx`, `CHANGEME`, `TODO`, `{{` as a placeholder.
- Also sweep for `develop`/`dev`/`staging` build stamps — they fingerprint the deployed bundle but are
  not findings.

## Reading auth contract out of a minified Angular bundle

Angular bundles keep a `ConfigService` that switches on `window.location.hostname.split(".")[0]`.
That single `switch` gives you the whole environment map (prod/staging/preview/debug) and every base
URL. Pair it with the `Headers` appends in the HTTP services to get the token scheme (`LIDS <token>`,
`API-TOKEN`, `authorization`) and any unauthenticated PUT surfaces (e.g. S3 presigned-less uploads with
`x-amz-acl: bucket-owner-full-control`) — the bucket name is then an untested **lead** only, because
proving it means active testing against an out-of-scope `*.amazonaws.com` host.
