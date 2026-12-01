# Case study — configcat.com (2026-09-29): verified-clean multi-tenant SaaS

Target: ConfigCat (feature-flag SaaS, self-hosted bug bounty, payouts $5–$2000, report via
`configcat.com/security-report/`). Scope verbatim from `/bounty`: `configcat.com`,
`app.configcat.com`, `api.configcat.com`, `dashboard-api.configcat.com`, `cdn-global.configcat.com`,
`cdn-eu.configcat.com` — 138 subdomains exist (test-*, manager-*, hermes-cdn-*, customer subdomains
like `takeda-app-vc`, `mndyapp`) and every one of them is **out of scope**; only the 6 hosts were
touched. Outcome: **0 reportable findings**, every authorization vector fail-closed.

## Stack / shape

- Cloudflare WAF in front of everything; marketing site static; `app.configcat.com` = Angular CLI SPA
  (`static/main-<hash>.js` + 3 lazy chunks: auth / home / **backoffice**).
- `dashboard-api.configcat.com` = .NET API, errors as RFC9110 `problem+json`.
- `cdn-global|cdn-eu.configcat.com/configuration-files/<sdkKey>/config_v6.json` serve the *public*
  SDK config (SDK keys are public by design — never report their appearance).
- `api.configcat.com` = public Management/API host: `/v1/me` → 401, `/docs` → 302.

## Account provisioning (the part worth copying)

1. mail.tm inbox: `GET /domains` → `POST /accounts {address,password}` → bearer token; `GET /messages`
   to read the activation link. Saved to `probe/mail-cfg.json` / `mail-cfg2.json`.
2. Signup (`/auth/signup`, `#email` + `#password` + consent checkbox + "CREATE ACCOUNT") is guarded by
   **Cloudflare Turnstile**. Two blockers, both fixed:
   - Edge Tracking Prevention blocked storage for `challenges.cloudflare.com` → relaunch Edge with
     `--disable-features=msTrackingPrevention,TrackingPrevention,BlockTrackers,msEdgeTrackingPrevention`
     (same `--user-data-dir` so the profile/storage persists).
   - After clearing `localStorage` the Turnstile callback had already fired, so `window.turnstile`
     existed but no widget rendered; a plain page reload re-rendered it.
   - Poll `document.querySelector('input[name=cf-turnstile-response]').value` until non-empty, then
     click submit. Submitting early produces **no** API call at all (dead-button illusion).
3. Confirmation link opened in the same profile → `/welcome` (page then needed the Turnstile token +
   the signup `integrityToken` still in storage). Login is **not** Turnstile-guarded → all later
   tokens minted with `POST /api/v1/auth/Login {email,password,authenticatorToken:null}` (200 →
   `{accessToken, refreshToken}`), which also solved mid-run 15-minute token expiry.
4. Two orgs, one per account, created via `POST /api/v1/organization/CreateInitial
   {name,evaluationVersion:1,celloUcc:null,awsCustomerId:null,utmCampaign:null}`.
   Signup for a domain that already has an org shows "somebody already created an organization for
   your domain … ask a colleague to invite you" → **no auto-join**, correct behaviour (and both test
   inboxes were on the shared temp-mail domain, so the pre-existing org belonged to another user).

## Endpoint inventory (mined from bundle + observed traffic)

- Read: `/api/v1/accountinfo`, `/api/v1/overview/organization?organizationId=`,
  `/api/v1/overview/product?productId=`, `/api/v1/setting/GetAllForConfig?configId=`,
  `/api/v1/permissiongroup?productId=`, `/api/v1/product/preferences?productId=`,
  `/api/v1/proxy/GetSdkIds?configId=&environmentId=`, `/api/v1/outdatedsdk/HasInProduct|HasInConfigEnvironment`,
  `/api/v1/statistics/GetConfigEnvironmentLastAccessedAt?configId=&environmentId=`,
  `/api/v1/auditLog/GetAllV2?organizationId|configId`, **`/api/v2/settingvalue?configId=&environmentId=`**,
  `/api/v1/product`, `/api/v1/integration` (exists, needs different params), `/api/v1/aws/GetAwsCustomer`.
- Auth/unauth: `/api/v1/auth/Login|saml/login|ExternalLoginV2|OneTimeLogin|VerifyExternalLogin`,
  `/api/v1/account{,/forgotPassword,/resetPassword,/confirmEmail,/resendConfirmationEmail}`.
- Internal staff: `/api/v1/backoffice/*` + `/api/v1/backofficecdn/*` + `/api/v1/backoffice/email/*`
  (GetUsers, GetUserDetails, GetInvitationDetails, GetOrganizations, Promote, DeleteUser, Disable2FA,
  PreventUserCleanup, RegenerateApiKeyData, RedirectToSinkHole, invoices, ListLogs, GetCdnStorages) —
  role constants `bcfonok` / `bcfonokreadonly` visible in the bundle.
- Bundle extraction that worked: `this.url\s*=\s*[`"']([^`"']+)[`"']` for service bases, plus
  backtick method literals (`+`/GetUsers``) and route arrays (`['/product', a, 'members']`).

## Results matrix (both directions, plus UUID control)

| Row | Result |
|---|---|
| Unauth reach | `/api/v1/organization|subscription` 401, `account`/`saml/login` 405-on-GET, CDN traversal 403/400 |
| CORS | `dashboard-api` sends no CORS headers; `*` only on the public API/CDN (no credentials) |
| Secrets in bundle | only public-by-design keys (SDK key, Amplitude, Turnstile site key, Sentry DSN, GA/GTM) |
| Cross-tenant read (14 id-taking endpoints, T1↔T2) | **404 `Resource not found`** every time; random UUID also 404 |
| `/api/v2/settingvalue` cross-tenant | 404 |
| Internal `/api/v1/backoffice/*` with normal token | **403 `Forbidden`** (app-level) — all methods |
| Audit log | **402** (`Limitation:7`) = paid feature, untestable on the free plan |
| Stored XSS | 0 `innerHTML` and 0 `bypassSecurityTrust*` in app chunks (only Angular internals/TinyMCE); payloads in URLs/WAF-blocked |
| Signup email enumeration | `400 "Username '<email>' is already taken"` — Turnstile-gated, informational only |
| Internal admin routes/method names shipped in public bundle | informational; program excludes info/source disclosure |

Not tested (stated as a gap in the report, not claimed as clean): intra-org RBAC with an invited
restricted member, SSRF via `/api/v1/integration` webhooks, login rate limiting (policy forbids load
tests). An honest "verified-clean + here are the two classes we could not reach" is the right output.

## Reusable probe shape

`probe/auth2.py` (login/refresh helper keyed per account file) → `probe/idor-ids.py` (collect each
tenant's org/product/config/environment ids from `accountinfo` + `overview/product`) →
`probe/idor-matrix*.py` (baseline / cross-tenant / random-UUID in one run, printing
`code + len(body) + body[:180]`). Parser trap found here: reading the status from the last line of
`curl -w "\n%{http_code}"` output yields an empty body path when a token expires, and a guard like
`i > 0` instead of `i >= 0` returns `"?"` for every row — that looks exactly like a network outage.
