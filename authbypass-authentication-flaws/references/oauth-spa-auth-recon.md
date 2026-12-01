# Recon-ing a modern OAuth / magic-link auth service (SPA-backed)

Playbook for mapping the attack surface of a dedicated auth host
(e.g. `authentication.target.com`) that fronts an OAuth2 flow with a JS SPA.
Goal: quickly find the real endpoints, decide if ATO surface exists, and
pivot fast if the flow is hardened instead of grinding a dead end.

## 1. Fingerprint the auth host

```bash
curl -s -D - "https://authentication.target.com/" -o /dev/null
```
Read the headers, not just the body:
- `access-control-allow-origin` / `access-control-allow-credentials` — note which Origin it echoes.
- `content-security-policy` with `report-to` / `reporting-endpoints` — the report URI
  (`/v1/csp-report`) leaks the API version prefix (`/v1/`).
- `Server` / `Via: ... cloudfront` — CDN in front; root `/` is often just a 404.

## 2. Probe common auth paths (threaded, ~35 guesses)

Feed a wordlist of `/v1/oauth/token`, `/v1/wauth2/access_token`, `/login`,
`/login/email`, `/authorize`, `/.well-known/openid-configuration`,
`/v1/{password-reset,forgot-password,otp,verification-code,registration,me}`,
`/openapi.json`, `/swagger.json`, `/robots.txt`, `/metrics`.
Keep only non-404. A `405 Method Not Allowed` on a path = endpoint EXISTS,
just needs POST — that's a positive hit, not a miss.

## 3. Find the SPA and rip endpoints from its bundle

The login UI is usually a JS SPA. Hit an error/login page and grep asset refs:
```bash
curl -s "https://authentication.target.com/login/error?e=test" \
  | grep -oiE 'src="[^"]+\.js"|href="[^"]+\.css"'
```
That reveals e.g. `/oauth2app/assets/index-XXXX.js`. Download it and extract
routes/paths:
```bash
grep -oiE '`/[a-z0-9/_${}.:-]+`|"/[a-z0-9/_.:-]+"|/v[0-9]+/[a-z0-9/_.-]+' index-XXXX.js \
  | tr -d '`"' | sort -u | grep -viE '\.(svg|png|css|woff|js|ico)$'
```
Minified Vite/webpack bundles often yield only relative route paths
(`/login/email`, `/login/change-account`, `/logout`) — that alone tells you the
flow shape (here: **email magic-link / OTP**, no classic password).

## 4. Find client_id + redirect_uri from the CONSUMER site, not the auth host

The auth host won't hand you a valid `client_id`. The main product site embeds it
in its Next.js/inline config. Grep the homepage:
```bash
curl -s "https://target.com/" \
  | grep -oiE 'client_id[=:"][a-z0-9_-]+|redirect_uri=[^"&]+|[a-z]+\.target\.com/[a-z0-9/_?=&.-]*authorize[^"]*'
```
Watch out: a site may embed MULTIPLE OAuth configs (e.g. a govt tax-authority
`authorize` URL). Pin the one whose host is the target's own auth service.

## 5. Test redirect_uri validation (open-redirect / ATO primitive)

With the real `client_id` + the registered `redirect_uri` as baseline, replay
`/login?client_id=...&redirect_uri=<X>&response_type=code&scope=...` for each `<X>`:
```
https://target.com/                 (legit-but-not-registered)
https://target.com.evil.com/        (suffix)
https://evil.com/                   (unrelated)
https://target.com@evil.com/        (userinfo trick)
https://sub.target.com/             (sibling subdomain)
```
- All → `/login/error?e=invalid_parameters` = **strict allowlist, no open redirect.** Move on.
- Any non-registered value accepted / 302 to attacker host = **auth-code leak → ATO.** High severity.

## 6. Anon/guest token — check but don't over-claim

Endpoints like `POST /v1/oauth/token` with an empty `{}` body sometimes return
`{"access_token":"..."}` with NO credentials. This is usually a **guest/anon
token** for public catalog browsing — verify its reach before calling it a bug:
replay it as `Authorization: Bearer <tok>` against a real API
(`restaurant-api`, consumer/order/user endpoints). If it's 401 everywhere
sensitive, it's by design. Only a finding if it reaches data it shouldn't
(over-permissioned → IDOR/BOLA).

## 7. When to declare "auth hardened, pivot"

If ALL of these hold, stop grinding the login flow and pivot to other in-scope
surface (nuclei exposures sweep, admin panels, IDOR on APIs):
- redirect_uri allowlist strict (step 5 all rejected)
- CORS only echoes the vendor's own domains (step 1)
- flow is OTP/magic-link (no password → no classic reset-token / host-header ATO)

Residual auth surface still worth a look even on a hardened flow:
- **user enumeration** on `/login/email` (different response for registered vs not)
- anon-token privilege scope (step 6)
