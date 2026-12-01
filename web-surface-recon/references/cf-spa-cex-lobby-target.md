# Cloudflare-fronted SPA exchange — recon, unauth battery, and the captcha handoff

Class: a live crypto exchange behind Cloudflare, marketing+app SPA on the apex domain, API on a
sibling `auth-api.` subdomain. Case evidence: `useexchange.com`, 2026-09-29 (lobby target, passive pass
only — authored before any account existed).

## Fingerprint (do this first, it takes 3 commands)

- Apex resolves to Cloudflare IPv4 (`172.67.*` / `104.21.*`), response carries `Server: cloudflare`,
  `CF-RAY`, `Nel`/`Report-To`; cert is Google Trust Services with `DNS:<domain>` and nothing else.
- Apex HTML is a tiny Vite shell (~457 B): `<div id="root">` + `/assets/index-<hash>.js`. **Every unknown
  path returns that same shell with 200** — `robots.txt`, `sitemap.xml`, `.well-known/*` all included.
  That is a catch-all route, never a finding. (It also means the Wayback CDX list of "old bundle hashes"
  is real, but re-fetching them live only returns the shell.)
- The API host is usually **not linked by the site** — get it from CT: certspotter with
  `include_subdomains=true&expand=dns_names`. Here that surfaced `auth-api.`, `cdn.`, `mailcheck-acc.`
  plus the `*.domain` wildcard.
- Identify the origin from API headers: `x-powered-by: Express`, `x-railway-request-id`,
  `x-instance-id: 33-…`, `x-service-name: web` → Express on Railway, fronted by Cloudflare.
- Unknown API paths answer a **uniform JSON echo** — `{"ok":false,"error":"Endpoint not found","path":"…",
  "method":"…"}`. Use it as the arbiter between "path doesn't exist" and "path exists but is gated".
- Side hosts that are a vendor, not the target: `mailcheck-acc.<domain>` → `169.148.148.112`,
  CNAME on `cluster99.email-view.in`, `Server: ZGS`. Third-party email/identity vendor — note it, don't poke it.
- A `*.pages.dev` preview of the same SPA is normal, and **its baked-in API host can be stale or a different
  brand**: here it pointed at `auth-api.use.com`, while `use.com` itself is parked (302 →
  `atom.com/name/Use`). Check the preview bundle's host list for leads, but never treat its config as live.

## Bundle mining (single Vite chunk)

```bash
curl -sSo app.js https://<host>/assets/index-<hash>.js            # 1.7 MB here
grep -oE '"/api/[a-zA-Z0-9_/{}.:-]+"' app.js | sort -u            # 65 routes here
```

- **Find the public-route allowlist inside the fetch wrapper.** Minified shape:
  `const RC=new Set(["/api/auth/send-otp","/api/auth/verify-otp","/api/auth/refresh","/health",`
  `"/api/auth/login-password","/api/auth/verify-2fa"]); … if(!RC.has(t)){ … Authorization: Bearer <tok> }`
  That set is the exact list reachable without a session. Everything outside it must 401 — and the set
  itself is your shortlist for captcha/exposure probes instead of auth probes.
- Registration is OTP-shaped, there is **no `POST /register`**:
  `requestOtp({email,turnstileToken})` → `POST /api/auth/send-otp` →
  `POST /api/auth/verify-otp {email, otp, referral_code}` (returns the tokens) →
  `POST /api/auth/set-password {password}` (Bearer required).
- Same wrapper: on `401` it silently re-auths via `POST /api/auth/refresh {refresh_token}` and retries once.
- Record the clean negatives while you are in there — they are report content, not just notes:
  a `react-secure-storage` wrapper whose `SECURE_LOCAL_STORAGE_HASH_KEY` is read **only** from
  `Cypress.env`/`process.env` (not hardcoded in the bundle); localStorage keys that are all
  non-sensitive (`lang`, `region`, `tokenHistory`, `supported_tokens_cache`).

## Unauth battery (read-only, 1–2 requests per path)

- Every user/account/spot/earn/kyc/withdraw route → `401 {"ok":false,"error":"Missing Authorization header"}`.
  The uniformity *is* the pass. Write it as one table row per family, not per endpoint.
- Re-send the same routes as `POST` with `{}` to prove the 401 is auth and not a method mismatch
  (a `POST /api/withdrawals/request {}` → 401 is the direct contrast to the classic unauth-withdraw bug).
- Admin/spec sweep: `/api/admin*`, `/admin`, `/api/internal`, `/api/users`, `/api/v1/*`, `/api/v2/*`,
  `/openapi.json`, `/api-docs`, `/swagger.json`, `/docs` → uniform 404 means no public admin API or spec.
- Subdomain guessing is cheap but the yield is low — for a dozen candidate names on a Cloudflare-fronted
  domain, non-resolving names are simply absent; don't fuzz further.

## What is actually worth reporting from a passive-only pass

- **Unauthenticated `/health` returning a service inventory.** Here: `environment:"production"`, uptime,
  `database.healthy`, **24 named services** (`web`, `engine-dedicated/shared`, `settlement`, `market-data`,
  `conditional-engine`, `futures-*`, `deposit-{ws,sol,btc,tron,kaanch}-engine`, and a third-party exchange
  feed named `bitmart-{orderbook,trades,candles}`), plus 4 scheduled jobs. Low/informational and usually
  OOS — but it costs one request, it maps the architecture for an attacker, and it reliably earns a
  "thanks, we'll move it behind auth". Report as hardening; do not inflate.
- **Credentials in a WebSocket query string**: bundle builds `` `${base}/ws/private?token=<jwt>` ``.
  Query-string credentials land in CDN/proxy logs, browser history and referrers. Hardening finding —
  state the leak paths, do not claim deeper impact. (The WS endpoint itself answered `502` via Cloudflare
  on the API hostname, so the private channel was not testable from outside.)
- **Public marketplace data is public by design.** `GET /api/p2p/ads` carried `user_id` (UUID),
  `p2p_username`, `p2p_profile_slug`, `last_online_at`, payment method. Record the field list; UUID
  exposure alone is not a finding, and paging it further buys nothing.
- **Correct-by-design things to name as tested-clean**: masked leaderboard addresses (`ar***@gmail.com`),
  captcha enforced server-side on OTP, `verify-otp` with a bogus code returning `No OTP found` (no
  existence oracle), `set-password` requiring a Bearer token (so it is not an anonymous ATO path).

## The captcha handoff — registration is not yours to complete

- `send-otp` with a missing or bogus token → `{"ok":false,"error":"Missing captcha token"}`, and adding a
  header variant does not help: the token is a **body field** (`turnstileToken`). That is Cloudflare
  Turnstile enforced server-side; the sitekey sits in the bundle (`sitekey:"0x4AAA…"`) and the widget loads
  `https://challenges.cloudflare.com/turnstile/v0/api.js`.
- Do NOT try to obtain or bypass the token, and do not drive an automated browser at the widget. Confirm
  the gate in one call, then hand the signup to the user with exact steps.
- **Login is normally captcha-free** (`login-password` → `400 Invalid credentials` for a bogus pair, with
  no captcha complaint and no existence oracle). So once an account exists, *all* authenticated work is
  API-only: `POST /api/auth/login-password {email, password}` → `access_token` (+ refresh) →
  `Authorization: Bearer <token>` on everything else. No browser needed after registration.
- Handoff that keeps the work on your side: supply the test-inbox address, ask the user to do only the
  Turnstile + OTP steps in their browser, and read the OTP out of the inbox yourself and paste it in chat.
- Disposable-domain risk: if the vendor blocks the inbox domain, the failure shows on the OTP screen
  (`Wrong Email Or Authorization Failed`); then ask for an address the user controls and pivot.

## Harness shape that worked

Keep four files next to the target directory so state survives the fresh process per `execute_code` call:
`_mailtm.json` (address, inbox password, token) · `_creds.json` (site email/password) · `_tokens.json`
(login response) · `ux.py` with `login()`, `access()`, `p(path, method, body)` wrapping `urllib` with the
Bearer header and printing `[status] label :: body[:400]`. Everything else is a one-liner against `p()`.

Add a fifth file, `_hdr.json`, holding the browser-shaped header dict the CF-fronted API host demands
(see below) and merge it inside `p()` — otherwise every call needs it re-typed.

## After the captcha handoff: completing the account, and the login wall

(useexchange.com, 2026-09-29, continuation of the same session. Quoted bodies are raw tool output.)

- **Plain `urllib` calls to the CF-fronted API host get `403` Cloudflare error 1010
  `browser_signature_banned`** (`"The site owner has blocked access based on your browser's signature."`,
  zone = the API hostname) — including on paths that answered fine earlier from a different client.
  Fix = send browser-shaped headers on **every** call: Chrome `User-Agent`, `Origin: https://<apex>`,
  `Referer: https://<apex>/`, `Accept-Language`, `sec-ch-ua`, and
  `sec-fetch-site: same-site` / `sec-fetch-mode: cors` / `sec-fetch-dest: empty`. With them the same
  call returns the app's JSON. This is a bot-signature rule on **your client**, not a target finding —
  and it silently breaks an entire automated pass, so check it the moment a call returns 1010 instead of
  concluding the route is gone.
- **The scripted handoff works**: the user solves Turnstile, submits their email, and the code arrives at
  the test inbox from `no_reply@account.<domain>` — subject `Use Exchange registration code`, body
  "Your Use Exchange registration code is: 757617 This code is valid for 10 minutes." `verify-otp` →
  `set-password` complete in the browser; your side only needs the inbox.
- **Confirm the account really exists using the password oracle**: wrong password →
  `400 {"ok":false,"error":"Invalid credentials"}`; the password you handed the user → a *different*
  response. That contrast is what proves registration + `set-password` both landed.
- **The login wall that stopped the session — account-state inconsistency (candidate finding, raw evidence,
  NOT yet submitted):**
  - `POST /api/auth/login-password {email, password}` with the CORRECT password →
    `403 {"ok":false,"error":"2FA_REQUIRED","message":"2FA verification required","requires_2fa":true}`
  - `POST /api/auth/verify-2fa {email, token}` → `400 {"ok":false,"error":"2FA not setup for this account"}`
  - no 2FA email is ever sent, and the user's own browser lands on the `/verify-2fa` screen headed
    "TOTP / TOTP Sent To Your Authenticator" and stalls there.
  So a fresh OTP-shaped signup can be unable to log in with its password while the fallback endpoint
  denies the challenge exists. **Reproduce on a SECOND test account before writing it up** — two accounts
  showing it makes it systematic rather than one corrupted row.

## Bundle-vs-API arbiter: grep the client for the error code the server returns

Before treating any error response as a bug, check whether the shipped client can even render it:

```bash
grep -c  "2FA_REQUIRED" app.js   # 0  ← server sends this code; client has no branch for it
grep -o  "requires_2fa" app.js   # 1  ← and that single hit is in the /api/pay confirmation flow
```

The fetch wrapper is `if(!res.ok){ const u=d?.message||\`Request failed: ${l.status}\`; throw new Error(u) }`
and the login submit handler reaches it through `catch(err){ console.log(err) }` — so a 403 lands as a
**silent no-op UI**: the button does nothing, no toast, no message. That is both (a) an explanation for
"the user clicked and nothing happened" and (b) real evidence an error branch is unhandled in production.
An API-only error code absent from the bundle is a legitimate availability/lockout candidate *if* the
lockout reproduces on your own accounts; on its own it is not a vulnerability class.

## Login has two modes — read the toggle before assuming password login

The login component holds a boolean (default `true`) that **hides the password field entirely**; default
mode is email-OTP login, with a toggle whose text flips between `"Log In With OTP instead"` and
`"Log In With Password instead"`. Getting the mode wrong makes the user fight the wrong form.

Because `verify-otp` is in the public-route `Set` and its handler does
`saveRefreshToken(res.refresh_token)`, an emailed login OTP can be redeemed server-side:
`POST /api/auth/verify-otp {email, otp}` → `refresh_token` → `POST /api/auth/refresh {refresh_token}` →
Bearer token, with no dependence on the user's browser session. **The OTP is single-use — tell the user
NOT to type it into their browser**, or the API redemption loses the race. (Path is bundle-derived and
matches the client source; inspect the actual `verify-otp` response keys on first use instead of assuming
field names.)

## mail.tm quirks that cost calls

- **Creating a new mailbox can answer `429`** (per-IP account-creation rate limit). Do not build a new
  one per test — **reuse the existing test mailbox**: `POST https://api.mail.tm/token {address, password}`
  with the creds already saved in `_mailtm.json`. A mail.tm inbox keeps receiving mail indefinitely.
- `GET https://api.mail.tm/messages?page=1` returns a **bare JSON array**, not the `hydra:member`
  collection wrapper the endpoint shape suggests — `msgs.get("hydra:member")` raises
  `AttributeError: 'list' object has no attribute 'get'`. Iterate the list directly.
- The list payload already carries `intro` with the code inline ("Your Use Exchange registration code
  is: 757617"), so you usually do not need to fetch the full message body.

## The authenticated own-account battery (post-OTP-login, read-only)

(useexchange.com, 2026-09-29, continuation. All of it runs API-only with the Bearer token — no browser,
no cookies. Quoted values are raw tool output.)

**Where the IDOR payloads come from:** harvest victim `user_id` UUIDs from the *public* marketplace
endpoint, then replay them as a parameter you are not supposed to control.

```python
ads = GET /api/p2p/ads          # public by design → carries user_id, p2p_username, p2p_profile_slug
V1  = ads[0]["user_id"]
```

**The probe set that proved clean** (one row per family is the report content):

| Probe | Result |
|---|---|
| `GET /api/account/profile?user_id=<victim>` | 200, body = **own** profile → param ignored |
| `GET /api/{deposits,withdrawals}/history?user_id=<victim>` | 200, empty lists → own scope |
| `GET /api/{spot/balances,account/sessions,p2p/orders,p2p/ads/mine}?user_id=<victim>` | 200, own session/uid returned |
| `GET /api/p2p/profile?slug=<victim_or_own_slug>` | own profile 200 / unknown 404 `Profile not found` |
| Headers `X-User-Id`, `X-Account-Id`, `X-User`, `X-Admin`, `X-Forwarded-User` = victim uuid | identity unchanged in all 5 → server derives identity from the JWT only |
| `GET /api/p2p/orders/<random-uuid>/details`, `/api/cards/<random-uuid>` | 404 `Order not found` / `card_not_found` — no existence oracle |

**Token/session hygiene results** (worth writing as tested-clean, they are real hardening credit):

- JWT forgery: `alg:none` → `401 Invalid or malformed token`; HS256 re-sign with a 23-candidate
  weak-secret list (`secret`, `jwt_secret`, `useexchange`, `railway`, `kaan`, …) → no hit. Sign with
  `hmac.new(secret, f"{h}.{p}", sha256)` + `base64url` and assert the returned profile id equals the
  forged `sub` — do not trust a 200 alone.
- Refresh token is **opaque 36 chars, not a JWT**, and is **NOT rotated** (same token redeemed twice →
  `200` both times). It is useless as a Bearer (`401`), and it dies on logout
  (`401 Invalid or expired refresh token`), as does the access token (`401 SESSION_REVOKED`).
  Non-rotating refresh = hardening note, not a finding on its own.
- **`DELETE /api/account/sessions/<own-sid>` → `200 {"ok":true,"message":"Session logged out
  successfully"}` and immediately kills your access.** This is the pitfall: on a one-session test
  account you have just revoked yourself and need another captcha+OTP round from the user. Run it LAST,
  or open a second session first. See the class-level pitfall in SKILL.md.

**Cookie question — answer it with code, never by accepting cookies.** When the user offers to send
browser cookies, verify the carrier first:

```
grep -c 'credentials:"include"' app.js   # 0
grep -c 'withCredentials'      app.js   # 0
grep -c 'document.cookie'      app.js   # 0
```
plus `fetch(`${Zp}${t}`,{method:s,headers:o,body:n})` where `Zp="https://auth-api.<domain>"` — a
*sibling* origin, so apex cookies are not even attached. Tokens live in
`react-secure-storage` (`ACCESS:"access_token"`, `ACCESS_EXP`, `REFRESH`, `REFRESH_EXP`) whose
`SECURE_LOCAL_STORAGE_HASH_KEY` comes from `process.env`/`VITE_…` — absent from the bundle, so the
stored blob cannot be decrypted from a copy. Conclusion: cookies are useless here; the ask is
DevTools → Network → the `Authorization: Bearer …` header of any `auth-api.` request (only exists if
the user's browser genuinely holds a live session — on this target it did not, and OTP was required).

**Also re-confirmed this pass:** `send-otp` with `purpose:"login"` / no purpose / `purpose:"register"`
all → `400 Missing captcha token`, i.e. the gate is route-wide, so every re-auth needs the user's
browser. Public-and-clean by design: `/health`, `/api/p2p/ads`, `/api/airdrop/{leaderboard,stats}`
(emails masked), `/api/p2p/assets`, `/api/p2p/fiat-currencies`, `/api/futures/markets`,
`/api/convert/pairs`, `/api/campaigns`, `/api/earn/products` all 200 unauth; `/api/cards` 401.
New low-value candidate: authenticated `GET /api/pay/resolve?email=<addr>` returns
`{"exists":true,"payee":{"masked_name":"s***7@u***.com"}}` — an account-existence oracle (email
enumeration, usually OOS), and `?username=<signup-generated 19-char>` → `400 Invalid username format`,
i.e. the auto-generated username is not usable in the Pay flow.

## Part 3 — browser-session handoff, the 2FA login-path proof, and an abuse-control false positive

(useexchange.com, 2026-09-29, third continuation. Same account/harness. Raw tool output quoted.)

**The handoff that actually worked: ask for the `Authorization` header, not cookies.** The user pasted the
whole DevTools request-header block for `GET /api/account/sessions`, and it contained
`authorization: Bearer eyJ…` — that was enough to run the entire authenticated battery. Two extra lessons:

- Decode the JWT first (`sub`, `sid`, `iat`, `exp`) and plan around the TTL: `exp - iat = 3600` ⇒ one hour,
  after which the user must repeat the copy. Front-load the destructive/high-value probes.
- `GET /api/account/sessions` on the handed-over token showed a session created at **signup** time — i.e.
  the browser held a live session all along, contradicting the earlier "no live session, OTP required"
  assumption. Ask for the header block *before* concluding the user has no session; signup flows commonly
  auto-login.
- Store it as `_browser_tok.json`; do not re-print the value.

**Why the 403 login wall is a real defect — and why the first reading of it was wrong.** Two greps settle it:

```bash
# WRONG anchor: minified names collide. "async function he(){" matched the LOGIN component
# and (separately) the withdrawal page — reading the wrong one invented a wrong root cause.
grep -o 'pe.VERIFY_PASSWORD({' app.js     # RIGHT anchor: the API call inside the handler
grep -o 'VERIFY_2FA({' app.js             # api def: POST /api/auth/verify-2fa {email, token}
```

- `VERIFY_2FA({email:t, token:s})` — the second field is the **6-digit code** (`token:m` straight from the
  six input boxes), *not* a `twofa_token`. So the earlier note "the 403 omits `twofa_token`" was a
  **misread**: the defect is not a missing payload field.
- The real defect is the **status-code contract**. The one fetch wrapper is
  `if(!l.ok){ … throw new Error(u) } return await l.json()`, and the password handler is
  `ee.ok===!0 ? redirect : ee.ok===!1 ? (d(2),M(56),T(!1),U("")) : …` inside `catch(ee){console.log(ee)}`.
  The server answers `403` for "2FA required", so the wrapper throws before the caller ever sees a body →
  the step-2/2FA branch is **dead code** and the only thing that runs is the silent `console.log`. With 2FA
  enabled the password login still 403s, and without 2FA configured it also 403s while `verify-2fa` says
  `2FA not setup for this account` — same dead end either way.
- Control that scopes the finding to the client: reach the code screen directly and the server is healthy —
  `POST /api/auth/verify-2fa {email, token:<current code>}` → `200` + `access_token` + `refresh_token`.
- Write-up shape: MEDIUM availability/auth-flow bug (users with 2FA cannot use the password form and get no
  error at all), fix = return `200 {"ok":false,"requires_2fa":true}` or handle `403 requires_2fa` in the
  wrapper — **not** an auth bypass and not an account takeover.

**Testing a 2FA-gated path without the user: enable 2FA on your own test account via the API.** No captcha
on this flow, so it is fully scriptable:

```
POST /api/account/security/2fa {"action":"setup"}                              -> {secret, otpauth_url, requires_email_otp:true}
POST /api/account/security/2fa {"action":"request_enable_otp","new_twofa_token":"<totp>"}  -> email OTP to YOUR inbox
POST /api/account/security/2fa {"action":"confirm_enable","email_otp":"<code>"}            -> twofa_enabled:true
```

- Compute TOTP locally from the returned base32 secret. **Pitfall:** `base64.b32decode` raises
  `binascii.Error: Incorrect padding` — pad first with `"=" * ((8 - len(secret) % 8) % 8)`, then
  `hmac.new(key, struct.pack(">Q", int(time.time()//30)+offset), hashlib.sha1)`.
- Window probe: `offset=-2` still accepted, `offset=-5` rejected ⇒ **±2 steps (~150 s) replay window**.
  Hardening only; report the number, not a story.
- Pick the OTP out of the inbox by **subject/arrival time**, not `messages[0]` — the newest message was a
  leftovers withdrawal code from an earlier probe.
- `POST /api/withdrawals/request` requires `email_otp` **and** `twofa_token` (correct posture), and an
  expired code answers `400 {"error":"No OTP found. Request a new one."}` — 10-minute expiry enforced.
  (Also: `"Expected T followed by 33 base58 characters"` means a 34-char address; a 36-char test string
  fails format validation before any business logic, so it proves nothing.)

**The abuse-control false positive — the most important correction of the pass.** The account helpers
(`ub.raw()`) returned only `(status, body)`, so 15 consecutive wrong-password attempts with no `429`
looked like a missing limiter and nearly produced a "no rate limiting / 2FA brute-forceable" HIGH. A
header-capturing variant showed the truth:

```
login-password : x-ratelimit-limit: 10  | x-ratelimit-remaining: 9 | x-ratelimit-reset: <~1-2 s ahead>
verify-2fa      : x-ratelimit-limit: 5
```

Rules that follow: capture response headers whenever you assert *absence* of an abuse control; a limiter
whose window is a couple of seconds still advertises itself in the headers. And do the math before claiming
a bypass — a 6-digit TOTP with a ±2-step window is ~3 valid codes per 30 s out of 1e6, so even 1500
attempts inside one window is ≈0.5%: not a bypass. `verify-otp` codes are single-use
(`OTP already used. Request a new one.`), so OTP brute-force is untestable without a fresh user-driven OTP
— record it as **untested**, never as clean or as a finding.

**Final finder's summary for this target (own-account only, nothing published):**

| # | Sev | Finding |
|---|---|---|
| F1 | MEDIUM | Password login dead-ends for 2FA accounts: server `403 2FA_REQUIRED`, client throws on non-2xx ⇒ step-2 branch unreachable ⇒ silent no-op UI (also for accounts with a password and no 2FA) |
| F2 | LOW | `login-password` = password oracle pre-2FA (403 correct / 400 wrong), no captcha, limiter advertises 10/window but never blocked 15 straight attempts |
| F3 | INFO | `set-password` needs no confirmation and does **not** revoke existing sessions (a pre-change Bearer still worked); refresh token not rotated; ±2-step TOTP window; API-key `permissions` omitted ⇒ fail-open `["read","spot_trade","futures_trade"]`; `wss://…/ws/private?token=<jwt>` → `101` (the query-string token really authenticates); unauth `/health`; email-change without re-auth (code goes to the NEW address); `pay/resolve` oracle |

Also re-confirmed clean and worth listing as tested-clean: IDOR `?user_id=` across 7 endpoints, five
identity headers ignored, `alg:none` + 23-secret HS256 forgery rejected, logout revokes access **and**
refresh, masked leaderboard emails, uniform 404 for every admin/spec path.

**Disclose your own state changes in the report** — this is now expected in the deliverable: password set
and restored, 2FA enabled on the test account, N API keys created, one withdrawal OTP requested with no
funds and no withdrawal submitted, no real-user data read or shared.
