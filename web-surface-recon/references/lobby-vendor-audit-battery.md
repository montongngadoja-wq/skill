# Lobby-Vendor Audit Battery — second target, Express/SPA exchange, 0-exploit deliverable

Case pair (2026-09-29): `gtechofficial.com` (PHP + Flutter web, already reported) then the vendor asked
"check our exchange too" → `growxofficial.com` (nginx + Express + React/Vite SPA). Same engagement shape:
user lobbied the vendor, findings are parked, deliverable = paste-ready Indonesian report + English reply.

## A. Post-report follow-ups on a compiled-Dart (Flutter web) API

The `fB(...)` helper in `main.dart.js` is the API contract. Two things decide whether a replay works:

1. **Body encoding: JSON, not form.** `fB` builds the params map, appends `["auth_token", <static>]`,
   and sends it as `Content-Type: application/json`. A form-urlencoded replay of identical params
   returns `{"message":"Authentication Token Fail"}` — that reads like a rotated/incorrect token but is
   really a body-parse miss. **When a bundle-extracted static token "fails", switch encoding before
   suspecting rotation or a post-report patch.**
2. **Scope model decides the answer shape.** Endpoints that take only `user_id` (no per-user token) are
   IDOR by design — the same read pattern as the balance endpoint, so a transaction-history or wallet
   route is "leaked" the moment balance is. Verify with ONE read per foreign account (mask values in
   chat, keep raw JSON on disk) and answer in the vendor's terms: "tracking data is public; the real
   money flow is not visible in this API — check your internal queue/on-chain".

## B. Express + React/Vite exchange — fingerprint and what pays off

Fingerprint: `Server: nginx/1.24.x (Ubuntu)` + `X-Powered-By: Express`, bare origin (Contabo VPS, no
CDN/WAF), single hashed bundle `/assets/index-<hash>.js`, SPA shell served for every unknown path.

- **Endpoint map from the bundle**: harvest `"/api/..."` literals plus template-literal routes. You get
  the admin surface for free (`/api/admin/signin`, `/api/admin/session`,
  `/api/admin/deposits/:id/approve|reject`, `/api/admin/deposits/:id/proof`) — which is what the vendor
  most wants checked. Count unique paths, list them in the report.
- **Obscured admin HTML path** (`/wsmqwz/dashboard.html`) is obscurity, not a control: auth still 302s
  without a session. Hardening note, not a finding.
- **Asset↔network pairs are enforced server-side**: `POST /api/deposits` with an unpaired network →
  `"Select a valid crypto network for the chosen crypto pair."` Read the pair map out of the bundle
  instead of guessing (USDT/USDC accept the full list; BNB→BEP20 only; TRX→TRC20; SOL→SOLANA).
- **Signup client regexes are in the bundle** — read them before fighting validation.
  `mobileNumber: /^[0-9][0-9\s()-]{5,20}$/` = **no leading `+`**; the country code is a separate
  `countryCode` field. Send the national number (`8111111111`) or the server answers
  "Enter a valid mobile number."
- **No forgot/reset-password route anywhere in the bundle** = the ATO class is absent. State that
  explicitly — the most valuable negative you can hand a vendor.
- Market/price feeds marked `provider: "internal"` are admin-set, not a real market: context note,
  not a vulnerability.

## C. The reusable authenticated probe battery (own marked test account)

Re-read state after every write to see whether the write actually stuck.

1. **Profile mass assignment** — `PUT /api/profile` (multipart) + extra `emailVerified:false`,
   `role:admin`, `availableUsdtBalance:999999`, `id:1` → re-read profile/balance. Ignored = pass.
2. **Money self-approval** — `POST /api/deposits` + `status:approved`, `approved:true`,
   `isApproved:true` → must land `status:1 Pending` with balance unchanged. Lands approved = critical.
3. **Server-side withdraw validation** — no session → 401; amount `0`/negative/non-numeric/above
   balance/malformed address/empty fields → 400 per-field. Complete validation kills the whole
   unauth-withdraw class.
4. **Enumeration parity** — wrong password vs non-existent email must return IDENTICAL errors.
5. **Session hygiene** — ID regenerated at login (anti-fixation); HttpOnly/SameSite present; `Secure`
   often missing → pair it with the HTTP→HTTPS 301 check before calling it a finding.
6. **Admin gates** — every `/api/admin/*` method (approve/reject included) 401s without admin auth.
   Do NOT attempt admin logins, not even one junk attempt, on a partner's production platform.
7. **Captcha posture in one call** — POST the public form with a fake/missing token; server-side
   rejection confirms it, then stop.

Not findings here: catch-all SPA HTML on unknown `/api/*` paths; `page-jump`-style client routers;
`X-Powered-By`; missing CSP/HSTS/`Secure` (hardening notes); sequential ids; a 404 that is uniform for
valid and invalid ids (cannot conclude either way).

## D. Harness: keep one authenticated session across `execute_code` calls

Each `execute_code` invocation is a **fresh process** — an in-memory cookie jar dies between calls and
every follow-up probe returns 401, which reads exactly like an auth bug you did not find. Also, long
inline scripts get clipped by the tool-call size limit mid-string.

Fix both with a tiny helper module on disk, written once (`_<target>/gx.py`):
`MozillaCookieJar` at a file path (load at import, save in a `finally`), `req()` for raw status+headers+body,
`p()` for status/JSON printing, and `ensure()` = session check → auto re-login. Then keep each snippet to
a handful of lines.

## E. Deliverable when the vendor asks "ada celah ga" and there is no exploit

Answer with a ruled-out table, not a shrug:
- every class tested + the raw evidence that ruled it out (the 401/400 strings, Pending status,
  identical errors);
- ranked hardening list (Secure+HSTS; server-side upload validation; rate-limit deposits and auth
  routes; CSP/X-Content-Type-Options; move admin off an obscured path; explicit ownership check on the
  one route you could not verify);
- test artifacts to delete, with exact identifiers (account id + `secresearch` email, and any junk entry
  you created — e.g. one pending deposit with a fake hash and its reference UUID);
- the classes you could NOT verify and why (demo balance 0 → no order exists to test ownership; upload
  validation deliberately untested to avoid planting files on their server) — never dressed up as clean.

## F. Scope gate on a partner brand

Vendor says "check our exchange too" but the brand is a different entity. Verify affiliation from
evidence before touching an account: the vendor's own channel promoting it (public Telegram
`t.me/s/<channel>` preview needs no login), the other side's listing announcement naming the coin, TLS
cert SANs showing one deployment across both brand domains, matching contact-channel style. Affiliated
AND explicitly asked = proceed with own-account testing and disclose artifacts. Unaffiliated = stop at
unauthenticated passive recon and draft the scope-confirmation request instead.
