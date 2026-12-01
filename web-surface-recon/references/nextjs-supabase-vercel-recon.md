# Next.js + Supabase + Vercel stack — recon & auth-bypass recipes

Case origin: phoenixecosystem.xyz (2026-09-29) — full Broken Access Control set
found in one session using only raw sockets. Report evidence preserved at
`C:\Users\User\sectools\laporan\TEMUAN_PHOENIX_2026-09-29.md`, dumps at
`C:\Users\User\sectools\_phoenix\`.

## 1. Fingerprint the stack in one page fetch

- **Vercel**: DNS resolves to 216.198.79.1 / 64.29.17.1 (anycast). Headers
  `x-vercel-id`, `x-vercel-cache: MISS/HIT`, `server: Vercel`.
- **Next.js (App Router, Turbopack)**: `x-nextjs-prerender: 1` header,
  `/_next/static/chunks/<name>.js` script tags, inline `<script>self.__next_f.push(...)`
  RSC payload (page props live there — grep it for emails/URLs/flags).
- **Supabase**: grep chunks for `https://<22-char-ref>.supabase.co` and a JWT
  starting `eyJ...` with `{"iss":"https://<ref>.supabase.co","role":"anon"}`
  payload. The anon key is public by design — **not a finding by itself**.

**og:url deployment leak**: the homepage `og:url` (and other meta) can carry the
Vercel preview deployment domain (e.g. `phoenix-pearl-seven.vercel.app`). That
domain runs the same app + same buggy API routes — a second live copy to test
(and to list in the report as an additional affected origin).

## 2. Map routes and API surface from chunks

Download every `/_next/static/chunks/*.js` (parallel fetch — see §7) and grep for:
- `fetch("/api/` — real app endpoints
- `.from("` — Supabase table usage in app code (NOT in the supabase-js library
  chunk itself)
- **False positive to know**: supabase-js realtime library contains the literal
  `/api/broadcast` (Phoenix channels protocol, not an app route). Verify every
  endpoint by probing before treating it as real.

Status-code semantics on this stack:
- `307 → /login` = middleware-protected page (auth works). `308` = trailing-slash
  normalize. `200` = open page.
- **`405` on a GET = the route EXISTS and is POST-only** (e.g. GET on
  `/api/admin/login` → 405). This is how you find action endpoints without forms.
- `OPTIONS /api/<x>` → `Allow:` header gives the full method set
  (GET, HEAD, OPTIONS, POST → no PUT/DELETE = no destructive method surface).

Route wordlist that worked (marketing site → hidden app): `/login`, `/signup`,
`/dashboard`, `/app`, `/admin` (→ 307 `/admin/login` reveals the admin section),
plus nav links from the marketing pages.

## 3. Supabase layer — what to probe, what is correct-by-design

With `apikey: <anon>` + `Authorization: Bearer <anon>`:

- `GET /auth/v1/settings` → **open signup? email confirmation?** Fields:
  `disable_signup`, `mailer_autoconfirm`. If `disable_signup:false` +
  `mailer_autoconfirm:true` → self-provision a test account with NO inbox:
  `POST /auth/v1/signup {email, password}` returns a session immediately.
- `POST /auth/v1/token?grant_type=password` → session refresh/re-login.
- **Test-email convention**: use a reserved-TLD address like
  `<mark>.rfc2606.test` — syntactically valid, guaranteed unowned, clearly a PoC.
- `GET /rest/v1/` root → `401 {"hint":"Only the `service_role` API key can be
  used for this endpoint"}` = **hardened, correct** (newer Supabase). Table
  probes answering `404 PGRST205 "Could not find the table ... in the schema
  cache"` = tables not exposed via PostgREST — the DB surface is closed to
  anon/authenticated roles.
- `GET /storage/v1/bucket` → `[]` = no buckets, storage surface empty.
- Admin-gated claim endpoints: a fake/missing hCaptcha token answered by 403 =
  server-side verification working = correct posture, stop.

## 4. THE finding pattern: page middleware ≠ API route protection

Next.js middleware (the thing 307ing `/admin/*` → `/admin/login`) matches page
routes; **API route handlers must do their own auth check — and often forget**.
On Phoenix every /admin page redirected correctly, while its own backend routes
answered anonymous requests:

```
GET  /api/admin/users        → 200 {"users":[...50 full auth records...]}   # no cookie at all
GET  /api/submissions/join   → 200 [ ...146 PII applicant records... ]      # 139 KB
POST /api/submissions/join   → 200 {"ok":true}  (anonymous insert accepted)
```

So once you see an admin section behind a login, ALWAYS enumerate
`/api/admin/*`, `/api/submissions/*`, `/api/leads`, `/api/contact` — GET each
with **zero cookies**. A 200 with an array = Broken Access Control, proven.

Write-PoC discipline that passed review: insert exactly ONE row, clearly marked
("SECURITY TEST — <your mark>", poc email, "safe to delete"), then list the row
id + account id in the report's "artifacts to delete" section.

Rate-limit proof: N rapid wrong-credential attempts all answering the same 401
at constant latency (no delay, no lockout, no rate-limit headers) — safe
non-destructive demo.

Also test the middleware itself with the CVE-2025-29927 bypass headers
(`x-middleware-subrequest: middleware`, `src/middleware`, the 5x-repeat
variant). Still 307 = patched/correct — record it so the report's
"checked and not vulnerable" section is credible.

## 5. Raw-JSON session cookie (supabase-ssr middleware, no browser needed)

To view middleware-protected pages (`/agency` etc.) with raw sockets, craft the
supabase-ssr cookie yourself after signing up:

```
Cookie: sb-<project-ref>-auth-token=<RAW JSON, unencoded>
```

The JSON: `{"access_token":"...","token_type":"bearer","expires_in":3600,
"expires_at":<ts>,"refresh_token":"...","user":{...minimal user obj...}}`

**Encoding pitfall that cost a round-trip: base64 and base64url variants were
rejected (307) while the raw JSON string worked.** Try all four shapes in order:
raw JSON first, then b64url-no-pad, b64url, b64-std, then the chunked
`sb-<ref>-auth-token.0=` form. This hand-off session cookie + a valid token =
200 on protected pages, page chunks, and the RSC payload.

## 6. HTTP helper requirements for this stack (raw sockets)

- **De-chunk the body**: Vercel and Supabase answer `Transfer-Encoding: chunked`.
  Parse hex-size/CRLF frames, or JSON decode fails with "Extra data" / tiny
  bodies like `2b\r\n{...}\r\n0\r\n`.
- Send `Accept-Encoding: identity` to avoid gzip.
- `Origin: https://<the-site>` matters: some stacks 403 requests WITHOUT an
  Origin before routing (403 empty body vs 404 = origin gate, not a missing
  route). For a cross-origin read test, send `Origin: https://evil.example` —
  no ACAO echo in response = browser-blocked, server-to-server still works.

## 7. Performance

Vercel's nearest edge can be slow from this host (~10-20s per sequential page
fetch, a 2-page probe took 247s). Fetch pages and chunks with
`ThreadPoolExecutor(max_workers=8-12)` — the full site (7 pages + 12 chunks)
then takes seconds.

## Verdict rules summary (don't report these)

- anon key in JS = public by design.
- PostgREST root 401 service_role hint = hardened.
- PGRST205 404 on all table guesses = DB not exposed (nothing to find).
- storage `[]` = no buckets.
- captcha 403 on fake token = enforced server-side, correct.
- CVE-2025-29927 headers not bypassing = patched.
- API route 200-with-array and zero cookies = **the real finding**.
