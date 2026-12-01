# PHP + Flutter-Web Targets on Shared Hosting (lobby-style private bounties)

Target archetype: small crypto startup (presale / mining / tap-to-earn / prop-firm
promises + Telegram bot) with **no formal bounty program** — the user lobbied the
team informally, so the flow is recon → audit → zero-detail opener → negotiate →
staged disclosure. Fourth proven instance: gtechofficial.com (2026-09-29), cold
start → confirmed CRITICAL ATO + two HIGHs in under an hour.

Report conventions for lobbied targets (Indonesian, `TEMUAN_<TARGET>_<date>.md`,
every number with command + raw output) are in the parent SKILL.md — this file
covers the archetype-specific recon and verification recipes.

## Archetype fingerprint (pass 1, ~10 min)

- **DNS via DoH**: MX `*.jellyfish.systems` and/or SPF including
  `spf.web-hosting.com`, mailjet, ipzmarketing → **Hostinger shared hosting** →
  PHP + MySQL backend behind Cloudflare, no app-layer WAF. Admin boxes are often
  on a separate Apache/Ubuntu host (e.g. `89.116.x.x`, reachable via the
  `admin.` subdomain with a certificate that does NOT match the hostname).
- **Landing**: PHP template site (Bootstrap/jQuery `assets/js/main.js`,
  `contact.php`, `memberarea/index.php` posting to `validator.php`,
  `assets/mail.php`). Record form actions — they are the legacy auth surface.
- **Product**: **Flutter web app at `/app/`** — `<base href="/app/">`,
  `flutter_bootstrap.js`, `main.dart.js` (2–6 MB, publicly downloadable).
  SPA catch-all gives 200 + the app shell for `robots.txt` / `security.txt` /
  `sitemap.xml` — those paths are routing fallbacks, not real files.
- **crt.sh sweep** verdicts for the classic shared-hosting subdomain set:
  - `phpmyadmin.` → HTTP 401 = Hostinger lock, **correct**, record as negative.
  - `admin.` → 200 with a login page (title "Admin") = note it; certificate
    mismatch = LOW finding. **Never brute-force it.**
  - `webmail.` → 200 login = mailboxes exist (contact-discovery signal only).
  - `link.` → SMTP2GO tracking; `emails.` → ESP custom domain; `mail.` may be a
    registrar parking page. Infrastructure notes, not findings.

## main.dart.js IS the API map

The compiled Dart JS contains the entire backend API — extract before any live
testing:

- **Endpoint inventory**: regex the RPC helper calls, e.g.
  `fB\("/api/[a-z\-]+\.php"` (gtech: 22 `/api/gtech-*.php` endpoints in one
  4.65 MB file).
- **Exact request shapes**: param maps like `A.a2(["user_id",a,"password",b],...)`
  give the literal body fields of every call — including whether a per-user
  token is ever attached.
- **Response schemas**: client parse constructors like
  `new A.x(n.i(o,"otp"),n.i(o,"user_id"))` reveal response fields — **including
  secrets the server returns** (OTP values, internal IDs).
- **Static secrets**: random base62 constants 30–64 chars sitting near app
  constants (play-store URL, package name). gtech: `c8:"j1UW..."` (63 chars) —
  a hardcoded auth_token the HTTP helper attaches to every request.

## Auth-model triage (static → dynamic decision)

Answer three questions from the JS before touching the API live:
1. Does the login response contain a per-user token? (parse the login constructor)
2. Is that token ever included in subsequent API param maps? (grep them all)
3. What identifies the user on user-scoped endpoints?

"No token exists / parsed but never sent / bare `user_id`" → **no per-user
authorization exists** → go straight to IDOR tests.

**Verdict nuance** (extends the JS-bundle false-positive rule): a hardcoded
token in public JS is NOT itself the finding — it is the PROOF that
authorization is static. The finding is the IDOR/ATO it enables. Conversely, if
login returns a real per-user token AND every call carries it, the surface is
hardened — test session validation instead.

## Verification ladder (safe PoC order)

1. **Register a marked test account** (full_name "SECURITY TEST secresearch").
   Note the returned user_id — sequential IDs mean `1` is usually the founder.
2. **Password-reset ATO chain — prove it entirely on your own account**: if the
   forget-password response carries `otp`/`user_id`, call change-password
   WITHOUT the OTP → then log in with the new password (must succeed) and the
   old password (must be rejected). Full unauthenticated ATO proven with zero
   victim impact. If the change call DOES require the OTP, the returned-OTP is
   still the finding (the OTP was disclosed to the caller).
3. **IDOR read**: baseline with own user_id, then ONE foreign user_id
   (own ±1, and `1` for the likely-admin account). Mask values in chat output;
   keep raw responses locally as report evidence.
4. **Money endpoints (withdraw/deposit): NEVER test against a foreign account.**
   Self-test only: own account, `coins=0`, clearly-marked dummy address
   (`TEST-ADDRESS-SECURITY-RESEARCH-POC`). A success response proves "request
   accepted without authentication" (CONFIRMED); actual payout behavior on
   victim accounts is framed honestly as requiring the vendor's internal
   verification — never claimed as drained.

## Contact discovery when there is no public email

- Landing `contact.php` form action (`assets/mail.php`) — rarely reveals the
  recipient; grep hidden inputs anyway.
- **Sister marketing sites** (`<name>-ecosystem.com`) and a `/founder` page →
  founder name + personal email + X/LinkedIn/Instagram (from link hrefs, not
  button labels). Footer "Support" mailto is the official channel.
- RDAP for the domain (registrant usually privacy-redacted).
- SMTP RCPT TO probe via the MX: Hostinger relays reject RCPT before AUTH
  (`550 5.5.1 Protocol error`) → **inconclusive is fine, do not push harder.**
- Fallback channels: Telegram channel/bot, X handle, WhatsApp channel —
  harvested from the landing and the app JS.

## Lobby opener (user's standing directive: zero details, maximize response)

The user's explicit instruction for lobbied targets: *do not explain the
findings up front; craft the opener so a reply is near-certain* ("100% di
respon"), then negotiate.

- **Zero technical detail**: no endpoint names, no OTP/token words, no counts.
  Hook only — "complete account takeover of any account, including accounts
  holding balance" / "your users' financial data and withdrawal flow".
- 3 numbered questions: (1) reward process for valid findings? (2) technical
  point of contact? (3) timeline for the handover?
- Clean-trace statement: read-only checks + own clearly-marked test accounts,
  nothing published, report goes only to them.
- **One email, both parties: TO the official channel, CC the founder/CEO** —
  never two separate threads (splits the negotiation, reads as spam).
- No public email → short Telegram/DM version (~120 words, same hooks).
- Reply staging: "send details" → send the LIGHTEST finding only, hold the
  critical ones until a reward is agreed; "how much?" → **never name a number
  first** — ask their range; 3–5 days of silence → follow up via the founder's
  personal DM.

## Case evidence (gtechofficial.com, 2026-09-29)

- F1 CRITICAL unauth ATO: forget-password response returned
  `"otp":14424` + `user_id`; change-forget-password accepted `user_id` +
  `new_password` with no OTP; old password then rejected at login.
- F2 HIGH IDOR: static JS token (`c8:"j1UW..."`) + bare `user_id` params;
  user_id 329052 (real user, balance 150) and user_id 1 (admin: balance
  51,650) both readable anonymously.
- F3 HIGH: withdraw request accepted unauthenticated (own-account 0-coin
  self-test, dummy address) — payout impact left to vendor verification.
- F4 LOW: `admin.gtechofficial.com` live login page + TLS cert mismatch.
- Negatives recorded: phpMyAdmin 401 (locked), uniform login errors (no
  enumeration via login), Hostinger SMTP pre-AUTH rejection.
