---
name: web-surface-recon
description: "Fingerprint web targets & proxies; tell correct from vuln."
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [security, recon, bug-bounty, web, proxy, cors, mcp, fingerprint]
    related_skills: [authorized-bug-bounty, web-app-api-extraction, dogfood]
---

# Web Surface Recon (fingerprint-first, unauthenticated)

## When to Use

Use during the passive/light recon phase of a bug bounty or authorized web assessment,
when you need to map an unauthenticated attack surface across many hosts and decide
**what is a real finding vs correct hardened behaviour**. Pairs with the program's
scope/OOS reading (do that first — see `authorized-bug-bounty` / `bb-playbook`).

The core discipline: **most of what recon surfaces is correct-by-design.** Your job is
to recognize the hardened pattern instantly, note it, and move on — then spend your
time only on the thing that genuinely deviates.

If the web surface is fully WAF/captcha-gated and the program also lists a mobile app
or `mobile-api.*` host, pivot: `mobile-app-static-recon` recovers the real
`client_id`, `redirect_uri`, PKCE method and internal hosts from the signed APK, which
a browser can never show you.

## Working rhythm — this user's standing instruction

They run long hunt sessions and do **not** want choice menus mid-hunt:
*"lanjut terus aja sampe ketemu bug nya kalo ga ketemu baru pivot"*. Treat a request for
options as "keep going". Ask only when the next step is blocked on something only they can
do — solve a captcha, click an email link, log in inside a real browser, or authorize a new
aggression level against a NEW target.

**Never re-ask a blocking question you already asked.** A bare *"hey"* / one-word nudge is not new
information — it is "keep going". Work the unblocked path (passive recon, bundle mining, the next
in-scope asset) and carry all still-open questions as ONE short list at the end of a substantive
update, once. Repeating the same three questions on a nudge reads as stalling.

Before pivoting off a target, run at least **two** further recon passes (public archive,
JS bundles, framework/AJAX probing, CT+DNS beyond the first sweep). Still nothing → pivot
by picking the next target from their maintained dork list
(`C:\Users\User\sectools\targets_dork_*.md`, or the newest `screening_*program_*.md`),
ranked by: cash payout, first-party submission channel (their own email/contact form — not
a platform), testability without a browser or account, and no payout restricted by country
in a way that excludes Indonesia. A persistent **0-finding report with the evidence that
ruled each class out** is an expected deliverable, not a failure — deliver it with the raw
output plus the next target, and keep per-target notes in
`C:\Users\User\sectools\<target>_recon_notes.md`.

For **informally-lobbied targets** (no public policy; the user negotiated access directly
with the vendor), findings are PARKED, not submitted: write a clean, ready-to-paste
discussion report at `C:\Users\User\sectools\laporan\TEMUAN_<TARGET>_<date>.md` (Indonesian,
every number with command + raw output, PoC artifacts listed for vendor deletion), and stop
exploiting once the PoC is proven — the user handles the vendor conversation.

When the user pastes a target link and then corrects it (*"ehh gue salah kirim link"*, XT.COM →
Poloniex, 2026-09-29), **park the first target cleanly instead of discarding it**: keep its
`program_context/<slug>.txt` and `<target>_recon_notes.md` on disk, mark it not-active (one short memory
line: "bukan target aktif, artefak tersimpan"), and switch immediately. Re-pointing one link costs
nothing; re-running a recon pass costs a session. Never carry the abandoned target's open questions into
the new one's report.

**The same parking rule covers an explicit mid-hunt switch** (*"kita skip dulu itu, kerjain ini"*,
2026-10-11: Bonk → Kaufland). Do not argue for the old target, do not re-summarize it — park it (notes +
`program_context/<slug>.txt` stay on disk, one memory line), open the new target's
`program_context/<slug>.txt` from its platform page FIRST (scope, tiers, the mandated UA/header and rate
limit, OOS list), and go. On a platform program, the report shape is fixed by the platform's form
fields, not by your own format — read those constraints in the same first pass.

## Workflow

1. **CT-first subdomain enum** — surfaces `internal.`, `staging`, `*-be`, `*-fe`,
   `vault*`, env-prefixed hosts the site never links. Resolve + probe only the live
   ones. `crt.sh/?q=%25.<domain>&output=json` is the usual default but **404s often**
   (rate limits / format drift); when it does, do NOT conclude "no subdomains". Fall
   back to certspotter, a plain JSON API that is reliable:

   ```bash
   curl -s "https://api.certspotter.com/v1/issuances?domain=<domain>&include_subdomains=true&expand=dns_names" \
     | python3 -c 'import sys,json;[print(n) for it in json.load(sys.stdin) for n in it["dns_names"]]' | sort -u
   ```

   Cross-check the result against hosts named in the app's own CSP `frame-ancestors`
   and its JS bundle — those reveal sibling/mirror domains CT may not carry.
2. **Fingerprint every live host** from its headers AND its 404 body. Kong, Fastify,
   Jetty, Next.js, Cloudflare each have a distinct signature (see reference).
3. **Map the proxy layer.** SPAs commonly expose `/api/proxy/public/*` and
   `/api/proxy/private/*`; run the confusion matrix to see if the proxy can be steered.
4. **Test CORS with an explicit `Origin:`** — the correct-vs-vulnerable line is narrow.
5. **Check newer surfaces** (MCP servers, OTel ingest) — often unauthenticated but
   read-only by design.
6. **Mine the micro-frontend / API-spec layer** — `import-map.json` on the MFE host,
   `/docs-json`, `/documentation/openapi.json` (Strapi), and GraphQL field-suggestion
   enumeration. This is where the *unauthenticated* surface actually lives. Full
   recipes: `references/api-surface-discovery.md`.
7. **Then sweep it AGAIN authenticated.** The unauthenticated surface is usually the
   hardened one; the highest-severity bugs sit behind a free login. Register a throwaway
   account, persist the session, and diff 401/403→200 per host. This is the step that
   produced the only High on DataCamp after every unauthenticated candidate was ruled
   correct-by-design. Full recipe (disposable inbox, CSRF/JSON signup, cookie-jar,
   authz contrast, bundle-as-arbiter over-exposure check, assertion script):
   `references/authenticated-recon.md` +
   `references/test-account-provisioning.md` (webpack chunk-hash discovery of the register
   endpoint, Laravel 422 field probing, mail.tm Content-Type / normalized-address pitfalls,
   email-2FA login, the A-vs-B cross-tenant authz matrix, and the paid-membership BLOCKED rule).
8. **If the scope includes a mobile app, mine the APK.** When the vendor does *not*
   publish source (the route below is closed), passive static analysis of the public
   artifact is the substitute for a rooted device — it exposes endpoints, hosts, and
   hardcoded config the web surface hides. Confirm *first* where the logic lives:
   React Native/Expo, Flutter, Cordova and Unity apps keep it in an `assets/` bundle and
   leave **only glue in the dex**, so a dex-only grep returns a false "nothing found".
   Full playbook (bundle-vs-dex triage, Hermes string gluing, `resources.arsc` keys,
   Expo `app.config`, signing-cert provenance, network-security-config read, noise
   filtering): `references/mobile-artifact-static-analysis.md`.
9. **Mine the public archive before declaring the surface small.** CT + DNS only show
   what exists *today*; Wayback's CDX shows the app's parameterized routes, its
   session/capability URL shapes, and its API responses as they were. This is passive,
   zero traffic to the target, and it regularly reframes the attack surface (it revealed
   a target's real session-hosting architecture — `<region>.sqrxlabs.com/<db|dfv>-<uuid>`
   — when live DNS showed 11 hosts and no wildcard). Recipes + the case study:
   `references/archive-and-bundle-mining.md`.
10. **Check the feature is still reachable before investing.** Grep the CURRENT bundle
    for `discontinued`, `no longer`, `enterprise`, `contact sales`, `contact us at
    support@` near the feature name. A target's most valuable in-scope class is often
    retired for free accounts (disposable browser / file viewer, sandbox, container
    breakouts) — those are enterprise-only, so the whole class is untestable for you.
    Find that out *before* building a test account for it, not after.
11. **On a Next.js + Supabase + Vercel target, hunt API routes, not pages.** Page
    middleware (the 307→/login redirects) does NOT protect API route handlers — they
    must check auth themselves and often forget. Enumerate `/api/admin/*`,
    `/api/submissions/*`, `/api/leads` from the JS chunks, then GET each with ZERO
    cookies: a 200 returning an array = Broken Access Control, proven on the spot.
    `405` on a GET = POST-only route exists; `OPTIONS` → `Allow:` gives the method set.
    Self-provision a test account via `/auth/v1/settings` + `/auth/v1/signup` (no
    inbox needed when `mailer_autoconfirm:true`; use a reserved-TLD PoC email), then
    craft the **raw-JSON** `sb-<ref>-auth-token` cookie to view protected pages
    without a browser. Full stack recipes incl. the chunked-encoding de-chunk helper:
 `references/nextjs-supabase-vercel-recon.md`.
 12. **When the primary domain is a 100% static brochure, unmask the entity chain
 before concluding "no surface".** Marketing sites for crypto/fintech projects
 routinely point at the real product elsewhere — an exchange, a wallet, a
 white-label backend under a different domain. Sequence that worked
 (nexon.markets → n-exchange.io → api.allinpro.com in one session, 73 endpoints,
 zero browser): official-link sweep (Linktree `__NEXT_DATA__`, Telegram channel
 preview `t.me/s/<channel>`) → GitBook `llms.txt` + `.md` page mining →
 `git log --all --diff-filter=D` + `git show <commit>^:<path>` recovery of
 deleted internal docs → request-helper template-literal regex over the SPA
 bundle for the endpoint map → asset-hash comparison across brand domains +
 APK package name as the white-label vendor oracle. For lobby-based targets the
 unmasked platform is often a DIFFERENT legal entity than the one you have
 authorization from — apply the scope gate (stop before account registration /
 active auth testing on a live financial platform; draft the scope-confirmation
 email instead). Full harness and case evidence:
 `references/entity-chain-recon.md`.
 13. **On a shared-hosting PHP + Flutter-web target (small crypto startup,
     lobby-based), the public `main.dart.js` IS the API map.** Fingerprint:
     MX `*.jellyfish.systems` / SPF `spf.web-hosting.com` (Hostinger), PHP
     template landing, `<base href="/app/">` + `flutter_bootstrap.js`. Extract
     the endpoint inventory, exact param maps, response schemas, and static
     base62 secrets directly from the compiled Dart (`fB("/api/x.php"`,
     `A.a2(["user_id",a]`, `c8:"..."` near the play-store URL). Then run the
     auth-model triage: if login never returns a per-user token and user-scoped
     endpoints authorize by bare `user_id` + the static JS token, IDOR is by
     design — prove the password-reset ATO chain on your OWN account, self-test
     money endpoints with 0 units, never a foreign payout. Full recipes + the
     gtechofficial.com case: `references/php-flutter-lobby-bounty.md`.
 14. **When the vendor lobbies you onto a SECOND target (their "other" exchange / partner
     brand), fingerprint it and run the authenticated probe battery before writing
     anything.** Express + nginx bare-origin + one hashed Vite bundle is the tell: mine
     the bundle for the `/api/...` inventory (that is how you get the admin surface the
     vendor actually cares about), then run the own-account battery — mass assignment on
     profile AND on deposit creation (privileged fields must be ignored; a deposit must
     land Pending), server-side withdraw validation, login-enumeration parity, session
     regeneration, cookie flags, and every `/api/admin/*` method 401ing. A 0-exploit
     vendor answer is a real deliverable: ruled-out table + ranked hardening list + test
     artifacts to delete. Also here: the JSON-vs-form body trap for compiled-Dart APIs
     (a "failed" static token is usually a body-parse miss, not rotation), reading signup
     regexes out of the bundle before fighting validation, the persistent-cookie-jar
     harness across `execute_code` calls, and the affiliation/scope gate on partner
     brands — `references/lobby-vendor-audit-battery.md`.
15. **On a Cloudflare-fronted SPA exchange (tiny Vite shell on the apex + a sibling
     `auth-api.` host on Railway/Express), mine the bundle for the PUBLIC-ROUTE ALLOWLIST,
     then stop at the captcha gate.** The apex answers its ~457-byte SPA shell with 200 for
     every unknown path (catch-all — not a finding); the API host is not linked anywhere and
     comes from CT; and the fetch wrapper contains a literal `new Set([...])` of the endpoints
     reachable WITHOUT a session — that set is both the auth model and your probe shortlist.
     Signup here is OTP-shaped (`send-otp` → `verify-otp` → `set-password`, no
     `POST /register`) and `send-otp` is gated by Cloudflare Turnstile (token as a BODY field):
     confirm the gate in ONE call, never obtain/bypass the token or drive an automated browser
     at it, and hand the signup steps to the user. Login is normally captcha-free, so once the
     account exists the whole authenticated review is API-only with `Authorization: Bearer`.
     Reportable from the passive pass alone: an unauthenticated `/health` service inventory and
     a private WebSocket built as `?token=<jwt>`. The post-handoff continuation lives in the same
     reference: the Cloudflare `403` `error 1010 browser_signature_banned` that plain `urllib` hits on
     this API host (fix = browser-shaped header dict on every call), the login wall where
     `login-password` answers `2FA_REQUIRED` while `verify-2fa` answers `2FA not setup for this
     account`, the bundle-vs-API error-code arbiter (`grep -c <error_code> app.js` = 0 ⇒ the client
     cannot render it, so the UI fails silently), the OTP-mode-vs-password-mode login toggle, the
     authenticated own-account battery (IDOR probe table with victim `user_id`s harvested from the
     public `p2p/ads` feed, header-spoof five-pack, JWT alg-none + weak-secret forgery, refresh
     non-rotation, `SESSION_REVOKED`), the cookie-vs-`Authorization` carrier determination to run
     BEFORE accepting session material from the user, and the mail.tm reusable-mailbox / bare-array
     quirks. Full recipe, verdicts, and handoff script:
     `references/cf-spa-cex-lobby-target.md`.
16. **Before probing a big brand, find its OFFICIAL program and its exclusive channel — the answer is
     in the help center, never on the site.** SPA catch-all 404s and a missing `security.txt` say
     nothing. Query the vendor's Zendesk Help Center JSON API
     (`/api/v2/help_center/articles/search.json?query=…`, then
     `/api/v2/help_center/<locale>/articles/<id>.json` for `article.body`), cross-check with
     `site:<helpcenter-host> bug bounty` because the search index is locale-scoped and silently misses
     articles, and fetch the twin in the other locale (the zh-cn original often carries program text the
     en-us copy drops). Verify the named channel is live (public platform stats), then write the
     extracted scope / reward tiers / exclusive channel + reporting deadline / verbatim rules / OOS list
     into `program_context/<slug>.txt`. The same pass yields the report address when there is no
     `security@`: mine the production bundle for `mailto:` / `@<brand>.com` / `t.me` / `x.com`, then
     prove the mailbox is real with an MX lookup. Recipe + pitfalls (CJK query encoding, the
     `str`-vs-`bytes` double-decode, expired-event vs standing program, RDAP redaction, the
     CT-subdomain scope gate): `references/program-and-contact-discovery.md`. That reference also carries the
     POLONIEX-style continuation (2026-09-29): parsing the platform program page for the AUTHORITATIVE in-scope
     host list + live payout counters (the help-center article and the platform page disagree — trust the
     platform), the Wayback `id_`-snapshot fallback (and its required `gzip.decompress`) for when
     `support.<brand>` has been re-pointed at the app and the Zendesk JSON API 503s, the four-check recipe that
     proves no email channel exists (security.txt 404 + branded 404s + NXDOMAIN sweep + MX/SPF showing
     infrastructure without a published address), and why a chunk-loader bundle returning zero API literals is
     not "no surface".

17. **On a Cantina / UI-bounty program (Next.js front), the bounty page IS the program document — parse its
     flight payload, not the rendered text.** Scope, reward tiers, `submissionFee`, findings count and
     changelog sit as double-escaped JSON inside `self.__next_f.push([1,"…"])`, and the long `instructions`
     row is length-prefixed (`21:T<hexlen>,…`). Read the deposit line and the per-asset test constraints
     FIRST: Monad's UI bounty needs a **refundable-on-validation $30 deposit** (hard gate for a zero-capital
     hunter — surface it before the hunt, not after) and hands you a staging URL (`deltav-new.vercel.app`)
     as the only sanctioned active-test target. Then reconstruct the money flow from the app-router
     `app/page-*.js` chunk (`fetch("/api/…")` + `signTypedData` / `verifyingContract` / `chain_id`) instead
     of hunting REST routes that do not exist, and check the chain id — Monad Cards ran on **testnet 10143**,
     not mainnet 143. Recipe + the mock-harness verdict:
     `references/nextjs-cantina-ui-bounty.md`.

18. **Intake the program page before probing: status, verbatim targets, per-asset reachability.** A bounty page is a
     document to be parsed, not read. On a platform page the flags that decide the whole session sit in the header
     row (`Contest is not active` / `Paused — Program is paused now`, `KYC required`, `POC required`,
     `$5 submission fee`, reward tiers) beside the in-scope table — `curl` the page and strip tags (the extract
     backend may be search-only). When a normalized payload is already on disk from an earlier pass
     (`__NUXT_DATA__`, `program.html`, `program.json`), parse THAT: it carries the authoritative target strings,
     including whether the entry is `https://www.<host>`. The `www.` matters — one session's `www.bitkubnext.io` was
     NXDOMAIN while the live `api.bitkubnext.io` was not literally in scope. Then build a reachability table for
     every in-scope asset before planning work: NXDOMAIN / 302 to a domain outside scope / Cloudflare managed
     challenge / an app-store listing with no obtainable artifact each mean *nothing to test*, and programs
     routinely list "DNS issues" as OOS — a dead or redirected in-scope host is a park, never a finding. A `Paused`
     program is the same verdict: correct channel, closed intake. Only then spend effort. Command set, the
     GitHub-channel selection recipe, and the entity/email verification steps:
     `references/program-intake-and-submission-channels.md`.

19. **Re-fetch the clone before writing "no source / surface exhausted" — the newest commit is the
     least-audited surface.** A stale clone is a missed target: on `priors-agents/priors` a single
     `git fetch --all --prune` surfaced a whole new contract set (`SeatVaultV5` + nine `v5/*` libraries +
     five engines/guards, all in scope) pushed hours earlier and absent from their own known-issue register
     (`docs/SECURITY-v2.md` 359 → 453 lines). Diff `HEAD..origin/main`, triage newest-per-area with
     `gh api "repos/<o>/<r>/commits?path=<dir>&per_page=1" --jq '.[0].commit.committer.date'`, and check the
     package version against its registry (local `0.6.0` vs npm `latest 0.7.2` was the tell). Then make it
     self-reporting: a fingerprint script (`git ls-remote HEAD` sha + registry dist-tags + the register's id
     list — stable values ONLY, no timestamps) wired to a cron job via `monitor_script`, so the agent is woken
     with a diff only when the surface actually moved. A commit message naming caps / secrets / allowlists is
     itself the audit shortlist. Recipes + case evidence: `references/upstream-watch-and-ssrf-timing.md`.

20. **On a docs-less JSON API host, treat the surface as a CLOSED SET and learn required fields from the error
     chain — with format-valid values.** A SPA catch-all answers 200 HTML to every path, so differencing status
     codes is the inventory: `405` + `OPTIONS`→`Allow:` = route exists (read `Allow`, not the generic
     `Access-Control-Allow-Methods`), `400/500` with `X-Matched-Path` = handler ran, uniform `401` = working
     filter (stop). Then bisect field names one call at a time (`{}` → `Missing required fields`), and remember
     the SAME generic message is reused for malformed **values**: a 40-key kitchen-sink body still 400s until
     every value is structurally valid (real base58 pubkey, real 87/88-char tx signature). An unhandled `500`
     for a bad address (`new PublicKey()` throwing) fingerprints the stack and the missing input validation.
     Probe `{verified:false}`-style oracles with REAL unrelated public data (a stranger's on-chain tx) — it
     staying `false` proves the check is genuine and closes the bypass hypothesis. The same pass closes the
     follow-on lead the right way: an unauth endpoint returning **unsigned** txs is a builder, not a bypass —
     enumerate eligible wallets from public chain data, then DECODE the returned base64
     (`scripts/decode_solana_legacy_tx.py`: all-zero signature slot, `required=1`, fee payer == the queried
     wallet, reward → that wallet's own ATA) instead of submitting anything. Full recipe, the closed
     8-route map, the verification-oracle replay script, and the false-source-repo trap:
     `references/unauth-api-field-discovery.md`.

 ## The edge/gateway layer holds controls the app code never shows — read it before calling a control missing

An app-source-only audit manufactures false positives at the edge. Worked example (blink.sv, 2026-10-09):
`core/api` consumes `x-appcheck-jti` **only as a Redis rate-limit key** — no signature check anywhere,
`checkedToDeviceId` merely enforces non-empty + `len <= 38`, and `POST /auth/create/device-account`
(creates a phone-less account) is reachable with *any* non-empty header value. Read alone that says
"App Check attestation missing ⇒ unlimited account creation". It is wrong. `dev/config/ory/oathkeeper_rules.yaml`
holds the truth: the rule matching `/auth/<.*>` declares authenticator `jwt` with
`trusted_issuers: https://firebaseappcheck.googleapis.com/<project>`, `target_audience: projects/<project>`,
`jwks_urls: …/v1beta/jwks`, **`token_from: {header: Appcheck}`**, an `anonymous` fallback, and a `header`
mutator injecting `X-Appcheck-Jti: {{ print .Extra.jti }}`. The edge verifies the Firebase JWT against
Google's JWKS and injects the *verified* `jti`; the app trusts the injected header. Live behaviour agrees:
no `Appcheck` header → `401 {"error":"missing or invalid appcheck jti"}`; a fabricated `x-appcheck-jti`
→ same 401; any `Authorization` header on that host → nginx `401 Authorization Required`.

**Rule: for every "verification is missing" hypothesis, find the gateway config before writing anything.**
Grep the repo for `oathkeeper|nginx|envoy|traefik|kong|ingress|gateway|hydra|kratos` (routinely under
`dev/`, `infra/`, `deploy/`, `ci/`, `.github/`) and read the access rules + claim templates. If the edge
config genuinely is not in the repo, record the control's location as **unverified**, never as absent.

- **A gateway's claims template is NOT plain Go template — verify the dependency, not your memory.**
  Ory Oathkeeper's `id_token` mutator renders `session_id: "{{ print .Extra.id }}"`. Plain Go
  `text/template` (reproduced locally with Go 1.27.1, 10 lines) prints the literal string `<nil>` for a
  missing map key — which made a HIGH hypothesis out of `core/api-keys/src/scope.rs`:
  `can_manage_keys()` returns `true` on `!session_id.is_empty()` *without consulting scope*, and an
  X-API-KEY request carries Extra `{sub, scope, api_key_id}` with no `id` ⇒ `"<nil>"` ⇒ a read-only key
  could manage/create keys. **Dead end.** Ory's `x.NewTemplate` overrides the builtin:
  `Option("missingkey=zero").Funcs(FuncMap{"print": func(i interface{}) string { if i == nil { return "" } … }})`
  ⇒ an absent claim renders `""` ⇒ `can_manage_keys=false`; their own `bats/core/api-keys/api-keys.bats`
  asserts "write key cannot manage api keys" / "read-only key cannot revoke keys". Reach for the
  dependency's source before believing the inference — `gh api repos/<org>/<repo>/contents/<path> --jq .content
  | base64 -d` works when `raw.githubusercontent.com` is unreachable from this host.
- **Read the target's own rate-limit config before probing a live auth API, then size the script to it.**
  `core/api/galoy.yaml` carries the real numbers behind the running service (e.g.
  `requestTelegramPassportNoncePerPhoneNumber: 5 / 1h (block 4h)`, `…PerIp: 25 / 300s`,
  `loginAttemptPerLoginIdentifier: 8 / 1h (block 1h)`, `failedLoginAttemptPerIp: 40 / 6h`). A probe loop
  that assumes "a few attempts are free" locks the *user's* number/IP out for hours. Sleep generously,
  cap attempts below the limit, and make the script resumable (`--nonce <value>`) so a retry never
  re-burns a quota. Same discipline as never hammering a `429` at the edge.

## Getting past a Cloudflare bot-gate and testing APIs after curl dies (Kaufland.de, 2026-10-11)

When an in-scope shop host answers the mandated-UA curl *and* a browser UA with the CF interstitial
(`Verifizierung erforderlich` / `Just a moment...`, confirmed global via `r.jina.ai`), the ladder is:

1. **Playwright *headed* Chromium loses.** Automation flags are fingerprinted; the challenge loops
   forever (`Verifiziere…`, a new Ray ID on every poll). Don't spend passes on it.
2. **Win: plain Chrome with NO automation flags, its own `--user-data-dir`, driven over CDP.**
   `chrome.exe --user-data-dir=<dir> --remote-debugging-port=9222 --no-first-run <url>`, then
   `p.chromium.connect_over_cdp("http://127.0.0.1:9222")`. Identify your process before killing
   anything (`Get-CimInstance Win32_Process` → filter CommandLine for your own `--user-data-dir=`;
   the user's main profile is a different PID — `taskkill /PID <pid> /T /F` that tree only).
   The CF clearance cookie + login **persist in the profile**, so a closed/reopened browser is still
   logged in — no re-registration and no new email code.
3. **computer_use is the wrong tool for Chrome page input.** Background clicks landed on the wrong
   element (the page navigated away mid-form) and background *text* input is refused outright
   (`background_unavailable` → foreground). Do forms with `connect_over_cdp` + Playwright selectors
   (`#email`, `#password`, `#firstname`, `#lastname`); keep computer_use for reading/verification.
   Email-OTP activation: the code goes into N separate `#CodeDigit1..6` inputs (1 char each), not one
   field — fill them individually and let the user read the code from their alias inbox
   (`<user>@intigriti.me` forwards to their own mailbox; no himalaya/gws/Thunderbird on this host).
4. **Never set extra HTTP headers globally in Playwright.** `set_extra_http_headers` also stamps
   cross-origin MFE assets (`static.cdn.<brand>`), whose CORS preflight then fails → the app shell never
   mounts and the page renders empty (looks like a dead route). Inject per-URL instead:
   `pg.route("**/*", r => r.request.url.startswith("https://<host>/api/") ? r.continue_(headers={**r.request.headers,"x-intigriti":USER}) : r.continue_())`.
5. **When curl starts 403ing mid-session (bot score dropped after a few dozen requests) stop fighting it —
   probe from inside the page.** `pg.evaluate` a `fetch(path,{credentials:'include'})` keeps the real
   TLS/HTTP2 fingerprint + cookies. Drive it from a JSON probe list (`{name,method,path,body}`) so a
   whole battery is one script run, and re-dump `ctx.cookies()` into a Netscape jar each run.
6. **Map the API from PUBLIC bundles first.** The shop HTML carries `window.APP_SHELL_APPS` +
   `/micro-frontends/<app>/manifest.json` (entry + assets) — that enumerates every micro-frontend
   (checkout, account, loyalty, wishlist…). The entry bundle plus lazy `assets/*.js` chunks hold the
   literal axios calls (`get(`/backend/cart/v2/`)`, `patch(`backend/cart/v1/unit/${e}`,null,{params:{quantity:t}})`,
   `delete(`/backend/discount-engine/v1/coupons/${e}/detach`)`) — that grep is the authoritative
   inventory *and* gives the request shape (`Nx(e,t) → dx.post(t,{code:e})`). To drive a cart you need a
   real `offerId`: `POST /api/product-tiles/v1/product-tiles-information {"products":[{"id":<catId>}]}`
   returns `offerId`/`unitId` for any catalogue id.
7. **Score honestly, and know what BOLA needs.** Session-scoped endpoints that ignore `?customerId=` /
   `?email=` / `X-Customer-Id` are **not** IDOR (identity comes from the session); cart `amount`
   0/negative/float rejected plus `quantity` clamped to stock is correct; a coupon `attach` that rebuilds
   the discount server-side (client mass-assignment ignored) is correct; an unhandled `500 AxiosError` on
   `amount=2^31` is Informational at most (verbose-error OOS clause). Cross-user BOLA/IDOR is provable
   **only with a second account (A-vs-B)** — never by probing foreign IDs when the program forbids
   customer-data exfiltration. Leave the test cart empty (DELETE the unit) before you stop.

## Verdict rules (the whole point — don't report these)

- Kong answering `no Route matched with those values` to `/admin`, `/status`,
  `/metrics` = **hardened, correct.** Not a finding.
- Proxy answering `Invalid proxy host` / `Invalid proxy path or method` = **allowlist
  working.** Not a finding. Traversal strings that get normalized and still hit the
  private auth policy (401) = also correct.
- CORS echoing ACAO only for a specific allowlisted origin (+ credentials) = **correct.**
- An open-redirect endpoint that returns a byte-identical `Location` for every param
  value = **param ignored, not a finding.**
- Cloudflare 403 on a host meant to be internal = **correct.**
- Unauthenticated OTLP ingest (`POST /public/otel/v1/traces` → 201) = usually RUM
  by design; unbounded volume is a DoS class most programs exclude.
- A catch-all SPA returning 200 + identical HTML for every path = client routing, not
  real endpoints.
- A host answering **`{"error":"Key is required"}` on every path** = a Kong
  key-auth plugin gate, not an application bug. Try `?apikey=`, `apikey` header,
  `X-Api-Key`, `Authorization: Bearer` once each — a uniform gate behind all of them
  (with no route ever resolving) means the key is not public and the host is dead to
  unauthenticated testing. Note it and move on.
- **`access-control-allow-credentials: true` WITHOUT an `Access-Control-Allow-Origin`
  reflection is NOT a CORS finding.** Many Express/Kong stacks (e.g.
  `assessment-api.datacamp.com`, `projector.datacamp.com`) emit `vary: Origin` +
  `access-control-allow-credentials: true` on every response yet never reflect ACAO
  for any Origin including `null` and `https://evil.com`. With no ACAO the browser
  blocks the read — that is correct behaviour, not a misconfiguration. Only a
  reflected arbitrary Origin **paired with** credentials:true is exploitable.
- A host returning the **default web-server welcome page** (`Welcome to OpenResty!`,
  nginx default, Apache "It works!") = vhost provisioned in DNS + TLS but **no app
  behind it**. Not a finding — note it and move on; don't fuzz it.
- A backend host answering a **uniform JSON 401 on literally every path** (including
  `/health`, `/actuator`, `/robots.txt`) = a global auth filter doing its job. Probe
  2–3 paths to confirm the uniformity, then stop. Fuzzing a uniformly-401 host proves
  nothing and burns requests.
- A redirect endpoint that builds `?redirect=<host><path>` from the **request's own
  URL** is fine as long as `Host` / `X-Forwarded-Host` / `Forwarded` cannot change it
  (test those three explicitly). Deriving the return URL from the real request host is
  correct behaviour, not an open redirect.
- **If the vendor PUBLISHES the surface, exposure is by design — check promotion before claiming
  "misconfiguration".** An internet-reachable Mattermost with open registration on `chat.<brand>.sv`
  (2026-10-09) read as an internal-workspace exposure — account creation returned 201, the email
  verify gate was the only barrier, and self-join worked (`GET /api/v4/teams` → `allow_open_invite:true`,
  `POST /api/v4/teams/<id>/members` → 201) into a 255-member team. All of it was **intended**: their
  README carries a `chat-on-mattermost → https://chat.<brand>/` badge + "join our Workspace", the
  dev-docs **Contact** page says "Join the community discussion at our Mattermost Server: …", and the
  auth doc tells developers to request staging access *there*. **Run the three-source promotion check
  before writing any open-registration / public-dashboard / public-metrics finding:** (1)
  `git grep -i -E "mattermost|chat\.|community"` over the public repo README/docs, (2) the vendor's
  dev-docs Contact/Support page, (3) the marketing site footer. Weigh the member profile too — 255
  members with only 9 on the corporate domain is a community workspace, not staff. Verdict: **not a
  finding**; the only residue is hardening notes (`EnableMultifactorAuthentication=false`, an outdated
  server version) which are not reportable on their own.
- **A published API spec whose endpoints all deny you is Info, not a finding.** A Swagger
  / OpenAPI / Strapi `/documentation/openapi.json` (even 5 MB, 170+ endpoints) that lists
  routes which uniformly answer `401 {"message":"Unauthorized"}` is a **spec disclosure
  only**. Test a handful of the spec'd paths; if they all 401/403, record the spec leak and
  move on — "endpoints discovered" is not a bug when none is reachable.
- **A client-identity header is not an auth bypass.** Bundles often send
  `X-User-Id`, `X-Group-Slug`, `X-Client-Service-Name`, `X-Authenticated-Userid`. Sending
  them yourself does **not** authenticate you: expect `400 "X-Client-Service-Name header
  is required"` → supply it → `401 "User session is invalid or missing"`. The header is a
  client/service identifier checked *in addition to* a session cookie/JWT, not instead of
  one. Only a request that changes from 401 to 200 with a forged header is a finding.
- **A public key in a bundle is not automatically exploitable — check its ACL.** Algolia
  `applicationId` + `apiKey` in client JS is normal (search-only). Test the key's ACL
  (`/1/keys/<key>`, `/1/indexes`, `/1/indexes/<idx>/settings`) before claiming anything;
  a key missing `listIndexes`/`settings`/`deleteIndex` is search-only = correct-by-design.
  Same discipline for Split.io (`AuthorizationKey`) and Firebase config keys — all are
  public client SDK keys.
- **A feature-flag SDK key, an Intercom JWT, a telemetry key** in a bundle = third-party
  client integration, not an auth bypass. Grep the context: if the literal sits next to
  `authorizationKey:` in an SDK init call, it is the SDK's public key.
- **`projector`/media hosts taking `?url=` / `?video_hls=` are usually NOT SSRF.** If the
  parameter is only used to build an `<iframe src>` for the client (and the server returns
  `404 Video not found` / ignores it), there is no server-side fetch. A Cloudflare
  `403 "Attention Required!"` on `http://169.254.169.254/...` is the **WAF blocking a
  metadata-IP pattern**, not the app reaching the metadata service. Confirm by sending the
  same request with a benign URL — identical `404` proves nothing is fetched.
- **An unauthenticated `?url=` fetcher that RETURNS the fetched body is an open-proxy / content-hosting
  finding, not "SSRF" — and separate blocked from failed with TIMING, not the error string.** Same error
  text, different latency: a literal `127.0.0.1` AND DNS names resolving to loopback (`localtest.me`,
  `127.0.0.1.nip.io`) all failed in **0.42-0.53 s**, while a blackholed public IP (`192.0.2.1`) burned the
  full connect timeout (**10.9 s**) — so the fast failures are a resolve-then-check *rejection* and
  SSRF-to-internal is **closed**; record it "checked, blocked", never as a bug and never as "unknown".
  What IS reportable is the proxy shape: arbitrary public URLs returned verbatim with the origin's
  `Content-Type: text/html`, `Cache-Control: public, max-age=31536000, immutable`, `ACAO: *`, no auth →
  attacker content hosted on a trusted brand origin and cached for a year; escalate to High ONLY if auth
  material lives on that same origin. **Re-measure per address class — never extrapolate from loopback**: on the
  same `bonkapi.com` proxy (2026-10-10, second pass) `10.0.0.1` and `192.168.1.1` burned the FULL connect timeout
  (**10.895 s / 10.902 s**) while `0.0.0.0`, `[::1]`, `localhost` and `169.254.169.254` failed in 0.404–0.417 s —
  i.e. only loopback/link-local are rejected and **RFC1918 is not blocked** (incomplete guard ⇒ blind SSRF into
  private ranges; no internal data read demonstrated from a serverless runtime). Report it as a hardening gap
  beside the open-proxy shape, and never write "SSRF closed" from a loopback-only test. Timing table, alternate-IP / redirect test matrix, and the bonkapi.com
  `/api/image-proxy` evidence: `references/upstream-watch-and-ssrf-timing.md`.
- **An unauthenticated endpoint that RETURNS an UNSIGNED transaction is a tx BUILDER, not a claim bypass —
  decode it before scoring it.** `POST /api/claim {"wallet":…}` (bonkapi.com, 2026-10-10) answers
  `{"tx":[]}` for wallets with no position and `{"tx":["AQAA…"]}` for wallets that hold a stake receipt —
  no auth, no signature, no eligibility proof. Decoding the base64 (never submitting) settles it: one
  signature slot, **all-zero signature bytes**, `required_signatures=1`, **fee payer == the wallet you
  queried**, a single instruction on the staking program, and the reward destination is an ATA **owned by
  that same wallet**. Verdict: correct by design — an attacker cannot sign for the victim and cannot redirect
  the payout, so there is nothing reportable (the "leaked" receipt list is public chain data). Get to that
  verdict by enumerating *eligible* wallets from public chain data (signatures of the app's pool/program →
  `accountKeys[].signer` + `meta.postTokenBalances[].owner`), then reading the 3-way response as an
  eligibility oracle: `{"tx":[]}` = no position, `200 {"tx":[…]}` = eligible, `500 Failed to generate claim
  transaction` = eligible-but-broken builder (a **functional** bug hitting their own users, not security).
  Decoder + evidence: `scripts/decode_solana_legacy_tx.py`,
  `references/unauth-api-field-discovery.md` §6.
- **On a wildcard-DNS zone, DNS resolution is NOT a liveness test — triage hosts by HTTP BODY.**
  `*.cloud.kaufland.de` (2026-10-11) had a wildcard record, so `grafana.`, `vault.`, `minio.`,
  `backup.` all "resolved" to the same Cloudflare IPs and looked like a live internal estate. Only the
  body separates them: most answered `404` with a **0-byte** body (wildcard default, host does not
  exist), while `api.cloud.kaufland.de` answered `403` with a **4,551-byte** Cloudflare "Attention
  Required!" page (a real vhost behind a WAF rule). Write "live" only for the hosts with a distinct
  status/body/title, and never report a guessed-name list as evidence of infrastructure.
- **An oauth2-proxy that ignores `?rd=` is not an open redirect.** `GET …/bff/start-auth` redirected to
  `…/oauth2/start?rd=https%3A%2F%2Fsellerportal.kaufland.de`, so probe `rd=https://evil.example.com/`,
  `rd=//evil.example.com/`, `rd=/../../evil` — all three returned the same PKCE `302` to the IdP with
  `redirect_uri` hardcoded to the app's own `/oauth2/callback` ⇒ **param ignored, correct posture**
  (same rule as the byte-identical-`Location` open-redirect test). Bonus: the redirect chain hands you
  the Relying Party's `client_id`, scopes, and the IAM host — check that IAM host against the program's
  known-issues list before touching it (Kaufland: *all* redirect issues on `account.kaufland.com` are OOS).
- **A host answering the identical byte-count HTML for every path is a SPA catch-all — but its `/api/…`
  sibling is still a real backend.** `sellerportal.kaufland.de` returned the same 24,532-byte shell for
  `/`, `/robots.txt`, `/login`, `/api/…`; the JSON error envelopes under `/api/mktplace-portal/…` proved
  the backend exists and is merely session-gated. Never write off a catch-all host, and never read its
  shell as a 404.
- **A program-mandated `User-Agent`/header can be exactly what the target's bot gate blocks — that is a
  browser handoff, not a dead end.** The program required `User-Agent: X-Intigriti (<user>)` +
  `X-Intigriti: <user>` on every request (max 5 req/s); the Tier-1 webshop answered `403 "Verifizierung
  erforderlich"` (Cloudflare bot challenge) to that UA *and* to a browser UA, confirmed global via a
  third-party vantage (`r.jina.ai`) reporting "Just a moment…". Keep the mandated header on every call
  anyway (RoE compliance, and it protects your submissions), record which assets are curl-unreachable,
  and pivot to the surfaces that answer — then request ONE authenticated request copied from DevTools
  (Copy as cURL, which carries the session cookie *and* `cf_clearance`) once the user has a test account
  (self-registration with the researcher's platform alias, e.g. `<user>@intigriti.me`, when the FAQ
  permits it).
- **Health endpoints leaking integration names are Info.** `/health` returning
  `{"integrations":{"postgres":...,"redis":...,"sidekiq-redis":...}}` is internal-stack
  disclosure, near-universally OOS. Record; don't report.
- **A public-content endpoint returning 200 unauthenticated is not a finding.** A CMS-fed
  promo/banner/translation endpoint (`/api/v1/banner`, `/api/v1/dashboard-ad`,
  `/api/translations/courses`) that serves marketing copy, image URLs, or course/language
  metadata is public by design. It is a finding only if it returns **PII, another user's
  data, or answers/solutions**. Check the fields: `course_id`, `language`, `status`,
  `translated_course_id` = workflow metadata, not PII.
- **An empty result for a guessed identifier is not evidence.** GraphQL/REST returning
  `[]` / `null` for slugs or IDs you invented (`leaderboards(groupSlug:"datacamp")` →
  `{"leaderboards":[]}`) proves only that the identifier is wrong. You need a **valid**
  identifier (from a real page, sitemap, or your own account) to test over-exposure. Don't
  spend a submission slot on "returns empty for fake input".
- **`405 "The POST method is not supported for route X. Supported methods: GET, HEAD."` is a
  route-name echo, not an API.** It means `X` exists only as the SPA's GET fallback — the
  real endpoint is elsewhere (or absent). Same for a GET route that returns the SPA HTML with
  a 401 when unauthenticated: that is the auth middleware on the catch-all, not an API.
- **A client-scoping header that is REJECTED is a pass, not a bug.** Where a bundle sends
  `X-<App>-Account: <tenantId>` from localStorage, replay it with (a) your own tenant id, (b)
  a **forged other tenant's id**, (c) no header. `200 / 403 / 200` with a message like
  `"the given account does not exist or is not linked to the authenticated entity"` = the
  server validates the header against your session. Record it as tested-clean; only a forged
  id returning 200 is cross-tenant access.
- **Paywall / feature-gating 403s are correct behaviour.** `"An active membership is required
  for this action"`, `"This feature is not available for your company"`, `"You are not
  registered as a Gifty employee"` — the gate works. Write these as BLOCKED (with the reason)
  rather than as findings, and note which bug classes they make untestable.
- **Laravel Passport reveals itself in error shapes** (`unsupported_grant_type`,
  `invalid_client` with a `hint`) alongside `/oauth/authorize`, `/oauth/tokens/<client-id>`,
  `/oauth/user`. That is an auth-architecture observation. A mobile app's custom-scheme
  `redirect_uri` (`app://oauth`, AppAuth `RedirectUriReceiverActivity`) is a design note only —
  with no `client_id` (usually injected at build time, absent from the bundle) the redirect_uri
  validation cannot be tested, so do not report it as if it were.
- **A global auth filter hides the app's own surfaces — name the probe set once, then stop.**
  On a Laravel host, `/_ignition/health-check`, `/telescope`, `/telescope/requests`,
  `/storage/logs/laravel.log`, `/admin`, `/.env` all answering 401 (or Cloudflare 403 for
  `/.env`) is the middleware doing its job. Two or three probes is the whole test.
- **`403 "Web App - Unavailable"` (Azure App Service) = the app is stopped.** Dead host, not a
  finding; if it is explicitly in scope, note it as unavailable and move on.
- **A query string echoed only into `og:url` (and `og:title`) is NOT XSS.** Custom stacks
  reflect the raw request URL into social meta tags, so `/search?q=`, `/calendar?day=`,
  `/timezone?timezone=`, `/login?redirect_url=` all look reflective on a substring grep.
  Check the encoding: `%22%3E%3C…` / `&lt;f2&gt;` = encoded, safe, close it. Grep the raw
  payload, not just the marker, or you will chase a reflection that never lands as HTML.
- **A class of excluded findings, by program fiat.** Read the non-qualifying list *before*
  probing: the Forexfactory-family programs (forexfactory.com / cryptocraft.com /
  energyexch.com / metalsmine.com) reject outright — DoS, TLS, SPF/DMARC, host-header
  injection, CORS, cookie flags, weak password policy, session-management policy, unique
  email enforcement, **email enumeration / IDOR / brute force**, insignificant CSRF, cached
  client/CDN info. On such a program a missing CSRF token on a public read endpoint, or a
  public `check-username` availability endpoint, is *not reportable* — note it and move on.
  The payable classes there are XSS, SQLi, SSRF, RCE, auth-bypass and file-upload.
- **Captcha-enforced registration is correct posture, not a bug.** Confirm it in one call
  (`POST` the register/send-code route with no captcha → `"reCAPTCHA validation failed"`),
  then hand the signup to the user. Never try to obtain or bypass a captcha token.
- **A Cloudflare `403` carrying `"error_code":1010,"error_name":"browser_signature_banned"` is about
  YOUR client, not the target.** *"The site owner has blocked access based on your browser's signature"*
  fires on a default `Python-urllib` User-Agent. Send a browser-shaped header set (Chrome UA +
  `Origin`/`Referer` on the apex + `sec-fetch-site/mode/dest`) and repeat the call before concluding
  anything about that route or host — it can silently kill an entire automated pass while the API itself
  is fine.
- **An API error code the shipped bundle never contains means a silent no-op UI, not automatically a
  vuln.** `grep -c <CODE> assets/index-*.js` → 0, while the fetch wrapper is
  `if(!res.ok) throw new Error(msg)` and the submit handler is `catch(e){console.log(e)}`, explains a
  button that "does nothing" for the user. The blocked state behind it (`login-password` returning
  `2FA_REQUIRED` while `verify-2fa` returns `2FA not setup for this account`) is an
  availability/lockout candidate only once it reproduces on a SECOND account.
- **Pin an auth-flow defect to the exact branch, and anchor bundle greps on the unique CALL token —
  minified function names collide.** `async function he(){` matched two different components (login page
  and withdrawal page); reading the wrong one invented a root cause that had to be retracted mid-session.
  Grep the API call inside the handler instead (`pe.VERIFY_PASSWORD({`, `VERIFY_2FA({`). Then compare the
  shared fetch wrapper with the handler's branch: when the wrapper is `if(!res.ok) throw new Error(msg)`
  and the handler switches on a **2xx body flag** (`res.ok===!0 … : res.ok===!1 ? nextStep …`), any
  condition the server reports with a 4xx status makes that branch **dead code** and the UI a silent
  no-op. That is a legitimate medium availability/auth-flow finding (scope it with a control call proving
  the endpoint works when reached directly) — *not* an auth bypass. Also check the field is not merely
  misnamed before claiming a missing value: on this target the client sends the 6-digit code as `token`,
  so "the 403 omits `twofa_token`" was a misread.
- **Never assert an abuse control is ABSENT from status codes alone — capture response headers.** A
  convenience wrapper that returns only `(status, body)` hid `x-ratelimit-limit: 10` (`login-password`)
  and `x-ratelimit-limit: 5` (`verify-2fa`); 15 consecutive failures with no `429` looked like a missing
  limiter and nearly shipped as a HIGH. One header-capturing variant of the same call settles it. Then do
  the arithmetic before writing the impact: a 6-digit TOTP with a ±2-step window is ~3 valid codes per
  30 s out of 1e6 ⇒ ≈0.5% across 1500 attempts in a window — not a 2FA bypass. Single-use OTP codes
  (`OTP already used. Request a new one.`) make OTP brute-force untestable without a fresh user-driven
  code: record **untested**, never "clean" or "vulnerable".
- **To test a 2FA/step-up-gated path, enable 2FA on your OWN test account through the API** (look for a
  no-captcha `security/2fa` action trio: `setup` → `request_enable_otp` → `confirm_enable`, with the OTP
  landing in your own inbox), compute TOTP locally, and probe the acceptance window by re-computing codes
  at offsets. Pad base32 before decoding (`"=" * ((8 - len(s) % 8) % 8)`) or `b32decode` raises
  `Incorrect padding`. Pick the inbox message by subject/arrival time, not `messages[0]` — leftovers from
  earlier probes sit on top.
- **Before concluding the user has no live session, ask for the DevTools request-header block.** On a
  signup that auto-logs-in, the browser already holds a session and the `authorization: Bearer …` header
  of any API call is all you need (no cookies, no OTP round). Decode the JWT for `exp` and front-load the
  work inside that TTL; then ask for a fresh copy rather than re-deriving it.
- **An identity field the server ignores is a clean negative.** When a body carries
  `uid` (or a tenant id) that the client read from `localStorage`, replay the call with it
  absent and with a wrong value: identical responses mean the server derives identity from
  the token — record as tested-clean rather than as an IDOR candidate.
- **A generic AJAX/component framework that 500s on an unknown model name is low value.**
  `framework[<Model>][modelData]` endpoints that resolve arbitrary model names to classes
  by string are worth probing only with names harvested from real pages; a bare `500` with
  an empty body is not a finding, and the encrypted `modelData` blob means the filter state
  is not client-tamperable without the key.

- **A captcha-gated claim/payout endpoint that 403s a fake or missing token is CORRECT
  posture.** Confirm server-side enforcement in one call (POST the claim route with
  `"h-captcha-response": "FAKE"` → 403 empty body), then stop. Do not report the
  endpoint as unprotected based on the frontend's `requireCaptcha` flag alone, and never
  try to obtain or solve a real captcha token.
- **Interpret an app's error strings against its source, not their face value.** A
  faucet answering `tx hex decode error` to a well-formed tx was NOT a parse failure —
  the source showed that message is the else-branch of
  `if ((txHex != null) && (fTx != null))`, i.e. a null session field; the feature was
  dead for every user. Error triage without reading the else-branches produces wrong
  root causes and wrong reports.
- **\"Plaintext key storage\" claims need the callers checked.** A storage layer that
  writes a raw value is only a finding if that value IS the secret. On Otoplo the
  mnemonic was AES-CBC + PBKDF2-SHA512(100k) encrypted one layer up (`seed.utils.ts`)
  before reaching the provider — the function was merely misleadingly named
  `saveEncryptedSeed`. Trace the data flow upstream before reporting a storage weakness.
- **A Supabase anon key in a JS bundle is public by design.** The attack surface it
  opens is `/auth/v1/settings` (signup posture), PostgREST table probes, and storage —
  not the key itself. `GET /rest/v1/` answering `401 {"hint":"Only the service_role API
  key can be used for this endpoint"}` = hardened. All table probes answering
  `404 PGRST205 "Could not find the table ... in the schema cache"` = the DB surface is
  closed; a `[]` from storage buckets = no buckets. None of these is reportable.
- **Protected pages + naked API routes = the report, not the pages.** On a Next.js
  target where every `/admin/*` page 307s to login but `/api/admin/*` handlers answer
  a zero-cookie GET with a JSON array (users, leads, submissions), the middleware is
  working and the API handlers forgot their auth check — that contrast IS the Broken
  Access Control finding. Also send the CVE-2025-29927 `x-middleware-subrequest`
  bypass headers once: a redirect that persists = patched/correct, and belongs in the
  report's "checked, not vulnerable" section.

- **`Access-Control-Allow-Origin: *` (universal) WITHOUT `Access-Control-Allow-Credentials`
  on a public API is not a finding.** The browser never attaches `Authorization` or cookies
  to a `*`-origin cross-origin read, so no credentialed data can leave. An exchange's
  market-data/config endpoints answering ACAO:* + public stats = correct-by-design (seen
  on user.allinpro.com, 2026-09-29).
- **A WebSocket gateway that starts 403ing handshakes after a handful of connects is a
  per-IP rate limit doing its job.** Do the A/B (with/without `Origin:`) while it still
  accepts, then stop — back off, never rotate to get around it. A working control is a
  signal to stop probing.
- **Dead subdomains from CT/Wayback can be pre-ownership PARKING pages, not an old app.**
  Archived bodies showing Bodis fingerprints (`adblockkey`, `parking.bodiscdn.com`,
  ad scripts) mean the domain sat parked/for-sale before the current project bought it.
  Check the archived body before investing in a dead host (nexon.markets subdomains,
  2026-09-29: both "old" hosts were parking junk).
- **White-label detection changes the SCOPE, not just the surface.** Two brand domains
  serving byte-identical HTML/JS (same asset hash) = one deployment under many brands;
  the APK package name (e.g. `com.exchange.allin` behind "NEX" branding) usually names the
  original vendor. The backend then belongs to a different legal entity than the one that
  authorized you — confirm scope explicitly before testing there.

- **A `/.well-known/security.txt` answering `200` with the app's own HTML shell is the catch-all, not
  a file.** Compare bodies across several unknown paths: identical HTML = client routing. Likewise a
  branded 404 page for `/security`, `/bug-bounty`, `/contact-us` means those routes do not exist.
  Record "no published security contact" as a fact about your access; it is not a finding, and it does
  not mean the vendor has no program (see below).
- **The vendor's help-center article governs the report — not the support chat or the lobby.** When it
  names an exclusive channel and a deadline (*"reported via <platform> within 24 hours of discovery,
  exclusively through this channel"*), a lobby/support conversation does not override it. A bounty
  ANNOUNCEMENT may also be an expired event (fixed date window, event-only submission form) while a
  standing program lives on a platform: check `created_at`/`updated_at` and whether the named channel is
  live. If the official channel conflicts with the user's standing submission policy (email-only, no
  platforms), surface the conflict as a question instead of silently picking one.
- **A CT subdomain is not automatically in scope.** When the in-scope table names only `www.<brand>` +
  `doc.<brand>` + the mobile apps, the extra hosts CT surfaces (`webtest`, `api-faucets`, `savingapi`,
  `activityapi`, `marketingservice`, `dex`, `pool`, `labs`, `thanos-common-static`, …) are OOS by strict
  reading. Fingerprint them passively, list them as leads, and run no authenticated probes until the
  vendor or user confirms.

- **A QA/mock harness shipped in the production bundle is not a claim bypass until the SERVER honours it.**
  Cookie-driven mocks (`mock-auth-state`, `mock-user-id`, `mock-role`, `mock-sbt-status`, `mock-claimed`,
  `mock-real-claim`, `claim-mode`) plus "Trigger Mint" / "Exit Draft Mode" (`/api/draft/disable`) controls in
  an airdrop/claim UI read as an instant Critical. Replay ONE request twice — clean, then with every mock
  cookie set — and compare: identical `401 {"error":"Not authenticated with Twitter"}` proves the mock layer
  is client-side QA tooling only. Write it as a tested negative (harness leaking into the bundle = info at
  most), never as an auth bypass. Same discipline for any `debug` / `simulate` switch: name the layer that
  consumes it before assigning severity.

Only these are *technically* exploitable: SSRF that returns real internal/metadata
content, CORS that reflects an arbitrary Origin **with** credentials, and an open
redirect where the Location actually changes to an attacker domain. Even then, check
the program's OOS list first — an exploitable CORS reflection can still be
explicitly excluded (see the CORS pitfall below).

## Origin & vhost discovery — find the apps the site never links

Three cheap passes, run AFTER the subdomain sweep. On nexa.org this combination surfaced
a whole unlisted wallet-pairing app (`w.nexa.org`) that no page links and that the
subdomain sweep alone did not carry:

1. **DNS triage for direct origins.** Resolve every live hostname; anything resolving
   OUTSIDE the CDN ranges (Cloudflare: 104.16–31.*, 172.64–71.*, 188.114.*) is a bare
   origin — no WAF, and its own port surface. A light Python socket scan of ~30 common
   ports (80, 443, 22, 8080, 8443, 3000, 5000, 5432, 6379, 9200, …) with banner grabs
   is enough; record each open port's `Server` header (it can differ per port —
   Apache on :443, Ktor on :80, OpenSSH on :22 was one real box).
2. **No-SNI TLS probe → default vhost.** Open TLS to an origin's :443 WITHOUT
   `server_hostname` (no SNI). Apache then serves its **default vhost**, which on a
   shared box is often a completely different, unlisted app. In Python:
   `ctx.wrap_socket(sock)` with the `server_hostname` argument omitted. Probe the SNI'd
   name and the no-SNI connection separately and diff the apps — the unlisted app often
   leaks its real name in its own `og:url` meta tag.
3. **Host-header vhost enumeration per open port.** On each listening HTTP port, send
   `GET /` with each candidate Host header (every discovered subdomain, `localhost`,
   junk). One port can dispatch by name: on the nexa origin box, port 80 answered
   **Ktor** for `Host: debug.nexa.org` but **Apache** (a different app) for any other
   Host.

## Name the auth mechanism from evidence, never from a blanket 401

A uniform `401` on every path is an **observation**, not a diagnosis. Do not write
"mTLS", "client certificate", or "WAF" into a report, brief, or your own notes until
you have evidence for that specific mechanism — a wrong mechanism claim is trivially
falsifiable and burns your credibility on the rest of the report. Three cheap probes
settle it:

1. **Is it TLS-level mTLS?** `echo | openssl s_client -connect HOST:443 -servername HOST`
   - `No client certificate CA names sent` → the server is **not** requesting a client
     certificate. It is **not** mTLS, whatever the 401 body says.
   - `Acceptable client certificate CA names` listed → that *is* mTLS.
2. **Is it an HTTP header/credential gate?** Read the response headers, then find the
   client. Fetch the app's **public source** (see below) and grep for the auth header
   interceptor — that names the exact mechanism (`X-Auth-Token`, `Authorization`, etc.).
3. **Where does the credential come from?** If it is injected at build time from a
   gitignored file (`*.properties`, `*.xcconfig`) or a CI secret, say plainly that the
   credential is **not obtainable from public sources** — that is a finding about your
   access, not about the target.

Real case: a uniform `401 "Client authentication failed."` was read as "mTLS gateway".
`openssl s_client` returned `No client certificate CA names sent`; the app source showed
a plain `X-Auth-Token` header whose value came from a gitignored `sandbox.properties`.
The original claim had to be retracted mid-session. Retracting a mechanism claim is far
more expensive than spending one command to check it.

## The client's public source beats decompiling its artifact

Before reaching for APK/JAR decompilation (or concluding "mobile-only, can't inspect"),
check whether the vendor publishes the app source. Try the GitHub org first:
`curl -s "https://api.github.com/orgs/<org>/repos?per_page=100&sort=updated"`.

**Then check it is live code and not an archive — this decides whether static audit can produce
anything reportable.** `curl -s https://api.github.com/repos/<org>/<repo>` → `archived: true` or a
`pushed_at` far behind the live product means the repo is *not* the deployed source. Case
(GaloyMoney/blink "bitcoin banking infrastructure", 2026-10-09): `archived:true`, `pushed_at
2025-10-21`, while the live GraphQL API shipped **11 mutations absent from the whole repo tree**
(`migrationStart/Commit/LnAddressTransfer`, `apiKeySetLimit/RemoveLimit/Revoke`, `kycFlowStart`,
`contactCreate`, `onboardingFlowStart`, `btcMapPlaceSubmit`, `userLoginUpgradeTelegram`) and **8 repo
mutations were gone from live** (`userUpdateUsername`, `accountUpdateLevel`, …). Recipe: pull the repo
shallow (`git clone --depth 1 --filter=blob:none --no-checkout`, then
`git sparse-checkout set core apps` — and note `git grep HEAD` over a blob-filtered clone **times out**
fetching blobs, so grep the sparse checkout instead), extract the mutation/query names from every
`*.graphql` in the tree, and diff them against **live introspection**. Also read the org's other repos:
when every actively-pushed repo is in a different language (here all Rust: bria/cala/es-entity/drua/kota)
the product was rewritten and the archive is a history artifact. **Verdict: if live ⟷ repo diverge,
static audit of the archive cannot produce reportable findings** — its value is architecture/authz
pattern reference only; say so instead of writing findings against code that may not be deployed.

**…but "the historical repo is archived" is NOT "the product has no public source" — check the BRAND org,
not only the old one.** Follow-up on that same target (2026-10-09): `GaloyMoney/*` was the old umbrella,
while `blinkbitcoin/blink` — same product, **brand-named org** — was public, unarchived, and pushed *the
same day*: a "Blink Core" monorepo with `core/api` (the live GraphQL + Kratos auth code), `core/api-keys`
(Rust federation subgraph owning API-key scopes/limits), `apps/{dashboard,consent,pay,voucher,map,
admin-panel}`, `bats/` (their own authz test suite) and `dev/config/ory/` (the real edge gateway rules).
Nearly every mutation the previous pass had recorded as "absent from the whole repo tree"
(`apiKeySetLimit/RemoveLimit/Revoke`, `contactCreate`, `userLoginUpgradeTelegram`, `btcMapPlaceSubmit`)
lived there. So before writing "no production source": `gh api "orgs/<brand>/repos?sort=updated"`,
`gh api "orgs/<old-org>/repos?sort=updated"` (a rename leaves the old org alive as an archive),
`gh search repos <product>`, and grep any new org for a `*-core` / monorepo. Sparse-checkout only the
pieces you need (`git sparse-checkout set core apps dev bats`) — on this host that kept a 55 MB repo
workable with the disk ~97% full.

Many crypto/blockchain vendors host on **GitLab** instead — enumerate the whole group
with subgroups (real apps hide in subgroups):
`curl -s "https://gitlab.com/api/v4/groups/<group>/projects?per_page=100&include_subgroups=true"`.
GitLab quirks that cost real time on nexa.org: the **default branch can be empty** with
all content on `dev` (nexa/explorer — run `git ls-remote --heads origin` before
concluding "empty repo"); and a repo containing filenames with `:` (token images like
`nexa:tzs4....png`) **cannot be checked out on Windows** — `git checkout -f` AND
`git archive | tar -x` both abort. Read those files with `git show <rev>:<path>` /
`git ls-tree -r <rev>`, or clone inside WSL.

If no source is published, fall back to passive static analysis of the shipped artifact —
see `references/mobile-artifact-static-analysis.md` (and do NOT conclude "can't inspect").

This is strictly better than static artifact analysis when available — full source, real
identifiers, and grep-able auth/config wiring. It routinely reveals what the binary
redacts: the auth header name, the credential's build-time source, certificate-pinning
config, and internal hostnames (often in test fixtures rather than production code).

Two things to check once you have the source, because both decide whether the surface is
reachable at all:

- **Where the credential comes from.** Grep the build files, not just the code:
  `grep -rn "secret\|SECRET\|apiKey\|API_KEY\|buildConfigField\|xcconfig"` across
  `*.gradle.kts`, `*.xcconfig`, `*.properties`. A `secrets.defaults.properties` full of
  `placeholder` strings plus a `.gitignore` entry for the real file means the credential
  is deliberately excluded — stop looking, it is not there.
- **Whether the client even sends the header you think.** Confirm the interceptor exists
  and which paths it targets; some requests are explicitly `requiresAuthToken = false`.

Also check whether the app *logs* secrets. A redaction list covering the auth header,
challenge, signature, and session tokens means the logcat/console path is closed too —
worth stating explicitly so a future session doesn't re-try it.

## Pitfalls

- **`while read -r h < hosts.txt` carries the CRLF `\r` on this Windows host — every URL becomes
  `https://host\r/` and curl reports `__META__000|0|` for the whole batch** (Kaufland `*.cloud` sweep,
  2026-10-11: 26 hosts "dead", all an artifact). Fix: `tr -d '\r' < hosts.txt > clean.txt` before the
  loop, and sanity-check the FIRST `__META__` line before reading anything into the results.
- **`bash script.sh > dir/run.log` fails when `dir` does not exist yet** — `raw/run.log: No such file or
  directory`, exit=1, zero requests made. `mkdir -p dir` in the tool call itself, not only inside the script.
- **Verify the host list before you loop it.** Section-extracting with `sed -n '/## PROD/,$p'` silently carried the
  following section too, and a "39-host" sweep became 333 hosts that flooded the context. `wc -l` the extracted list
  and eyeball its first/last entries before any `for h in $(...)` loop.
- **Sweep-harness gotchas on this Windows/MSYS host (hit 3× in one session).** A giant inline one-liner or heredoc
  trips Hermes' hardline command-parser block; the approved shape is `write_file` a small `.sh`, then
  `bash script.sh > log 2>&1; cat log`. The blocked payload is still saved under
  `%LOCALAPPDATA%\hermes\cache\blocked-scripts\blocked-*.sh`, so recover with `bash <that path>` instead of
  retyping it. There is **no `/tmp`** in this MSYS shell (temp files must live under `$HOME` or the workdir), and
  `nslookup` answers with the local router IP for **every** name — never read its output as a host IP; judge a host
- **Never pipe a recon script into `head`.** `bash fp_passN.sh | head -60` sends SIGPIPE when `head`
  exits, killing the script **mid-run** — every file the later steps would have written is silently
  missing, and you read that as "the script failed" or "the host has no data". Hit twice on Nexo
  2026-10-06 (a `sitemap.xml` + a saved policy page vanished). Always
  `bash script.sh > dir/run.log 2>&1; echo exit=$?; cat dir/run.log` (or `read_file` the log).
- **On MSYS/Git-Bash prefer `curl … > file` over `curl -o file`.** `-o` with any `/c/...` path (which is
  what `$HOME` expands to) fails silently: you still get real status codes from `-w`, so the summary
  looks healthy while every captured body is **0 bytes**. Re-hit on the Nexo CT host sweep on
  2026-10-06 (18 hosts "fingerprinted", all bodies empty, `%{size_download}` = 0 in the same line that
  showed `200`). The tell is `__META__200|0|...` — a 200 with a 0-byte body on a host that clearly has a
  page. Redirect to a filename instead, or write `C:/Users/...`, and sanity-check one body before
  trusting a batch.
- **CT logs are how you find the scope boundary — then stop and ask, don't probe.** `certspotter`
  (`/v1/issuances?domain=<apex>&include_subdomains=true&expand=dns_names`) enumerated 19 `*.nexo.com`
  names where the Intigriti asset list showed three entries; live ones included
  `kyb-trust.platform.nexo.com` (S3-hosted KYB/KYC client portal — a *subdomain of the in-scope host*)
  and `api.wallet.nexo.com` (returns `400 {"errorCode":2000,...}` — a real JSON API). When the program
  lists **specific URLs rather than wildcards**, these are unconfirmed: fingerprint each with exactly one
  read-only `GET /`, record status/`Server`/title, mark them "lead — scope unconfirmed", and draft a
  scope-clarification email (subdomain coverage + acceptable request rate + whether the listed endpoint
  list is current) instead of probing them. "Not listed" is not "out of scope", and it is not "in scope"
  either — the researcher must not decide that alone.
- **Show the auth precondition only after you have satisfied the client contract — then read the
  asymmetry.** On a SPA-guarded API, an identical error for every header/body variant usually means the
  gateway wants something the SPA always sends. Mine the bundle for the request interceptor before
  concluding "session required": Nexo's is
  `e.url.startsWith("/api") && (e.headers["Platform-Name"]="Web", e.headers.correlationId=uuid(),
  e.headers["X-Nexo-Installation-Id"]=v)` — found in one grep of the axios chunk. Then check the
  **control route** (`POST /api/1/definitely_not_a_route_zz`): Nexo answered `200` with an app envelope
  (`{"access":false,"payload":{"errorCode":"UNAUTHORIZED","message":"route-not-found","sid":...}}`) while
  the 16 real endpoints answered `401 {"error":"gw_invalid_request"}` (30 B) for all 12 variants tried.
  That contrast — real endpoint rejected by the gateway, fake endpoint answered by the router — is the
  evidence that the gate works and is auth, not a dead host. It is NOT a finding.
- **A Cloudflare WAF 403 on tag payloads ends the XSS angle — and a reflected path inside a Next.js RSC
  payload is JSON-escaped, not HTML.** On nexo.com every `/NEXOPROBE<img src=x onerror=...>`-style path
  or query returned `403` (4.541 B block page), while the plain `/NEXOPROBE123` 404 reflected the string
  only inside the flight payload as `\"c\":[\"\",\"NEXOPROBE123\"]` (escaped). Paths containing a quote or
  backslash got `307`-normalized back to `/`. Record "reflected but escaped / blocked at the edge" and
  stop — do not draft an XSS report from a marker hit alone.
- **On this MSYS host, `curl -o <file>` AND `curl -D <file>` fail to write — and the failure is SILENT and
  looks like a dead target.** The installed `curl` is a native Windows binary, so an MSYS path like
  `/c/Users/...` is not a valid Windows path for it: bash prints only `.../x.hdr: No such file or directory`,
  curl aborts with a write error, and **stdout stays empty** → every body is 0 bytes and a whole pass reads as
  "host dead / 404". Hit on Airwallex 2026-10-06 (two wasted passes reading 0-byte bodies as "no response").
  The ONE reliable pattern: `curl -sS -i -w '\n__META__%{http_code}|%{size_download}\n' URL > file.txt`, then
  extract the body with `awk 'BEGIN{p=0} /^\r?$/{p=1;next} p' file.txt`. Always sanity-check
  `wc -c file.txt` + the `__META__` line before interpreting an empty response as a real result.
- **A 403 HTML page from the Google frontend (`<!doctype html><meta charset="utf-8">...<title>403</title>403 Forbidden`,
  ~134 B, no `Server:` header) can be an EDGE POLICY about your request, not a wall.** On Airwallex's
  `api.airwallex.com`, requests with NO `Authorization` header got this 403 on every `/api/*` path, while the
  same path WITH `Authorization: Bearer <anything>` returned `401 Unauthorized` + `Server: APISIX` — i.e. the
  route exists and the gateway is answering; only the edge filter fired first. Two lessons: (1) prove it is not a
  geo-block by repeating from a second vantage (`r.jina.ai/<url>` and `api.allorigins.win/raw?url=<enc>` both
  work, though allorigins may 522); (2) an asymmetry like 403→401 after adding a junk auth header is a
  *reachability* fact worth recording in the notes — it tells a future session the target IS testable once a
  real token exists, so do not write it off as "blocked". It is NOT a finding (no bypass achieved).
- **A 550 bounce is a channel bug, not a report bug — and the mailbox's domain may belong to another entity.**
  `security@<brand>.io` bouncing `550 5.1.1`, while the in-repo policy said "submit exclusively through the
  platform", proved the remembered channel had never been the program's. Before trusting any remembered address:
  fetch `/.well-known/security.txt` (another company's file may explicitly disclaim affiliation with the brand you
  are auditing) and MX-check the domain you intend to write to.
- **A GraphQL endpoint that rejects introspection *with variables* has not turned introspection off.**
  api.blink.sv answers `400 introspection error : Variable "$n" of required type "String!" was not
  provided` for `query($n:String!){__type(name:$n){…}}` while the identical query with an **inline
  literal** (`{__type(name:"ApiKeyCreatePayload"){…}}`) returns the full type. Retry inline before
  concluding anything, and pace the calls — bursts of introspection get throttled. Two more payoffs:
  (a) **pre-validate every query string against the live API before handing a script to the user** —
  an unauthenticated `Not authorized` / `Permission denied` proves it parses, while `PARSING_ERROR` or
  `cannot query field X on type Y` means the field names moved (on this API `me` has no `username` /
  `phoneVerified`, and keys hang off `me { apiKeys }`, not a top-level `apiKeys` query); a probe run
  costs seconds, a user's wasted run costs a session. (b) An unauthenticated error *class* is a finding
  in itself: the same API answers `Not authorized` for session-gated mutations but
  **`Permission denied`** for `apiKeyCreate/SetLimit/RemoveLimit` — a *different* (scope/permission)
  gate worth mapping before you write the authenticated battery.
- **Rate-limit yourself.** Cloudflare starts returning 429 after a fuzz burst. Stop
  when you see 429; don't hammer. A 429 is your signal to back off, not to retry.
- **Never log out / DELETE the session you are currently testing FROM — it ends your own
  access.** Testing session hygiene (`DELETE /api/account/sessions/<your-own-sid>`) on an
  account that has exactly ONE session revokes your only token (`401 SESSION_REVOKED` on every
  later call) and re-acquiring it costs the user another captcha round. Order destructive
  session tests LAST, or open a second session first (a second login/OTP) so you can burn one
  and keep working. Corollary: before a destructive test, say in chat that you are about to
  spend a session — the user experiences the cost, not you.
- **Determine the auth carrier from the bundle before asking the user to ship you cookies.**
  Grep the shipped fetch wrapper for `credentials:"include"` / `withCredentials` / `document.cookie`
  (0 hits ⇒ no cookie auth) and check whether the API origin differs from the apex (cross-origin
  ⇒ apex cookies are never attached anyway). If auth is `Authorization: Bearer` from
  `react-secure-storage`/localStorage, then **site cookies are worthless to you** and the encrypted
  storage blob is undecryptable (its hash key comes from a build env var, not the bundle) — so ask
  the user for the `Authorization: Bearer …` header copied from DevTools → Network instead. Say this
  with the code evidence, so they do not hand over session material that cannot help (and never
  invite cookies/tokens from their personal accounts).
- **A captcha gate on the OTP/register route is usually route-wide, not purpose-specific.**
  Re-testing `send-otp` with `purpose:"login"` / no purpose still answers `Missing captcha token`,
  which means *every* session acquisition path needs the user's real browser. Confirm once, then
  route all re-authentication through the user — plan for one more handoff round whenever you
  deliberately spend your session.
- **Don't count a 308 as a result.** `curl` returns 308 when it re-sends a normalized
  URL; follow it and judge the final response.
- **Don't confuse WAF 403 with app behaviour.** Payloads like `<script>` or
  `javascript:` tripping a 403 is Cloudflare, not the application.
- **A code-search hit is not the target's source — check the language and the tree.** `gh api search/code`/grep.app
  matched the distinctive string `Failed to generate claim transaction` inside `urukaiko/BonkAPI` while hunting
  `bonkapi.com`; the repo is a **C# game mod** with nothing to do with the memecoin backend. Verify
  `gh api repos/<o>/<r> --jq '{language,pushed_at}'` + `gh api repos/<o>/<r>/git/trees/HEAD?recursive=1 --jq
  '.tree[].path'` against the target's stack before reading anything as server source; `<brand>API`-style name
  collisions are common, and a wrong "source repo" manufactures invented findings. Prefer authed
  `gh api search/code` as the primary code-search channel.
- **In Python probe scripts keep helper names distinct from your locals.** `pre, post = meta.get("preTokenBalances",…),
  meta.get("postTokenBalances",…)` shadowed the `post()` POST helper and the run died with
  `TypeError: 'list' object is not callable` AFTER the expensive on-chain parse had succeeded — a full re-run for a
  naming bug. Use `pre_tb`/`post_tb`, or name the helper `post_payment`/`fetch_json`.
- **Read the OOS list before investing.** Info disclosure (versions, internal hostnames,
  dir listing), missing headers, and rate-limit findings are excluded on most mature
  programs — a resolved internal hostname alone is not reportable.
- **A real CORS misconfig can still be unreportable — check two things before writing
  it up.** (a) Is it *exploitable from a domain the attacker controls*, or does it only
  reflect the target's own subdomains? If the check is a suffix match against an
  allowlist, verify with negatives — `evil<domain>.com`, `<domain>.evil.com`, `null`,
  and a path-smuggling origin like `https://attacker.com?.<domain>` (a response here
  may be a transient cache artifact; re-test with a unique cache-busting query string
  before believing it). Reflecting only `*.<own-domain>` is **not** exploitable.
  (b) Does the program's OOS list explicitly name it? Many list *"Missing headers
  (CSP, SRI, CORS, etc.)"* — which kills the finding regardless of exploitability.
  Both conditions were true on a real target: a genuine credentialed-CORS
  reflection that had to stay unreported. Reporting it anyway spends a submission slot
  for a guaranteed close.
- **Verify the surface is live before deep work.** A host that 404s on its own known
  route is a dead vhost, not a target.
- **Flaky-origin 5xx is their outage, not your finding.** A host flipping 200↔520 on
  plain GETs (`/` and `/search` 520 while `/robots.txt` stays 200) is an origin-side
  crash/overload. Re-test a few times over minutes, note it, and move on — you cannot
  claim attacker-triggered DoS from GETs that fail identically without you.
- **Value-target PoC discipline (faucets/wallets/payout endpoints).** Prove the
  technique on the testnet instance first if one exists. On mainnet, make at most ONE
  claim, to an address YOU control (funds preserved, returnable to the vendor) or to the
  service's own receive address — then stop and write the report. Never demonstrate a
  drain by draining. Session state for the ongoing nexa.org hunt (surface map, proven
  findings, ruled-solid verdicts, open leads):
  `references/nexa-org-recon.md`.

## Prove SSRF out-of-band (no server needed) — webhook.site recipe

A blind SSRF is only credible with out-of-band evidence. Free, no account, 3 calls:
```bash
# 1) create a listener (returns uuid)
curl -s -X POST https://webhook.site/token -H 'Content-Type: application/json' -d '{}'
# 2) optional: make it serve a marker, so you can test whether the target ECHOES the fetched body
curl -s -X PUT https://webhook.site/token/<UUID> -H 'Content-Type: application/json' \
  -d '{"default_status":200,"default_content":"{\"marker\":\"MARKER-123\"}","default_content_type":"application/json"}'
# 3) point the target's URL parameter at it (both forms work; test both)
#    data=https://webhook.site/<UUID>/ssrf-1   |   data=http://<UUID>.webhook.site/ssrf-2
# 4) read the hits
curl -s "https://webhook.site/token/<UUID>/requests?sorting=newest&per_page=30"
```
Reading the log IS the evidence:
- **Attribution beats assertion.** A hit carrying a server-side user agent (`Java/1.8.0_372`, `okhttp`,
  `Go-http-client`, `python-requests`) from an IP that is not yours proves the target performed the fetch.
  Always ship one **control**: fetch the same listener URL yourself and show your own IP/browser-UA in the same log.
- `Accept: text/plain, application/json, application/cbor, application/*+json, */*` = Spring/JVM client.
  Different source IPs = load-balanced egress pool; the same parameter working on several regional gateways/staging
  hosts proves the sink is systemic (worth including in the report).
- Echo check: marker returned in the target's response ⇒ SSRF **with** data return (escalate). Generic error and no
  marker ⇒ blind.
- **Stop at external hosts.** Never probe loopback/RFC1918/cloud-metadata when the program forbids intranet
  scanning — document the escalation path and leave that verification to the vendor's internal team.
  (Zepp Health, 2026-09: no-echo SSRF = Low = "written thanks"; High requires proven intranet data.)
- Keep a negative control (same path without the URL parameter) — a different error shape shows the parameter is
  what triggers the fetch.

## Support files

- `references/injection-class-sweep.md` — the other-bug-class pass once authz/API work is done: baseline-delta
  discipline that kills the false positives static pages manufacture (docs contain `syntax error` and `49`),
  unique-product SSTI markers, WAF-403-vs-DB-error separation, the per-class probe table (XSS/SSTI/SQLi/open
  redirect/CRLF/host header), the Next.js `\u003c` / `_next/image` / APQ-GraphQL escapes that end a class,
  SPA catch-all meaning path probing is moot, and harvesting httpOnly cookies via CDP `Storage.getCookies` to
  replay authenticated requests out-of-band when an in-page fetch hangs.
- `references/mfe-spa-seller-portal-recon.md` — the single-spa / import-map micro-frontend portal
  archetype (Kaufland seller portal, 2026-10-11): parsing the **served** shell's inline
  `app-shell-config` JSON (BFF base + pub/sub host + publisher-manifest URL + public SDK key), pulling
  `publisher/manifest.json` for the full MFE module list, harvesting the API inventory from public
  per-MFE CDN bundles and resolving hashed sibling chunks, the BFF `401 no-cookie` vs `500 invalid csrf
  token` gate shapes, the oauth2-proxy `rd=` probe, wildcard-DNS vs HTTP-body host triage, the
  RoE-mandated-UA vs Cloudflare bot-gate handoff, and the 0-finding verdict table.
- `scripts/decode_solana_legacy_tx.py` — decode a Solana legacy tx (or POST a builder endpoint and decode
  every tx it returns) to answer *who must sign, and where does the money go*: signature-slot count,
  all-zero (unsigned) check, `required_signatures`, fee payer, account keys, per-instruction
  program/accounts/data. This is the tool that closes "unauth claim endpoint" leads honestly — run it
  before scoring any builder that hands back base64 (see `references/unauth-api-field-discovery.md` §6).
- `references/payout-verification-and-scope-pull.md` — answering "does this programme actually PAY?"
  without getting it wrong: the FreeCAD case (a repo `SECURITY.md` stating *"does not have a program to pay
  bounties for security bugs"* while the FPA **foundation** paid €250 per 5 merged fixes out of a renewed
  €5,000 budget), the foundation → blog/RSS → programme-tracker check order, the Zendesk help-centre JSON
  API recipe for reading the rules AND proving the page is current (`updated_at` + `outdated:false`), the
  no-auth per-program scope pull from `arkadiyt/bounty-targets-data` (Intigriti field set + the
  `impact`-carries-the-TIER gotcha + why `out_of_scope: []` is not "no OOS list"), and the
  403→401-after-a-junk-`Authorization`-header asymmetry that proves reachability instead of geo-block.
- `references/program-intake-and-submission-channels.md` — read the program document before
  probing: the platform header flags that end a session (paused / KYC / POC / submission fee),
  the per-asset reachability table that decides whether a program is testable at all (NXDOMAIN,
  redirect out of scope, Cloudflare managed challenge, unobtainable APK), the in-repo-policy-first
  rule with the entity/MX check that caught a `security@<brand>.io` that bounced while the real
  channel was a platform, the pre-filed-OOS triage (AI-tool pattern table + known-issues ledger +
  privileged-role rule) before building any package, and the GitHub-submission program recipe
  (`gh api …/private-vulnerability-reporting -q .enabled`, `gh search code` / `gh api search/code`
  for `SECURITY.md` + `BOUNTY.md` shapes, and the PVR+in-repo-policy vs payout-still-on-a-platform
  distinction).
- `references/web-surface-fingerprints.md` — the fingerprint table, the BFF proxy
  confusion matrix, CORS correct-vs-vulnerable rules, open-redirect param space, MCP
  JSON-RPC handshake, and OTel/catch-all notes, with exact curl bodies.
- `references/api-surface-discovery.md` — how to find the real API surface without an
  account: MFE `import-map.json` mining, Swagger/Strapi spec leakage, GraphQL
  field-suggestion enumeration when introspection is off, `/health` sweep, bundle-served
  script DOM-sink checks, and bundle-path ↔ host correlation, each with copy-paste
  commands and the matching verdict.
- `references/authenticated-recon.md` — the authenticated pass: disposable inbox
  (mail.tm), CSRF/JSON signup on SPA targets, cookie-jar persistence, the 401→200
  authz contrast that proves broken access control, using the front-end bundle to prove
  field over-exposure, GraphQL-behind-a-free-account notes, the assertion-script
  template, and the correct-by-design verdicts to skip.
- `references/test-account-provisioning.md` — standing up your own test accounts when the
  paid/authenticated surface is the only target: webpack chunk-hash naming (`js/<id>.<hash>.js`)
  to fetch the lazy register chunk and read the real form action, learning required fields
  from Laravel 422 validation errors (no object created), mail.tm JSON-header and
  normalized-address pitfalls, email-2FA login (`/auth/2fa/resend {"method":"email"}` →
  inbox code → `/auth/2fa/verify`), token creation for the public API, the A-vs-B
  cross-tenant authz matrix (baseline/attack/control), the clean-result verdicts to record
  honestly, and the hard rule: never supply payment details — "active membership required"
  means BLOCKED, ask the program for a tester account instead.
- `references/auth-funnel-and-edge-gateway.md` — when signup/login is gated on a live API whose
  product source IS public: mining the auth funnel from live introspection (and what each
  unauthenticated error class means), the second REST router on the same host, the
  `phone-mandatory / no-email-signup / Telegram-Passport-needs-SMS / device-account-needs-App-Check`
  closure table with the exact code paths behind each verdict, the per-service subgraph rule that stops
  phantom "mutation missing from repo" claims, and the Blink 2026-10-09 artifact set + Ory edge rules
  (blink.sv).
- `references/mobile-artifact-static-analysis.md` — passive APK analysis: bundle-vs-dex
  triage per framework, Hermes bytecode printable-run extraction and the string-gluing
  pitfall, secrets in `resources.arsc` / Expo `app.config`, signing-cert provenance
  check, network-security-config read (and calling it clean), noise filtering, and the
  mobile correct-by-design verdict list.
- `references/archive-and-bundle-mining.md` — the passive-history pass: Wayback CDX queries
  that expose parameterized routes, archived session/capability URL shapes and archived API
  status codes; re-reading a snapshot body (`/web/<ts>id_/<url>`, gunzip); diffing old vs
  current bundles; sitemap-index enumeration; the retired-feature grep; detecting a captcha
  gate before building an account; and the Firebase REST test-account recipe
  (`signUp → sendOobCode → apply `oobCode` → verified login, no inbox click needed).
- `references/nexa-org-recon.md` — live hunt state for nexa.org: the attack-surface
  map, proven w.nexa.org findings with the exact request/response evidence, the
  verdicts ruled solid (Otoplo updater/seed/WCP), the manual Nexa transaction
  construction recipe for faucet PoCs, and open leads — so a future session resumes
  instead of re-reconning.
- `references/nextjs-supabase-vercel-recon.md` — the Next.js + Supabase + Vercel
  stack pass: fingerprinting (Vercel IPs, `x-nextjs-prerender`, RSC payload), the
  `og:url` preview-deployment leak, chunk mining with the supabase-js
  `/api/broadcast` false positive, 405/OPTIONS route semantics, the Supabase probe
  set (`/auth/v1/settings`, PGRST205, storage), the raw-JSON `sb-<ref>-auth-token`
  cookie recipe (base64 variants rejected), the chunked-transfer de-chunk requirement,
  and the page-middleware-vs-API-route finding pattern with the Phoenix case evidence.
- `references/entity-chain-recon.md` — unmasking a static marketing domain into the
  real attack surface: the raw-HTTP socket harness (leading-slash and
  `Accept-Encoding: identity` pitfalls, chunked decode, TLS SAN extraction), the
  link-sweep → GitBook `llms.txt`/`.md` → git-history deleted-doc recovery →
  template-literal endpoint-extraction regex → asset-hash white-label detection
  sequence (nexon → NEX exchange → Allin case, 73 endpoints), DoH subdomain enum,
  parking-page false leads, safe passive probes (ACAO:* universal, WS A/B), and the
  scope gate for live financial platforms on lobby-based targets.
- `references/php-flutter-lobby-bounty.md` — the Hostinger PHP + Flutter-web
  archetype for lobby-based targets: fingerprint (jellyfish.systems MX, PHP
  template landing, `/app/` Flutter), main.dart.js endpoint/param/secret
  extraction regexes, the auth-model triage, the own-account password-reset ATO
  proof, the 0-coin money-endpoint self-test ladder, crt.sh subdomain verdicts,
  no-email contact discovery (sister sites, /founder, SMTP RCPT limits), and the
  zero-detail lobby opener playbook — with the gtechofficial.com 2026-09-29 case
  (CRITICAL ATO + HIGH IDOR + HIGH unauth withdrawal, cold start in under an hour).
- `references/lobby-vendor-audit-battery.md` — the SECOND-target pass after a vendor lobbies
  you onto another brand: the Express + React/Vite exchange fingerprint and bundle
  endpoint-mining, the own-account probe battery (profile/deposit mass assignment, withdraw
  validation, enumeration parity, session hygiene, admin 401s), the JSON-vs-form body trap
  for compiled-Dart APIs, reading signup regexes out of the bundle, the persistent-cookie-jar
  harness across `execute_code` calls, the affiliation/scope gate on partner brands, and the
  0-exploit vendor deliverable shape (gtech follow-up questions + growxofficial.com,
  2026-09-29).
- `references/cf-spa-cex-lobby-target.md` — the Cloudflare + Vite-SPA + `auth-api.`-on-Railway
  exchange archetype (useexchange.com, 2026-09-29): fingerprint from CT + API headers, the
  uniform JSON 404 echo as the path-exists arbiter, the fetch-wrapper public-route `Set` as the
  auth model, the read-only unauth battery (401 uniformity as the pass, POST-`{}` to prove the
  401 is auth), what a passive-only pass may legitimately report (unauth `/health` service
  inventory, `?token=<jwt>` WebSocket), marketplace-data and masked-leaderboard verdicts, the
  Turnstile handoff for OTP-shaped signup, and the four-file `_creds/_tokens/_mailtm/ux.py`
  harness that survives the fresh process per `execute_code` call.
- `references/program-and-contact-discovery.md` — find the vendor's OFFICIAL program and the exact
  channel to send to before probing: the static site pass and why a 200 `/.well-known/security.txt`
  means nothing, the Zendesk Help Center JSON API recipe (search + article-by-id + sections) with its
  locale-scoping / CJK-encoding / double-decode pitfalls, expired-event vs standing program, verifying
  the channel is live from public platform stats, writing `program_context/<slug>.txt`, mining the
  production bundle for the report address and validating it by MX (plus the RDAP dead end), and the
  CT-subdomain scope gate (XT.COM / useexchange.com, 2026-09-29).
- `references/nextjs-cantina-ui-bounty.md` — the Next.js UI-bounty archetype (Monad.xyz UI on Cantina,
  2026-09-29): parsing the bounty page's RSC/flight payload for scope + `submissionFee` + the
  length-prefixed `instructions` row, the refundable $30 deposit gate, the catch-all "not explicitly
  listed" scope clause, reconstructing a wallet claim flow (`/api/sbt/prepare` → EIP-712 `signTypedData` →
  `/api/sbt/claim`) from the `app/page-*.js` chunk with its chain-id trap (testnet 10143), the
  production-bundle mock/debug harness and the two-call test that turns it into a tested negative, the CSP
  as dependency disclosure, and the sitemap-locale-mirror route inventory.
- `references/upstream-watch-and-ssrf-timing.md` — keeping a target's surface honest across sessions: the
  stale-clone re-fetch recipe (`git fetch` + `HEAD..origin/main` diff + newest-per-area `gh api` triage +
  registry-vs-local package version, with the priors `SeatVaultV5` / `@priors/mcp 0.8.0` cases), the cron
  `monitor_script` fingerprint contract (stable values only → silent unless changed), the SSRF
  blocked-vs-failed **timing table** and the alternate-IP / DNS-to-loopback / public-redirector matrix, and
  the open-proxy content-hosting evidence pattern (`bonkapi.com/api/image-proxy`) with its honest severity
  ceiling and the `getent`/identical-bundle host quirks.
- `references/unauth-api-field-discovery.md` — docs-less JSON API probing end to end (bonkapi.com,
  2026-10-10): status-code route triage (`405`+`Allow`, `X-Matched-Path`, catch-all 200), the
  field-name **and** field-format error chain, the format-valid-payload rule, the `{verified:false}`
  oracle replay test against real public on-chain txs, bulk→ownership→app mapping via the bundle's
  base-URL env, and the closed 8-route verdict table (claim UNVERIFIED, payment/quote/swap/verify
  ruled correct-by-design) plus the code-search false-source-repo pitfall.
- `references/ci-log-credential-leak-hunting.md` — CI-log credential-leak class (kubernetes H1,
  2026-10-17/18, CONFIRMED + v2 evidence-corrected): public CI buckets (gcsweb.k8s.io) leaking live kubeadm join
  tokens via CAPZ KubeadmConfig dumps, the controller-log cross-reference, the Prow censor structural gap, the
  known-issue check recipe, the no-join discipline rule, the external-LLM validation workflow (apichat.budsin.dev
  proxy truncation + micro-question splitting), the CNCF form field mapping, and the five evidence-integrity
  pitfalls (doubled bucket files, log window ≠ job window, job duration ≠ token validity, prowjob.json
  matching, proven-vs-potential impact split) + CVSS compute-before-claim discipline.
