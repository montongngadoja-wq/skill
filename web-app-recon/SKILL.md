---
name: web-app-recon
description: Bug bounty recon workflow for web apps.
---

# Web Application Reconnaissance

## Trigger
- Bug bounty or penetration testing reconnaissance on any web application.
- Subdomain enumeration, live host discovery, API surface mapping.
- OpenAPI/Swagger/Redoc discovery, JS bundle origin/API leak analysis.
- Public endpoint behavior testing and parameter tampering.
- **Subdomain takeover / dangling CNAME hunting** — anonymous-friendly, needs no account.
- **Post-auth classes are blocked** (no test account available) → pivot to SDTO before
  abandoning the target. Full playbook: `references/subdomain-takeover.md`.
- **Static-only JS bundle hunting** — mine the bundles for an endpoint inventory, client/SDK
  config, and hardcoded-credential candidates without sending a single request to their API.
  Next.js App Router chunk discovery (manifests 404; the route-shell trick):
  `references/nextjs-app-router-chunk-discovery.md`. Credential triage, incl. the
  "API key disclosure without proven business impact = OOS" gate and what each candidate still
  needs to become reportable: `references/hardcoded-credential-triage.md`. Scale + RoE discipline
  and the 9-script toolshape: `references/static-js-bundle-hunting-roe.md`.

- **Open-source client/SDK target** — audit the repo directly as the primary hunt path
  (no account needed, highest-yield anonymous surface): `references/oss-client-code-audit.md`.

- **CMS / marketing site behind Cloudflare** (Drupal, WordPress, Webflow) where the product
  portal is out of scope — sweep the framework's own endpoints, prove the escaping before fuzzing
  payloads, probe webform uploads without a file dialog, and drive CF-gated paths from the page:
  `references/drupal-cms-hunting.md`.

## Step 0 — Audit the program policy BEFORE the first request
The policy decides whether the normal toolchain is even allowed. A target "having a bug bounty
page" does not make it testable. Read it end-to-end and extract five things (into the pipeline's
program-context file) before recon starts:

1. **Scope** — an explicit asset list, or only vague categories? No list = no safe harbor for
   anything specific → passive only.
2. **Rewards** — real amounts, or "we are currently formalizing our reward structure"? A $0 program
   is a different time investment than a $200–$5,000 one; surface that before hours get spent.
3. **Tool bans** — search the text for `automated`, `scanner`, `scripts`, `Burp`, `Zap`, `Nessus`,
   `brute force`. Many policies ban them outright, which kills `subfinder/httpx/nmap/ffuf/nuclei`
   and forces **manual + passive recon**: the CT-log host map (`crt.sh`) is public data and not
   "automated testing", but findings whose only evidence is an index/wayback/urlscan URL are
   usually explicitly ineligible.
4. **Safe harbor** — "we will consider your research authorized" is what makes testing lawful.
5. **Excluded classes** — headers/CSP/HSTS, version disclosure, clickjacking pre-auth, CSRF without
   a session, rate limiting, scanner output, DoS, SPF/DKIM/DMARC are near-universal.

**Read the exclusions for what they imply about the tester.** A policy excluding "CSRF-able actions
that do not require authentication" and "clickjacking on pre-authenticated pages" is telling you it
expects testers to hold a session → the paying surface is post-auth and an anonymous sweep finds
nothing. Say that out loud instead of burning the session on the hardened login page.

**Three worked verdicts, one session** (detail: `references/policy-audit-gate.md`):
- *Critical infrastructure, no scope, scanners banned* → **do not test at all**; that is cross-border
  legal exposure, not a ToS question.
- *Safe harbor + scope, but rewards $0 and no domain list* → legitimate but zero-yield; flag the $0.
- *Paid tiers + explicit scope + safe harbor, but automated tools banned* → real target; run
  manual/passive recon only, and expect the paid classes to sit behind login.

## Required Setup
- `subfinder` installed and in PATH.
- Python 3 with stdlib only (`urllib`, `ssl`, `json`, `re`).
- Windows host: prefer `C:\Users\User\AppData\Local\Temp\` for output files. Do NOT use `/tmp` on Windows.

## Workflow
1. **Subdomain enumeration**
   ```bash
   subfinder -d target.com -o C:\Users\User\AppData\Local\Temp\target.subs.txt
   ```
2. **Live probing**
   - Avoid invalid httpx flags; use a custom Python `urllib` probe script with `ssl.CERT_NONE`.
   - Save to `C:\Users\User\AppData\Local\Temp\target-probe.txt`.
   - **Classify every non-200 before calling a host dead.** Three distinct shapes:
     | Response | Meaning | Next move |
     |---|---|---|
     | `Just a moment...` + `cf-mitigated: challenge` | Cloudflare edge challenge, path-independent | render via browser, or try a native-app UA |
     | Custom origin HTML (e.g. `Blocked - <Vendor>`), `Server-Timing: cfOrigin;dur=0`, **no** `cf-mitigated` | **origin-level geo/IP block, route-scoped** | probe API subpaths — see the pitfall below |
     | JSON 404 from a framework (`{"message":"Route GET:/v1 not found"}`) | you reached the app | enumerate routes from the JS bundle |
     | Uniform `403 Forbidden` nginx page (~520 B) on **every** path and **every** method, including a POST carrying a fake `X-Hub-Signature-256` | edge **IP allowlist** — the normal shape of a webhook receiver that only accepts GitHub/CI source IPs | Not testable from this IP. Record it and move on; header/UA/payload variants will not change the byte-identical body |
   - **Confirm a block is IP-based, not UA-based**, by replaying the same path with
     5–7 UA/header variants (desktop browser, mobile browser, `okhttp/`, `curl/`,
     empty UA). If every variant returns the byte-identical block page, it is
     IP/geo and header tricks will not help — stop varying headers and go to paths.
   - **Enumerate with `subfinder -d <domain> -all`, not crt.sh alone.** Wildcard-only
     certs make crt.sh return 1–2 hosts where subfinder returns hundreds; treat
     crt.sh as a cross-check, never the primary source.
3. **OpenAPI / API doc discovery**
   - Check: `https://apidocs.<domain>/openapi.json`
   - Check: `https://apidocs.<domain>/v3`, `/swagger`, `/redoc`
   - **Check the product host itself too** — `/docs`, `/docs/api`, `/api`, `/reference`. Path-prefix
     auth gates leak sub-paths: `/docs` → 401 while `/docs/api` → 200 is normal.
   - **Read the RAW HTML, not the rendered page.** Doc portals are SPAs; a text scrape returns an
     empty shell while the raw bytes carry either an `<iframe src="//app.<domain>/docs/api">`
     naming the real docs host or the whole spec inline (`__redoc_state`). Extraction recipe:
     `spa-api-client-mining` § "The vendor's own API reference".
   - If XML `AccessDenied` with `x-amz-*` headers appears → likely S3/CloudFront; enumerate bucket paths.
4. **JS bundle analysis** (the authoritative endpoint map — see the `spa-api-client-mining` skill
   and `references/js-api-surface-mapping.md`)
   - Download main `.js` from identified live hosts. **Get the full chunk list first**, not just the
     root's chunks: fetch the *authenticated route shells* too (they return HTTP 200 + the complete
     `<script src>` list to anonymous visitors on client-auth SPAs), and enumerate lazy chunks from
     the webpack runtime map. Framework recipes in `references/nextjs-app-router-chunk-discovery.md`.
   - Regex extract URLs: `https?://[^\s"<>]+`
   - Extract API paths incl. templated builds (`a+"/v1/users/"+t+"/x"` → `/v1/users/{id}/x`);
     reconstruct the auth contract (token source, header name/scheme) from the same modules.
   - Filter for API origins, WS hosts, Sentry DSNs, auth/KYC domains, SDK config blocks
     (`apiBase`/`APP_ENV` per-environment maps, firebase/cognito/auth0/okta).
   - Recover the **domain-builder functions** and enumerate env × service to rebuild the
     full multi-environment host map, and always GET the runtime `/config.js`
     (`window.__ENV__`): `references/js-api-surface-mapping.md` § Multi-environment
     architecture reconstruction.
   - Secret sweep **strict and loose**, with a known-positive control; then triage every hit against
     `references/hardcoded-credential-triage.md` before calling anything a finding.
   - Ready-made miner (endpoints + hosts + SDK config + strict/loose secret patterns, offline):
     `python3 scripts/mine_js_bundles.py <bundle-dir>`.
5. **Public endpoint behavior**
   - Test JSON endpoints with minimal params.
   - Tamper with: null bytes (`\x00`), CRLF (`\r`, `\n`), path traversal (`/../`), long garbage, SQLi-like strings.
   - 200 on weird input is signal.
6. **Auth / app route checks**
   - Probe `/en/*` or `/api/*` without auth.
   - 500 instead of 401/403 may indicate backend exception leak.
   - Check `/.well-known/openid-configuration`, `/oauth/token`, `/oauth/authorize`.
   - **Read the OIDC discovery doc as a fingerprint, not a finding.** One batched GET per SSO host
     names the server (IdentityServer/Duende, Auth0, Keycloak, custom), its `grant_types_supported`,
     the exact `authorize`/`token` paths, and whether a `registration_endpoint` is open. Interpretation
     that keeps you honest: `password` in the grant list is a legacy-ROPC config smell and *not* a bug
     by itself; `/connect/authorize` with no `client_id` returning `Error … invalid_request` plus a
     Request Id is the documented failure, not an information leak. To test `redirect_uri` handling
     you need a real public `client_id` from the vendor's own SDK/sample code — a bogus one only ever
     reproduces the generic error, so collecting it is step one of that hunt, not a side quest.
7. **Header / CORS checks**
   - Inspect `Server`, `X-`, `CF-`, `x-amz-*`, `via`, `content-type`.
   - Distinguish CloudFront responses from origin responses.

- **API gateway surface probing** — when the bundle names a gateway (Kong, Envoy,
  AWS API GW) rather than the app, its discovery endpoint, service prefixes,
  identity-vs-credential headers, and proxied object-store prefixes are the
  highest-value surface. Full procedure + the validation-before-auth trap + schema mapping and the
  auth-method/OTP-budget lead: `references/api-gateway-surface-probing.md`.
- **Realtime surface (WebSocket / socket.io / engine.io)** — a `wss://` host named by the
  bundle or a `/config.js` is a whole surface class that a GET-only path sweep never
  touches. Handshake-vs-message auth, the socket.io packet grammar, namespace enumeration
  by error differential, and the polling fallback:
  `references/websocket-and-realtime-surface.md`.

## Verify Against Public Sources Before Reporting
- **Open source target?** Search GitHub for the org's repos and read the real code.
  It is the strongest root-cause evidence (quote file path + lines) and it reveals
  what is NOT secret.
- **Documented surface?** API/tool/endpoint catalogs are often published by the
  vendor, sometimes generated from repo READMEs. A "leaked" list that is in the
  public docs is not a finding.
- **"Internal" artifact in the public repo?** Compare byte length — an identical
  length proves it is public (e.g. a 43,114-char "internal guide" matching
  `DEPLOY_SPEC.md` byte-for-byte).
- **Mechanically derived values?** `"tools.vendor." + strings.ReplaceAll(name,"-","_")`
  encodes nothing. Derivable = not a finding.
- **Vendor-docs markdown trick:** many doc sites serve raw markdown by swapping
  `index.html.md` for the HTML page (`/reference/x/index.html.md`). Fastest way to
  confirm what is already public.
- **Metadata served ≠ control bypassed:** HTTP 200 on a list/metadata endpoint does
  not prove an auth bypass — those methods may be unauthenticated by design. Prove
  a **handler executes** (invalid argument triggers the component's own validation,
  then real data returns), and contrast against sending no credential.
- **Withdrawn-claim hygiene:** archive overclaims (`REPORT-v1-SUPERSEDED.md`,
  `EVIDENCE/ARCHIVE-withdrawn/`) rather than deleting, and keep a negative-results
  appendix in the report.

## Evidence provenance — say which tool produced each claim

- **Label every recon line with its source**: browser-observed (`location`/DOM/network the app
  actually made) vs raw HTTP (`urllib`/`requests`). Never present a `urllib` result as something
  seen in the page, and never let the two blur in one paragraph.
- **When the user doubts that a browser was used, prove it in one call**: print `location.href`,
  `document.title`, `navigator.userAgent`, a live resource count (`performance.getEntriesByType
  ('resource').filter(r=>r.name.includes('/x-api/')).length`) and a screenshot path.
- **Name the browser you drive.** The Hermes browser session reports
  `HeadlessChrome/<ver>` — it is **not** the user's own Edge window. The user watches their own
  desktop, sees nothing moving, and concludes the recon is fabricated; state the distinction
  before they have to ask.
- **Use the user's sanctioned profile only when the task needs their session**, launched with an
  explicit `--user-data-dir` + `--remote-debugging-port`, and read-only: never type credentials,
  never export or replay cookies. If a login page appears, stop and hand the typing back.

## Probing an authenticated tab over CDP — never `awaitPromise` a timed fetch

When you drive fetch probes from inside the logged-in page (`Runtime.evaluate`), the
evaluate can hang for the full cell timeout even though the request is fine:

- **`const c=new AbortController(); setTimeout(()=>c.abort(),10000); await fetch(...,{signal})`
  deadlocks in a background tab.** Background tabs throttle timers to ~1/min, so the abort
  never fires, the awaited promise never settles, and `awaitPromise: true` blocks the whole
  `execute_code` call until it is killed. Same trap for `await new Promise(r=>setTimeout(r,300))`
  pacing loops. Either bring the tab to the foreground (`Page.bringToFront`) or drop the timeout.
- **Preferred shape: fire-and-forget + poll.** Start the work with a plain
  `fetch(...).then(r=>...)` that writes `window.__r` / pushes to `window.__out`, set `window.__done`,
  return a constant string immediately, then poll `window.__r` in separate evaluates every 1–2 s.
  Status, body snippet and elapsed ms all survive, and a slow endpoint cannot kill the cell.
- **One request in flight per tab.** Several dangling requests exhaust the browser's
  per-origin connection pool (~6), after which *every* later request on that tab stalls —
  including a `HEAD /` health check. A tab that answers `1+1` instantly but never resolves
  `fetch('/x')` is saturated, not a server outage. Before recording any "endpoint hangs / DoS",
  re-test one request from a **fresh tab or a second browser instance**; only a hang that
  reproduces there is a server-side signal.
- Keep probe batches to a handful of URLs per evaluate, and print `status + length + one marker`
  per URL rather than full bodies — a 100 KB HTML body through `returnByValue` truncates or stalls.

## Determine the auth contract empirically, not from the bundle

Deciding whether a web session is **cookie**- or **header/token**-based changes what is
reportable (a CORS reflection is inert against a header token). Read it off the wire:

1. Hook the transport **before** the app loads — `Page.addScriptToEvaluateOnNewDocument` wrapping
   `window.fetch` and `XMLHttpRequest.prototype.setRequestHeader`/`send`, recording
   `{url, headers, credentials}` into `window.__cap` for URLs matching the API prefix.
2. Navigate and reload, then read `window.__cap` filtered to `private|login|token`.
3. Interpret: `credentials: "include"` + no auth header = **cookie session**; a `token`/
   `Authorization`/`x-bapi-*` header = **credential in JS storage** (CORS cannot steal it).
4. A first-party `/x-api/`-style proxy path means the cookie never needs `SameSite=None`, so a
   reflective ACAO on the API host is not automatically exploitable — verify the cookie's
   `Domain`/`SameSite` before grading.


## Auditing open-source client code

When the target ships its client/SDK as open source, the repo is the highest-yield
surface available without an account — grade it TINGGI under Q8 and hunt it directly
rather than treating it as a cross-check on a live finding. Full procedure (repo fetch
without git, surface mapping, vendor-file grep hygiene, empirical crypto round-trip,
quoting the vendor's own correct implementation, and the verification boundary to state
in the report): `references/oss-client-code-audit.md`.

## Windows-Specific Rules
- Use `urllib.request.urlopen(req, timeout=N, context=ctx)` with:
  ```python
  ctx = ssl.create_default_context()
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  ```
- Avoid `curl` for paths with spaces/AppData.
- Always use absolute Windows paths for output files.

## User Preference: "gass"
- When user says **"gass"**, **"gass lanjut"**, or **"gass lanjutkan semua"**: proceed with ALL planned steps without pause. Do not ask for confirmation between steps. Deliver the final report file path only after completion.

## Progress reporting during a hunt
- Announce every round in two or three lines: what was tested, what came back (with the measured
  number — probes sent, hits found), what is next. Silence between tool batches reads as stalling,
  and this user says so directly.
- Keep it compressed for chat: no tables, no restating the plan, no replay of commands. Lead with the
  program facts (scope, tiers, RoE limits) once, then later rounds are one line per closed class.
- Never present a WAF 403 or a captcha gate as a negative result for the bug class — name it as
  "not testable from here" so the next round knows the difference.

## Pitfalls
- **Rate limits**: many endpoints return 429 after 1–2 requests; back off or rotate User-Agent.
- **Cloudflare / WAF**: 403 HTML with `cf-cache-status: DYNAMIC` means WAF hit; stop hammering.
- **WAF signature detection**: Some products have consistent block signatures:
  - **Secure Gateway (ALSCO)**: Always returns ~2662B body with `"This Request Was Blocked For Security Reason"` + `"Error, 115 - Invalid Request"` when blocked. Test SQLi/XSS → if all payloads get 403/503 consistently → WAF strong, pivot elsewhere. See `references/sec-gateway-waf-signatures.md`.
- **Sequential IDs**: endpoints like `/trade/orders/{id}` accepting small IDs may indicate IDOR when auth becomes available.
- **OpenAPI exposure**: public docs reveal attack surface; do not assume endpoints are exploitable without auth.
- **GraphQL introspection open**: a great map, NOT a finding on its own. Fetch `{__schema{queryType{name} mutationType{name} types{name kind fields{name args{name type{kind name}} type{kind name ofType{kind name}}}}}}`. Union/interface return types MUST be queried with inline fragments (`... on TypeName { ... }`), otherwise you get `Field X doesn't exist on UnionY` errors. Map mutations that take user identifiers (email/id) as arguments → IDOR candidates to prove later with 2 accounts.
- **Probe BOTH path forms**: an in-scope endpoint listed as `/v1/status-lists` may actually be served at `/status-lists` (no prefix). Map surfaces by status code: 401 = auth-gated, 404 empty = wrong route/app-level, 200 = public. Public "aggregation"/listing GET endpoints are worth traversal + cross-pool tests (confirm pool/segment values from source config first — 404 on wrong pool vs 200 on right pool confirms reachability).
- **"Client authentication failed." (401, text/plain) = app/gateway client-auth layer**, NOT necessarily mTLS. Confirm at TLS level: `printf '' | openssl s_client -connect HOST:443 -servername HOST 2>&1 | grep -i "client certificate CA"` — "No client certificate CA names sent" means the 401 is HTTP-layer client-auth, not a client-cert requirement.
- **Authenticated SPAs, two different cases — do not conflate them.**
  (a) *Obfuscated bundled app whose API URLs you cannot recover* (Intigriti researcher-portal
  pattern, a Stencil/Angular/Vue SPA returning 200 with an empty shell): `200 OK` on the shell is
  "page renders" only — NOT a data leak and NOT a bypass, because the JS app hydrates data
  client-side. Do not burn hours here without a session.
  (b) *Modern framework SPA (Next.js app-router, Angular CLI, Vite/Rollup)*: the **shells are still
  gold** even though the data is not. An authenticated route serves the complete `<script src>` /
  `modulepreload` list to an anonymous GET (the auth gate runs in JS *after* the shell), so the
  entire chunk map, the endpoint table, and the client config are recoverable **with no account**.
  Verified on logiq.logitech.io: root gave 11 chunks, `/home` gave 44 app chunks (~4.5 MB) covering
  the whole authenticated surface. Fetch the route shells — see
  `references/nextjs-app-router-chunk-discovery.md`.
- **Bearer-code-gated action endpoints**: an unauthenticated endpoint protected only by a code is NOT a bug if the code has full entropy (e.g., 16-byte SecureRandom, only its hash stored server-side). Check entropy + storage before reporting; low-entropy or plaintext-stored codes are the findings.
- **File UUID enumeration false positive**: Many programs expose static assets via UUID paths (e.g., S3-style `api/v1/files/<UUID>`). HTTP 200 on these does NOT equal info disclosure. Before reporting:
  1. Inspect content type (image/svg+xml, image/png ≠ PII)
  2. Look for REAL contact data patterns: `+?[1-9]\d{7,14}\b` (phone), `[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[A-Z]{2,}` (email)
  3. IGNORE digit sequences that match SVG coordinates/viewBox (e.g., `'534'`, `'545'` from `<path d="M..." />`) — FALSE POSITIVE
  4. Only report if verified content contains actual personal identifiable information
  
See `references/file-uuid-enumeration-false-positive.md` for details.
- **Dangling CNAME ≠ takeover**: a CNAME pointing at an NXDOMAIN third-party target is
  only a *candidate*. Verify via the 6-rung ladder (authority SOA at the provider, no
  parent wildcard, a live sibling control host, service claimability, and ideally the
  provider-portal "green tick") before writing anything. Some services (Vercel, Fly.io,
  Shopify) are **not** claimable even when dangling; Azure Traffic Manager is claimable
  but false-positive prone. Full table + ladder + impact tests (cookie scoping,
  crt.sh history, paid precedent): `references/subdomain-takeover.md`.
- **CF challenge is User-Agent-dependent**: some APIs behind Cloudflare only
  JS-challenge browser UAs — the SAME path returns 200 with a native/game client UA
  (`ninjakiwi/2.0 (Android)`, `UnityPlayer/...`, `CFNetwork/...`). Probe key hosts
  with native-app UAs before declaring them closed (recon enabling only, NOT a finding).
- **429 ≠ route exists**: under a global rate limiter EVERY path (real or not) can
  return 429; after backoff, nonexistent routes return 404. Never infer endpoint
  existence from 429s.
- **API root CF-challenged, endpoints live**: fetch a Wayback snapshot of the root
  (`http://archive.org/wayback/available?url=<host>` → snapshot URL) for the docs /
  endpoint catalog, and mine GitHub fan/explorer repos that consume the API for the
  endpoint list (regex their JS for the API origin).
- **Byte-identical pages = alias/proxy, not a finding**: compare MD5 of a subdomain
  body vs the apex; identical = CNAME alias or reverse proxy (e.g. `ninja.kiwi/h1`
  serving byte-identical hackerone.com, a `search.` host aliasing the apex). Verify
  before spending time on it.
- **Windows CNAME checks**: `socket.gethostbyname_ex` aliases can be empty even when
  a CNAME exists; use `nslookup -type=CNAME host` (grep "canonical name"). NXDOMAIN
  with no CNAME = dead record, NOT a takeover candidate.
- **`nslookup`'s first `Address:` line is the DNS SERVER, not the host.** Filtering the output by the
  keyword `server` drops only the `Server:` label line, so the *resolver's own address* survives —
  and **every candidate host appears to resolve to the same private IP** (`192.168.0.1` = your own
  router). Verified: 10 legacy hosts "all resolved to 192.168.0.1" until an explicit query
  (`nslookup <host> 8.8.8.8`) showed `Non-existent domain` for every one of them.
  **Always include a control host you know is live.** If control and candidates return identical
  output, your measurement is broken, not the target. A `curl` code of `000` for *every* host in a
  list is the same smell — suspect local DNS interception before writing "dead hosts" (or worse,
  "resolves but serves nothing") into a report.
- **HackerOne scope without login**: program page HTML embeds a JSON blob with the
  policy text but NOT the asset list (scope endpoints need sign-in). Pull full scope
  from `arkadiyt/bounty-targets-data` → `data/hackerone_data.json` (filter by
  handle). Client-app-heavy scope (desktop/mobile/app-store assets + few marketing
  URLs) = near-zero anonymous surface — pivot early. Recipe + decision rule:
  `references/hackerone-scope-without-login.md`.
- **Public-by-design strings are NOT findings.** SPA bundles are full of values that look like
  secrets and are not: OAuth `client_id`s, Cognito `userPoolId`/app-client IDs, reCAPTCHA **site**
  keys (`6L…`), Sentry DSNs, Amplitude/Segment write keys, Maps `AIzaSy…`, GTM container IDs,
  Bitmovin/Bitdash licence UUIDs, Novu/TipTap/Fullstory IDs, internal hostnames and internal UUIDs.
  Full table + reasoning: `references/hardcoded-credential-triage.md`. Note especially that a
  hosted docs portal (`dev.<brand>.com` on ReadMe.io) serves **the vendor's** amplitude/sentry/
  recaptcha values, not the brand's — check ownership before attributing anything to the target.
- **A key-shaped literal can be a redacted placeholder.** `AIzaSy...ROqs` (8 chars + `...` + 4) is an
  elided key someone stripped at build time, not a usable credential; same for Angular dev builds
  emitting `buildNumber:'develop-2177'`. Fixed-length regexes miss these in *both* directions.
  Always run a strict and a loose variant, and **validate each regex against a known-present sample
  before trusting a nil result** — a regex that matches nothing is indistinguishable from "clean".
- **"API key disclosure without proven business impact" = OOS on most mature programs.** Disclosure
  alone is never reportable. Before packaging a leaked key, write down (1) is it actually a
  credential, (2) which host you would have to send it to and is that host in scope, (3) are you
  permitted to use it. If 2 or 3 is no → mark it NOT REPORTABLE and document the missing proof as
  the deliverable. Also state whether the proof would need an account — that column is the one
  everyone skips.
- **Route probing is HTML-only.** When discovering route shells, GET `/home`, `/login`, `/settings` —
  **never `/api/*`**; a GET to an API path is an API hit and must be disclosed in your RoE note. If
  the route you need only exists under `/api/`, find it in the static bundle instead of requesting it.
  Disclose any request that strayed from pure-static, even an accidental one, and state that no claim
  rests on it.
- **Long enumerations outlive the foreground timeout.** A few hundred wordlist entries at a polite rate (2–4 rps) exceeds the default terminal timeout, and the run dies mid-sweep leaving only partial output. Run it as a background process that writes structured output to disk (`ffuf ... -o out.json`, notify-on-complete), then read the file back — the JSON survives and you never lose the sweep. Prefer this over re-running a killed foreground job, which restarts from zero and doubles the request count against the target.
- **Never write a heredoc with backslashes into bash.** `python3 - <<'PY'` mangles regex bodies
  (`unterminated character set`, `Invalid range end`). Write the script to a file, then run it. Also
  `mkdir -p results` **before** `python3 x.py > results/y.txt`.
- **A block page on `/` does not mean the host is closed.** Origin-level geo/IP blocks are
  frequently applied by route middleware on the root path only, while API paths
  (`/v1/*`, `/api/*`) pass straight through to the backend. Verified shape: host root
  returns a 403 custom block page, `/v1` returns `{"message":"Route GET:/v1 not found"}`
  from the app framework, and `/v1/<endpoint>` returns real auth errors
  (`"x-bb-user-token" is required`). **Always probe at least one API subpath taken
  from the JS bundle before recording a host as blocked** — otherwise you discard a
  live admin API and never learn its auth contract.
- **The JS bundle is where the real backend hostname lives.** An SPA on
  `app.example.com` usually calls a *different* origin (`api.example.com/v1`,
  `mis-be.example.com/v1`) that never appears in the subdomain list you enumerated.
  Grep the bundles for `https?://[a-z0-9.-]+\.<domain>` and for the base-URL config
  object; that is your real target list. The same bundles name the **auth header**
  (`x-bb-user-token`, `x-dispatch-access-token`, `Authorization: Basic …`), which
  tells you exactly what to test for missing/forgeable auth.
- **Client-side role gates are a map, not a finding — and not a dead end either.**
  `"admin" !== u.role && "agent" !== u.role` in the bundle proves the UI hides
  features by role; it says nothing about whether the API enforces it. Record the
  role values and the gated routes, then test those routes directly: an API that
  serves admin data to a low-privilege or absent token is broken function-level
  authorization, which is a different (and payable) class from the client-side check.
- **A terse custom 403 body is a header-fingerprint WAF, not a dead host.** `nice try.`,
  `Blocked`, or a one-line `text/plain` 403 means the edge is matching your header *set*, not
  blocking your IP. Replay the same path with a **complete** browser header set —
  `Accept-Language`, `Accept-Encoding: identity`, `Sec-Fetch-Dest/Mode/Site`,
  `Upgrade-Insecure-Requests`, `sec-ch-ua`/`sec-ch-ua-mobile`/`sec-ch-ua-platform` — before
  recording the host as blocked. The inverse also holds: Imperva-style edges fingerprint header
  *order and encoding*, and there a **minimal** set (`Host`, `User-Agent`,
  `Accept: text/html,*/*`, `Connection: close`) is what gets through, while adding
  `Accept-Encoding` or `Upgrade-Insecure-Requests` returns 403. Probe both directions.
- **An empty `securitySchemes` in an OpenAPI doc does not mean unauthenticated.** FastAPI
  dependencies that enforce auth are not reflected in the generated schema, so `/openapi.json`
  advertising nine "open" endpoints can sit in front of a service that 401s every one of them.
  Test one endpoint before mapping the surface as exposed — and read the status-code pair:
  **401 before 422 means auth runs before parameter validation**, which closes the
  "skip validation to reach the handler" bypass class on that route.
- **Mine the bundle for storage-key definitions, not just URLs.** The
  localStorage/sessionStorage key table (`krisp_ma_agent_access_token`,
  `krisp_ma_agent_expires_at_ms`) names the auth token and its expiry companion, which tells you
  what to forge, what to test for missing auth, and whether a stale token is accepted. Grep for
  `storage:"localStorage"` / `name:"..."` pairs.
- **AWS account IDs inside ARNs are informational, not credentials.** An
  `arn:aws:iam::706442596330:role/...` string in a bundle reveals the account for recon
  (trust-policy and resource-policy targeting) but is not a secret and is not reportable alone.
- **PII safety while probing.** When a program's policy says stop-and-report on
  encountering user data, build the probe to print only status, record count, and
  **field names** — never values. A `shape()` walker that lists keys and flags
  PII-looking ones (`cnic|phone|email|name|address|dob|iban|otp`) gives you the
  evidence you need without retaining the data.
- **Enumerate routes by error-signature differential, not by status code alone.**
  Express answers a nonexistent route with `Cannot GET /path` (404) and an existing
  auth-gated route with `Unauthorized` (401) — two distinguishable bodies in the same
  status family. Sweep a candidate list and treat **401 as "route exists"**, which is
  how you find auth-only routes a 404-only sweep reports as absent. The inverse guard:
  a framework returning a uniform 404 for everything (FastAPI
  `{"detail":"Not Found"}`, Go's default page) gives you no such oracle, so never read
  its 404s as "route absent".
- **A catch-all auth filter ahead of the router destroys that oracle — prove it with one
  nonsense path before enumerating.** If `GET /api/v1/<invented-string>` returns the same
  `401 {"error":"Unauthorized access"}` (same body, same byte length) as every plausible
  endpoint name, the auth filter runs before routing: 401-vs-404 now tells you nothing about
  which routes exist. Spend the single control request, and if it matches, stop sweeping and go
  get a session instead of building a "confirmed route list" out of 401s.
- **`.json` suffix / `Accept: application/json` separates auth layers and reveals hidden namespaces.**
  Two different 401 bodies on one host mean two different gates: a session-framework message
  (`{"error":"You need to sign in or sign up before continuing."}` — Devise) marks the HTML
  controllers, while a custom `{"error":"Unauthorized access"}` marks a token/API controller. That
  second message is the tell that a whole `/api/…` surface exists that the rendered HTML never
  links to. Request both forms of each candidate path before concluding a host has one auth layer.
- **A substring-matched error message is not an endpoint.** If `/models/asr` returns
  *"couldn't get a transcript"* but `/models/xasr` and `/models/asrx` return the same
  string, the router matched a substring rather than dispatching a route. Prove a route
  exists by finding a parameter, method, or body that changes the response before
  mapping it.
- **A 200 on an OAuth `authorize` URL does not mean the `redirect_uri` was accepted.**
  Google and Microsoft validate `redirect_uri` *after* login, so a bogus one still
  renders the sign-in page. Always run a deliberately invalid `redirect_uri` as a
  control and decode the error (Google's final URL carries `authError=<base64>` whose
  plaintext is `redirect_uri_mismatch`); if control and candidate look identical, you
  measured nothing.
- **A WebSocket `101` is a transport upgrade, not an authenticated session.** Many
  realtime services enforce auth on the first *frame*, so read that frame before
  recording anything: `missing_authorization_header` / `unauthorized` means auth is
  enforced, and silence means a protocol mismatch. Full procedure:
  `references/websocket-and-realtime-surface.md`.
- **Check the client's own logged-out request before calling a namespace "missing
  auth".** A bundle that sends `auth: n => n({token: localStorage.getItem('<key>')})`
  emits `{"token":null}` for every anonymous visitor, so a server accepting that
  connect is behaving as designed. The finding only exists if an **event** is processed
  without a valid token — test the event, not the handshake.

- **A `422` where every neighbouring route is `401` means you reached the controller.** A
  Rails app answers `GET /graphql` with `401` but `POST /graphql` with
  `{"status":422,"error":"Unprocessable Content"}` — that is CSRF protection on an
  unauthenticated POST, i.e. **the route exists** and the only missing piece is a session plus a
  CSRF token. Log it as "requires session", never as a dead end or a validation bug.
- **Fingerprint the stack before running a framework checklist.** A CMS named in the program's
  out-of-scope list ("Wordpress usernames disclosure") is not evidence the asset runs it: an
  in-scope marketing host was **Webflow** (the generated HTML says
  `<!-- This site was created in Webflow -->`, assets on `assets.website-files.com`), so a full
  `wp-json` / `xmlrpc.php` / `wp-config.php.bak` sweep was pure noise. Read the generator
  meta/comment and the asset hostnames first, then pick the checklist.

## Output
- **Prefer the workspace the engagement gives you** (e.g. `C:\Users\<user>\<target>-recon\`), laid out
  as `raw/<host>/` for raw bytes, `results/` for one grep output per pass, and small re-runnable
  `.py` scripts beside them — a negative result plus an inventory is a real deliverable, so keep it
  somewhere durable rather than in a scratch dir. Only fall back to
  `C:\Users\User\AppData\Local\Temp\<target>-recon.txt` when no workspace was specified.
- Final message: lead with the verdict (reportable / lead / NO FINDING), then the file path and a
  short prioritized next-step list. Keep it tight — it is usually returned as a summary to a parent agent.
