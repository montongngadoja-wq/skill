---
name: web-recon-pitfalls
description: "Web recon pitfalls for CORS, CloudFront, and rate limits."
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [security, bug-bounty, recon, web, cors, cloudfront, waf]
    related_skills: [authorized-bug-bounty, web-app-api-extraction]
---

# Web Recon Pitfalls

## When to Use

Use during authorized web application recon when probing frontends, API backends,
CORS behavior, WebSocket endpoints, and CloudFront/S3-hosted SPAs. This is a
practitioner's notes file: proven gotchas that save time and reduce false positives.

**Subdomain takeover (dangling DNS)** gets its own playbook in
`references/subdomain-takeover.md` — full-list enumeration, the three-signal NXDOMAIN
test (two resolvers + provider-zone SOA + positive control), DNS-over-HTTPS for when
`dig`/`dnspython` are absent, the whole-list CNAME sweep that yields a built-in sibling
control set, crt.sh historical-significance evidence (including per-host cert dates as a
deletion-time bound), the **provider reservation window** as the real claimability clock
(Azure: `trafficmanager.net` ~2h vs App Service 30d vs VM 7d), the **read-only
availability API** as the safe way to close the claimability gap without creating
anything, the cookie-scoping impact argument that programs actually score, and the
claimability gate that stops a dangling record from becoming an asserted takeover.
Reach for it when login-gated surfaces keep returning zero: takeover needs **no account**
at all.

## Pick the bug class that matches your access level

A structural fact worth planning around, learned the hard way across ~12 consecutive
zero-finding targets: **the surface reachable without authentication is the login
page, and the login page is the most hardened part of the application.** Bug classes
that pay well — IDOR, authz bypass, privilege escalation, tenant isolation, post-auth
open redirect — inherently require *two* identities, because the bug *is* seeing
something that isn't yours.

So when the constraint is "no account", do not grind the anonymous surface expecting
high-severity results. Switch to classes that are anonymous by nature:

| Anonymous-friendly class | Why it works without an account |
|---|---|
| Subdomain takeover / dangling DNS | lives in the provider's control plane; public DNS + HTTP only |
| Exposed-bucket / object-key triage | public HTTP reads |
| TLS / header / DNS posture | public endpoints |
| Client artifact review (JS bundle, APK, extension, CLI) | the artifact is downloadable, the logic is inside |
| Hosted MCP server auth fail-open | unauthenticated probe of the endpoint itself |

Keep the anonymous pass for what it is good at (surface mapping, takeover, posture),
and treat the login-gated classes as a separate decision that needs the user to supply
test accounts — not as something to keep re-attempting anonymously.

### Before declaring a target exhausted: read the program FAQ for test-account provisioning

The unblock for a login-gated target is usually **written down in the program policy**, and
skipping it is the difference between "0 findings, blocked" and "two accounts, now the
high-value class is testable". Read the FAQ/scope notes for:

- **Self-service sandbox signup** — many fintech/API programs expose an instant, no-invite
  registration flow for their sandbox (e.g. an enterprise portal + a separate wallet sandbox).
  No approval, no waiting.
- **Documented verification bypasses** — sandbox MFA/OTP codes that are fixed (a static
  all-zero code is common), KYC bypass by emailing the security team with a stated subject
  line, and instructions to register with **alias emails** (`you+one@<program>.me`) so you
  can create many accounts from one inbox.
- **Explicit permission wording** — confirm the policy *says* researchers may create these
  accounts. A documented allowance is what makes the testing authorized; quote it in the report.

**The count of accounts you need is set by the bug class, not by convenience.** Horizontal
privilege escalation / IDOR / tenant isolation require **at least two** identities — the bug
*is* seeing what belongs to account B while authenticated as A. One account cannot prove it.
So when the policy offers self-signup, register two (or more) up front instead of discovering
mid-test that you cannot demonstrate the impact.

**Never treat "needs an account I don't have" as a finding, and never submit an
unauthenticated guess.** Finish the anonymous pass, state plainly that the account-gated
classes are untested, and hand the provisioning step to the user. A verified 0 with a named
blocker is a better deliverable than a speculative report.

**Watch for policy-level exclusions that outlive the technical finding.** Programs routinely
pre-exclude exactly what an anonymous pass turns up: open GraphQL introspection, leaked
public identifiers (OAuth `clientId`), generic "verbose" errors, API-key disclosure without
proven impact, and subdomain takeover without actual takeover. Enumerate those exclusions
*before* you get excited about an anonymous finding, so you do not write up something the
policy has already declined.

**Grep the OOS list for your candidate class BEFORE you build the PoC** — before the
differential, before the report. The highest-frequency anonymous finding on a CEX/fintech
target is user enumeration (`POST .../check-user` → `{"status":true|false}`), and mature
programs exclude it **twice**: "User account enumeration" *and* "Username/email enumeration
via Login/Forgot Password Page error messages". The same block usually carries
**"Moderately Sensitive Information Disclosure"**, which is what kills leaked client config,
low-entropy API keys, internal hostnames and unpublished CMS content. Confirm the scope and
OOS blocks *on the test day* (scopes rot), then build. The full exclusion table as observed
on a live program, what survives it, the report-eligibility traps (first-reporter, 24-hour
filing window, registered-email rule, "no runnable PoC = rejected"), and the honest-verdict
close-out: `references/policy-gate-anonymous-findings.md`.

## Scope entries rot — classify each in-scope host before planning

A published scope list is a historical document. Before building a plan on it, resolve
and probe **every** in-scope host once and classify what it actually is:

| Observed | What it means | Action |
|---|---|---|
| 200 with app/API content | real target | test it |
| unconditional 3xx to a **different registrable domain**, identical for every path | the scope entry is a bare redirector; the real app sits on a host that is NOT listed in scope | flag to the user — that host is out-of-scope until the program says otherwise |
| NXDOMAIN on `www.` while the apex still answers on `NS`/`SOA` | stale scope entry; domain still owned and managed | not a bug (DNS issues are pre-excluded on most programs); it just removes a target |
| `403` + `Cf-Mitigated: challenge` / "Just a moment..." | live, but needs a real browser session | persistent Chrome profile, then read-only harvest (see the CF-challenged section) |
| no A record anywhere / connection failure | dead entry | drop from the plan |

**A dead in-scope hostname is NOT subdomain takeover.** If the apex still has live `NS`
and `SOA` records and only the specific hostname is NXDOMAIN, the zone is owned and under
the owner's control — there is no dangling record for anyone to claim. Run the full
three-signal test (two independent resolvers + provider-zone SOA/NS present + a positive
control that does resolve) before ever writing the word "takeover". Two DoH endpoints are
enough and need no `dig`: `https://dns.google/resolve?name=<host>&type=A` returns
`"Status":3` for NXDOMAIN, `"Status":0` with an `Authority`/SOA block when the zone itself
is alive but the host has no record (NODATA), and answer records when it is live.

Two more notes from the same class of target:

- **A live apex does not mean the listed host is live.** Cert transparency keeps showing
  recently-issued certs for `api.*`, `public-api.*`, `internal-api.*` siblings long after
  the exact hostname in the scope entry stopped resolving. Those siblings are real
  infrastructure but are **not** the entry the program listed — do not silently pivot to
  them. Report them to the user as scope candidates and let them confirm.
- **MSYS/Git Bash `curl` writes into a pipe can fail with `curl: (23) Client returned
  ERROR on write of N bytes`**, which looks like a target failure but is just SIGPIPE from
  `| head`. Re-run without the pipe, or use `requests` with `allow_redirects=False` — that
  also gives you the raw `Location` header, which is exactly what the classification table
  above needs.

When a scope list turns out to be mostly dead hosts and redirectors, say so explicitly to
the user — it reframes the whole engagement and they need to know before you spend hours
on the single host that remains.

## Core Rules

- Inspect CORS headers precisely. Browser exploitable CORS requires BOTH:
  - `access-control-allow-origin` reflecting the attacker origin
  - `access-control-allow-credentials: true`
  If either is absent for attacker origins, browsers block reads.
- Do not confuse a frontend SPA host with an API backend. CloudFront/S3 app shells
  can return HTTP 200 with HTML for paths like `/api/v1` or `/openapi.json`.
  Confirm backend behavior from response body and backend-style headers,
  not just HTTP status.
- **A SPA catch-all makes file/dir sweeps worthless on that host — and silently
  produces false positives.** A React/Next shell that routes every unknown path to
  the app index returns HTTP 200 + an identical HTML body for `/.env`, `/.git/config`,
  `/actuator/env`, `/swagger-ui.html`, `/backup.zip`, `/dump.sql` — anything. Guard
  against this before reading sweep output: (a) the content-type is `text/html` and
  the byte length is *identical* across unrelated paths; (b) the body starts with the
  app's `<script nonce=...>` shell. Only treat a hit as real when the body differs
  from the shell (real JSON, a config file, a listing). Otherwise the sweep is a
  no-op on that host — say so, do not report it.
- **A lookup that runs *before* the auth check and returns a generic not-found is not
  a finding.** Endpoints like `orderById(id)`, `transaction(id)`, or
  `details/{id}` may validate/parse the id and hit the datastore first, answering
  `NOT_FOUND` (or a generic `OrderUserMapping`-style message) with no auth header at
  all. That leaks only *format/existence*, never another user's data, and programs
  pre-exclude it as "verbose error messages without a direct impact". To make it a
  real finding you must show actual data crossing an identity boundary — which needs
  an authenticated session, i.e. the account step above.
- **Single-use tokens are correct behaviour, not a bypass.** A bootstrap/handoff token
  that returns "token has already been used" on replay, or a widget/session token whose
  scope is limited to exactly what it was minted for, is hardened by design. Do not
  report "the token exists" — report only if it grants access beyond its scope or is
  replayable.
- **An anonymously-reachable, non-secret identifier is not a leak.** Public OAuth
  `clientId`s, reCAPTCHA/Turnstile **site** keys, Checkout.com/Stripe **publishable**
  keys (`pk_...`), Cognito user-pool ids, and Zendesk widget keys are meant to be
  client-side. Programs list these as exclusions ("client IDs / API keys that do not
  lead to unauthorized access"). The paired **secret** being `null` when you ask for it
  is the system working correctly.
- **Re-run any suspicious endpoint with the cookie jar emptied before calling it IDOR/BOLA.**
  A response that carries another object's `user_id`/`company_id`/`roles` while you are logged in
  proves nothing about authorisation until you know who is allowed to call it: the same path may be
  `401` with no cookie at all, i.e. authenticated-but-scoped, and the "missing ownership check" was
  an artefact of the session context. One anonymous request (plus a second with a fabricated
  session id) separates "unauthenticated data exposure" from "normal authenticated response" and
  costs two calls; skipping it turns a non-finding into a written-up report.
- Rate limits are IP-wide in practice. Add delays between probe batches and avoid
  retry storms; a WAF/Cloudflare block wastes more time than a slow probe.

### A 403 you cannot clear from your own network: prove the block, then test the siblings

When every probe of a target returns `403` carrying a WAF body (`x-blocked-by-waf: true`,
Akamai `Access Denied`), the block may be **per-IP / geo** rather than fingerprint — and
then no header, TLS or UA tuning will help. Three cheap controls separate "blocked egress"
from "hardened app": request over plain HTTP as well as HTTPS, request with a real browser
UA, and load the page in **real headless Chrome**. If all three still 403 while a
third-party egress (a text-extraction proxy such as `r.jina.ai`) gets the live page back,
the site is healthy and **your IP** is the one being refused.

Two consequences worth planning around:

- **The rule is usually family-wide.** Sibling brands under one parent repeatedly share
  the WAF rule, so probe 2–3 sister domains before investing in a single target: one
  sweep retired 11 programs at once (`tweakers.net`, `www.ad.nl`, `www.libelle.nl`,
  `www.hln.be`, `www.volkskrant.nl` all `403` + `x-blocked-by-waf` from one egress).
- **Record it as `UNBLOCKABLE FROM THIS IP`, not "dead site".** The policy may still be
  fully VIABLE and only the egress is the problem, so a later session on a different
  network should be able to pick the target straight up. A verdict of "dead" silently
  discards a paying program.

Keep a known-good control host in the same batch, so a momentary network fault cannot
masquerade as a WAF verdict.

## Workspace: Windows %TEMP% gets wiped mid-session — use a persistent target dir

On the Windows/MSYS host, files written under `C:\Users\User\AppData\Local\Temp\`
(the usual `/tmp`) were **deleted within ~5 minutes while the session was still
running** — a harvested program page, a full JS-bundle dump and a probe-output
directory all vanished between two tool calls. Anything you need to re-read later
(program HTML, bundle dumps, probe JSON, notes) goes under a persistent dir:
`C:\Users\User\<target>-recon\`. Re-fetching costs quota; silently losing evidence
costs the finding. Treat `/tmp` as scratch valid only for the current call.

## Bulk sweeps over thousands of hosts: run a script, not a tool call

Probing hundreds-to-thousands of enumerated hosts from inside one tool call fails predictably: a
5-minute cell/kernel timeout discards **all** in-memory state, and a foreground shell call with a
serial loop returns only a buffered tail. The pattern that survives:

1. Write the probe to the persistent target dir (`~/<target>-recon/probe.py`), never inline in the call.
2. Take the slice from `argv` (`probe.py 0 700`) so a retry resumes instead of restarting.
3. Append each result as one JSON line to `hosts_probe.jsonl` so progress survives a kill and the
   analysis pass reads the file instead of re-probing.
4. Run it `python -u` with `timeout <secs>`; concurrency 60–100 and a **4–6 s per-request timeout**.
   The per-request timeout is what bounds wall time: `serial 120 hosts × 8 s` exceeds any tool budget,
   while `concurrent 100 × 4 s` returns in seconds.
5. Print only interesting rows — filter the fleet's own boring default (the product's
   "Unsupported Browser" page, a platform 404 default) or the signal drowns.
6. Classify and dedupe from the JSONL afterwards, in code, never by scrolling output.

### Triage the enumeration output before probing it

- **Wildcard DNS invalidates name-only enumeration.** Resolve 3 random labels per apex first; if they
  resolve, the zone answers everything and cert-transparency hostnames are not evidence. Filter by
  resolving each candidate and dropping the ones whose name looks random AND whose IP matches the
  wildcard answer.
- **RFC1918 answers are internal-only — drop them, do not probe.** Hosts resolving to `10.x`,
  `172.16–31.x`, `192.168.x` never answer from the internet and each one costs a full socket timeout.
  Internal tooling (`argocd.*`, `vault.*`, `gitlab.*`, `cachix.*`, `jira*.*`) leaking into CT logs is
  usually exactly this: record it as internal-only surface, then move on.
- **Provider fallback when a CT source 502s.** `crt.sh` returns 502/504 per domain under load;
  `https://api.certspotter.com/v1/issuances?domain=<d>&include_subdomains=true&expand=dns_names`
  serves the same data with no key. A local `subfinder -all` pass is a large multiplier over CT alone
  (same apex set: 615 → 4,584 names) — run both and union.
- **A concurrent DNS brute poisons the local resolver and takes the whole host down for the session.**
  ~90 candidate names at 10–15 threads makes the Windows resolver negative-cache every NXDOMAIN;
  afterwards even hosts that *did* resolve (`app.<apex>`, `api.<apex>`) answer instantly with
  `getaddrinfo failed`, and `ipconfig /flushdns` does not clear it while the sweep is still in
  flight. Tell: the sweep returns in well under a second for 80+ names — that is cache, not DNS, so
  a "0 of 88 resolved" result is invalid. Keep DNS sweeps serial or ≤4 workers, and when the
  resolver is already poisoned fall back to DoH + connect-by-IP: query
  `https://1.1.1.1/dns-query?name=<host>&type=A` with `accept: application/dns-json` (the IP form
  works even when name resolution is dead), cache the A records in a JSON file, then open the socket
  to the IP and pass `server_hostname=<host>` to `ssl.wrap_socket` plus a `Host:` header, so SNI and
  certificate validation still target the hostname. Verify the fallback by fetching a route you know
  authenticates before trusting any status from it.
  Implement the fallback as **resolve-then-connect**, never by monkeypatching `socket.getaddrinfo` to a
  helper that itself calls `urlopen`: the helper's own lookup re-enters the patch and the sweep dies
  with `RecursionError` before the first probe, and the patch then leaks into every later call in the
  same kernel (including `socket.create_connection`). If you must patch, keep
  `_orig = socket.getaddrinfo` and restore it when the sweep ends.
- **All-hosts-failed is a resolver verdict, not a fleet verdict.** When every host in a sweep returns
  `status 0` / `getaddrinfo failed` — including ones that answered minutes earlier — re-resolve the
  apex and one known-good third-party name before writing any host off: a VPN/split-tunnel or a
  poisoned cache breaks the script's resolver while the browser (which uses its own DoH) keeps
  working, which reads as "the whole estate is dead".

## Route discovery when the gateway answers a catch-all for every path

An API behind an API-key/login gateway often returns the **same** body for a
nonexistent path as for a real one (e.g. `{"message":"API Key not provided"}` for
everything under `/api/v1/*`), which makes status-code sweeps useless. Recover the
oracle with an **error-class differential** (the sibling of the 429 technique in
"Enumeration Sanity Rules"):

1. Send a guaranteed-nonexistent control path (`/api/v1/zzzz_nonexistent_12345`) and
   record its exact body + headers.
2. Sweep candidate paths. Any path whose body **differs** from the control is a real
   route that got past the guard — e.g. `/api/v1/order` answered
   `403 {"message":"Please login"}` where every other path answered
   `404 "API Key not provided"`. That difference IS the route-existence signal.
3. A third class (`text/plain "Not Found"`, or the platform's own nginx/Vercel 404)
   means a different upstream/vhost handled the request — note it as a *separate
   surface*, not a dead end.

Never infer "route exists" from the guard body alone, and never from a 429 — only
from a response that differs from the control.

## A vendor app under the brand's domain: middleware per path, and the real viewer is in the network log

A brand can host a **third-party product** on its own subdomain (an embedded
sales-room / pod / docs vendor). Its Next.js build manifest gives hundreds of
`/api/...` paths, but a per-path middleware can answer the brand's own page for
all of them ("This domain only serves shared links") while a handful stay live.
Consequences worth knowing before you burn a sweep on it:

- **Sweep results are only as good as the oracle.** Classify by body/error class,
  not status alone; thousands of 403s carrying the middleware string mean the
  path list is unreachable, not that routes are guarded.
- **The endpoint the product actually calls is not in the bundle.** The public
  share page rendered an empty shell (`__next_f.push` count 0, no map/widget
  literals). `performance.getEntriesByType('resource')` on the live page showed
  `GET /api/pods/{uuid-v4}/live?token=&password=&email=&uniqueId=&shareCode=&verifyCode=`
  — a viewer API whose parameter matrix (password/shareCode/verifyCode) is the
  real attack surface. Record network entries before grepping more JS.
- **Two ID spaces in one product.** The share link carried a Mongo `ObjectId`
  (24 hex) while the viewer API took a UUIDv4 + a separate `uniqueId`: deriving
  one from the other is impossible, so an oracle built on the wrong format proves
  nothing.
- **`Cast to Number failed for value "x" ... at path "share_code" for model "podviewers"`**
  is a mongoose cast error leaking the model/field name — info disclosure only,
  and most programs pre-exclude it. It does tell you the backend is Mongo and the
  parameter is coerced **before** the lookup, so it cannot be used as a bypass.
- **Origin allowlist on a white-label API is fail-closed, not a bypass.** A
  reporter API (`api.<brand>whistleblowing.com`) answered
  `403 {"code":403,"message":"Invalid Origin: Forbidden"}` for its own SPA origin,
  the apex, and invented customer subdomains that do not resolve. The allowlist is
  per-customer; without a real customer domain (out of scope anyway) there is no
  way in. Test the exact SPA origin + one invented subdomain, then stop.
- **Vendor object storage is not brand-owned.** The S3 bucket found in the page
  (`<vendor>medialibrary`, customer's region) served objects `public-read` with
  `ListBucket` 403 — object-key disclosure only, and the bucket belongs to the
  vendor, so read the scope language before writing anything about it.

## Read the client bundle before swearing a host is dead

Two traps that both produce confident false conclusions:

- **`<link rel="preconnect" href="https://app.example.com">` is not an app link.**
  Preconnect hints survive long after an app moves. A preconnect target returning the
  platform's "not found" default (Vercel `DEPLOYMENT_NOT_FOUND` / "The page could not
  be found") proves only that a stale record exists — it does **not** prove the product
  lives there, and it is not a takeover. Before wiring a dead host into a takeover
  narrative, check *how* the apex references it: preconnect/dns-prefetch hints are
  optimisation residue, not navigation.
- **The app may have moved from a subdomain to a path prefix on the apex.** A host that
  404s can still be alive at `https://<apex>/<appname>/...`. Check for
  `/<app>/_next/static/...` or `/<app>/assets/...` script prefixes in the apex HTML —
  and in the *404 page's own* script tags, which often give away sibling apps. Each
  prefixed app has its own bundle, i.e. its own complete API map.

## Extract the API contract (and the gateway key) from the JS bundle

When an API answers `API Key not provided` / `Missing token` for everything, the
frontend already ships what the gateway wants. Mine the bundle for the generated
config module — a single object literal holding every `NEXT_PUBLIC_*` / `VITE_*`
value (API base, WSS base, CMS base, OAuth redirect URIs, Firebase config) — then
follow the HTTP client:

- Locate the axios/fetch client (`create({baseURL:...})`) and read its **request
  interceptor**: that is where required headers are attached
  (`e.headers["x-api-key"] = <export>`), plus whatever else the backend fingerprints
  (`device`, `device-identifier`, `osplatform`, `x-access-token`).
- Resolve the exported constant in its defining webpack/vite module to get the literal
  value (module id → `r.d(t,{$h:function(){return A}})` → `A="..."`).

Capturing the header lets you **enumerate and test** a surface that was previously
opaque. It is **not** a finding by itself: a low-entropy key shipped to every browser
is a publishable/client identifier (see "An anonymously-reachable, non-secret
identifier is not a leak"). It becomes reportable only when the header unlocks data
beyond the anonymous surface — prove that before writing anything.

Worked recipe (module-locating regexes, interceptor shape, what to do with the key):
`references/client-bundle-api-config-and-route-oracle.md`.

## Verify Against Public Sources Before Reporting (highest-value step)

For any modern target, check whether the finding is **already public** before you
write it up. This kills more false positives than any other habit, and it also
produces the strongest root-cause evidence.

1. **Open source?** Search GitHub for the org's repos and read the actual code.
   Quote the file path + offending lines in the report — it is far stronger than
   inferring behaviour from error messages.
2. **Documented surface?** API/tool/endpoint catalogs are frequently published by
   the vendor, sometimes generated directly from repo READMEs. A "leaked" endpoint
   or tool list that appears in the public docs is **not** a finding.
3. **"Internal" artifact in the public repo?** Compare byte length. An identical
   length is proof it is public (e.g. a 43,114-char "internal guide" that matched
   `DEPLOY_SPEC.md` in the repo byte-for-byte).
4. **Mechanically derived "secrets"?** A "confidential permission string" built as
   `"tools.vendor." + strings.ReplaceAll(name, "-", "_")` encodes nothing.
   Derivable = not a finding.

**Vendor-docs markdown trick:** many doc sites serve raw markdown by inserting
`index.html.md` in place of the HTML page
(`/reference/x/index.html.md`). Cleaner and faster than scraping HTML, and the
quickest way to confirm what is already public.

**Distinguish "metadata served" from "control bypassed."** A gateway returning
HTTP 200 to a metadata/list endpoint does not prove its authentication was
bypassed — those methods may be unauthenticated by design. To claim a real bypass,
show a **handler executing**: send a deliberately invalid argument and check that
the component's own validation fires, then confirm real data comes back. Contrast
with the same call sending no credential at all.

**Withdrawn-claim hygiene:** archive overclaims explicitly (`REPORT-v1-SUPERSEDED.md`,
`EVIDENCE/ARCHIVE-withdrawn/`, "do not submit" header) instead of deleting them, and
keep a "Negative results / withdrawn" appendix in the report. Triagers read that as
rigour.

## Attacker-Origin CORS Matrix

When probing a host for CORS misconfigurations, test a small matrix of origins:

- `https://evil.com`
- `null`
- a same-site subdomain that may be trusted (`https://sub.example.com`)
- a common partner origin if known from JS bundle

Interpretation:

| `access-control-allow-origin` | `credentials` | exploitable? |
|---|---|---|
| attacker origin | true | yes — confirm via browser API body read |
| attacker origin | missing/false | no — response readable, but no creds/context leak |
| same-site origin only | true | no — attacker cannot spoof same-site origin in browser |
| `*` | true | no — browsers will not honor `*` with credentials |

**Reflection alone is not a finding.** Fleet-wide reflected origin + `credentials: true` sitting in
front of a **header-token** API is Low: cross-reference the ACAO sweep against a `Set-Cookie` sweep,
then read `Access-Control-Allow-Headers` literally — when `authorization` is missing from that list, no
cross-origin script can carry the credential. Gate: [cors-cross-origin-misconfiguration](../cors-cross-origin-misconfiguration/SKILL.md).

## Frontend vs API Detection

Signals a path is an app shell / SPA, not an API backend:

- `x-amz-version-id`, `x-amz-server-side-encryption`, `x-amz-cf-id`
- consistent HTML shell body across unrelated paths (`/api/v1`, `/trade/orders`, `/openapi.json`)
- identical `CF-RAY` / `x-cache` patterns for HTML and API-like paths
- 403 XML bodies mentioning `AccessDenied` on storage-style paths

Signals a real API backend:

- JSON bodies on `/api/...` regardless of `Origin`
- auth header interpretation (`Authorization`, `Bearer`, `HMAC-SHA256` style challenges)
- consistent error schema like `{"type":"...","title":"...","status":401}`

## Platform-Hosted Wildcards: Separate the Platform from the Tenants

When a program's scope is a huge wildcard on a hosting platform (`*.vercel.com`,
`*.netlify.app`, `*.herokuapp.com`, `*.pages.dev`, `*.workers.dev`), passive
enumeration returns mostly **other people's deployments**, which are out of scope
("third-party customer applications and deployments"). Sorting them is the first
job, and HTTP status alone will not do it.

**Cross-check every enumerated host against the authoritative scope list.** Cert
transparency and DNS datasets happily return domains that are NOT in the program's
scope at all — old brand names, migrated apexes, acquired domains. Enumerating 24
`zeit.co` hosts means nothing if `zeit.co` is absent from the published scope.
Grep the scope sheet/policy for each apex before probing it; drop the ones that
are not listed. A big enumeration number is not coverage.

**`DEPLOYMENT_NOT_FOUND` is a platform default, not a bug.** A host whose DNS is
healthy but which returns the platform's own "no deployment found" page (Vercel:
`The deployment could not be found on Vercel.` / `DEPLOYMENT_NOT_FOUND`) is simply
an unassigned name. It is **not** subdomain takeover, and a large count of them
across many hosts is one platform-wide default — never report it as N findings.
Also note a **wildcard DNS** answer (random garbage subdomain resolves) makes
DNS-only takeover detection unreliable: you must compare the HTTP body against the
platform's known unassigned-deployment page instead.

**Find the org's real infrastructure by shape, not by hostname prettiness.** A
name like `barryking.vercel.com` looks corporate and is a customer; a name like
`api-sfo1.vercel.com` is real infrastructure. Strong tells for org-owned hosts:
identical `dpl-id` / deployment ID across several regional names (e.g.
`api-hkg1`, `api-sfo1`, `api-sin1` all serving one deployment = regional mirrors
of the same app — probe one endpoint across all of them and expect identical
responses), plus `api`, `git`, `sso`, `login`, `account`, `assets`, `cdn`,
`ns1` style names.

**An unassigned-looking name on org infrastructure is still worth one probe**, but
a consistent `403 missing an authentication token` across every endpoint is
fail-closed = correct behaviour, not a finding.

## Redirect Chains That End at an Identity Provider

A host that 302s to an SSO/IdP endpoint (`sso-api`, `login`, `okta`, `auth0`,
`accounts.google.com`) is an **internal gateway**, not an open redirect. Follow
the full chain before claiming open redirect: if the final destination is always
the IdP regardless of path, there is no attacker-controlled `Location`. These
hosts typically front employee authentication — **stop probing them**; they are
staff infrastructure, not the customer-facing surface you were invited to test.

## Enumeration Sanity Rules

- Record which source produced each host (`crt.sh`, RapidDNS, hackertarget, OTX,
  Wayback). Free sources rate-limit independently and fail differently (429 vs
  503 vs truncated JSON) — one source returning 0 is not "no subdomains".
- A truncated JSON response from a CT log is a partial read, not an empty result;
  retry or parse leniently rather than concluding the domain has no certs.
- Honour the program's stated scanner cap (commonly 5 QPS) and run below it
  (~4 QPS). Sleep between requests in the loop; a WAF block costs more time than
  the throttle.
- **A burst of 429s across many paths does NOT mean those routes exist.** Some
  APIs enforce a *global* IP-wide rate limiter that answers 429 for every path —
  including paths that do not exist — while the limiter is hot. This session
  watched `/utility/*` return 429 for ~30 guessed endpoints (which looked like
  "route found!"), then 404 for the very same paths after a short cooldown: the
  429 was a catch-all throttle, not route enumeration. Before treating 429s as
  evidence, (a) pace your probes so you never enter the limiter window, and
  (b) include a guaranteed-nonexistent path (`/utility/zzz_nonexistent_12345`) in
  the same batch — if it also 429s, every other 429 is meaningless; re-test after
  cooldown and only trust paths that still answer differently (200/403/JSON) when
  the limiter is cold.
- **Public-by-design data is not a leak.** When a program hosts a documented
  Open Data API on an in-scope subdomain (leaderboards, player profiles, match
  history, guilds), those fields being readable anonymously is the intended
  function — not an IDOR. Check the official docs (they usually say exactly what
  is public and that private fields are excluded) before writing up any "exposed
  user data" finding, and check the policy for a "game data consistency" clause
  that caps data-manipulation findings at Low/informative.

## WebSocket Origin Probing

- Upgrade requests to WebSocket paths often reveal origin handling before
  application-level auth is evaluated.
- Pace upgrade probes: multiple immediate connections can trigger IP-wide
  rate limiting or 1015 blocks.
- For restricted hosts, distinguish IP-wide bans from path-specific rules by
  alternating paths with long delays; identical 429 across paths/IPs = IP-wide.
- **Do not guess the WS path — probe the library's own default.** `/ws`, `/v1/ws`,
  `/realtime` and `/` can all answer 404 while `/<lib-default>` answers
  `101 Switching Protocols`. For Socket.IO the live path is
  `/socket.io/?EIO=4&transport=websocket`. An anonymous `101` is only interesting if what it
  streams is *not* public by design; private namespaces replying
  `44/<ns>,{"message":"Invalid namespace"}` is fail-closed = correct behaviour, not a finding.
  Raw stdlib-only probe recipe (no `websockets` package needed), the Engine.IO v4 frame
  sequence, and the unsolicited-event misread that fakes a "namespace exists" verdict:
  `references/socketio-anonymous-probing.md`.

## Cloudflare Hardening Effects

- `Error 1006` = connection-level WAF block; not a meaningful app response.
- `Error 1015` = rate limit; pause and back off rather than retrying with new headers.
- HEAD responses with `Server: cloudflare` and minimal headers typically do not
  carry CORS metadata; do not infer CORS policy from HEAD alone.

## Cloudflare-challenged SPA: harvest the full JS bundle (read-only)

When the origin SPA sits behind a Cloudflare managed / JS challenge and plain
`curl` gets 403 "Just a moment...", do NOT brute the challenge and do NOT run
active payloads. The client bundle is the highest-signal artifact — harvest it
passively (worked session notes: `references/cf-challenged-spa-bundle-harvest.md`):

0. **Decide first whether the challenge can self-resolve — most cannot be automated.**
   Two shapes, and they behave nothing alike:
   - *Self-resolving* (no visible checkbox; the widget runs and redirects): a persistent
     browser profile gets through on its own, and `cf_clearance` then sticks for the session.
   - *Interactive* (a Turnstile checkbox labelled "Verify you are human"): **no automation
     clears it, and headless is flagged outright.** Symptoms that identify it in one pass:
     title stays `Just a moment...` across ~30 s of polling, `document.cookie` never gains
     `cf_clearance`, `document.documentElement.outerHTML.length` stays byte-identical, and the
     DOM holds `input[id^="cf-chl-widget"][id$="_response"]`. Confirm visually with
     `Page.captureScreenshot` + `vision_analyze` rather than guessing.
   For the interactive shape: launch a **visible** browser on its own profile/port, tell the
   user to tick the box, and wait for their confirmation — ticking a human-verification
   checkbox is not something to script, and a fresh automation history usually lowers the
   score further. The cleared session is then reusable: resume on the same tab once
   `cf_clearance` appears.

   On a challenge page never call a `wait_for_load`-style helper: the interstitial never
   reaches `complete` and the call blocks until its own IPC timeout, which reads as "target
   hangs". Poll `document.title` / `document.readyState` in a short loop instead.

1. Seed one **persistent browser profile** through a self-resolving challenge
   (`--user-data-dir` fixed, same profile reused every call).
   The `cf_clearance` cookie persists in that profile. Do NOT lift `cf_clearance`
   from the `Cookies` sqlite DB — Chrome DPAPI-encrypts values, they read back
   empty. Reuse the live profile instead.
2. Re-attach via CDP (`--remote-debugging-port`) on the SAME profile, navigate to
   the origin, then fetch assets **in-page** with `Runtime.evaluate` +
   `fetch('./chunk-*.js')` — the page context holds the clearance, so each asset
   returns 200 where curl returns 403.
3. Enumerate ALL lazy chunks from `main-*.js` — both `import("./chunk-…")` and
   static `from"./chunk-…"` (a bare `import(` regex misses ~half). Fetch each;
   some 403 under rate-limit — retry failures with backoff.
4. Mine the largest chunk (the generated API client): endpoint literals
   (`"/api/…"`), per-endpoint HTTP method, query params (`addToHttpParams`), path
   params (`encodeParam({name:"…"})`), and `addCredentialToHeaders(...)` pairs
   (e.g. `X-API-Key` + `Authorization: Bearer`). That map IS the IDOR/BOLA
   candidate list: any endpoint taking an `accountId`/`transactionId`/`userId`
   identifier is a probe target.
5. Grab the public SPA config JSON (`deploy-config.json`, path constant in the
   bundle). It often holds the static API key, portal/brand ids, operator GUIDs.
   Test that key on every sibling brand domain referenced in the DOM (shared
   gateway key = cross-tenant concentration); confirm by **body content**, not
   just status code.
6. Client-side auth review: grep the credentials service for plaintext
   `localStorage` session storage plus a non-`HttpOnly` session cookie
   (`document.cookie = 's=…; Secure; SameSite=None'` without HttpOnly). That combo
   = any XSS steals the full session (JWT + sessionKey + userId). Count
   `AES|encrypt|cipher|btoa` hits — ≈0 means no client-side crypto, data rides on
   TLS only.

All read-only, inside the "no account" constraint. Proving an IDOR / cross-tenant
leak still requires 2 real accounts in an authorized / staging environment — hand
that step to the user, never force it on third-party prod.

## Local Repro Recipes

Use these exact snippets when you need attacker-origin CORS or method probing
from Windows / Git Bash / Python 3 environments:

```python
import urllib.request, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def probe(path, origin=None):
    headers = {'User-Agent':'Mozilla/5.0','Accept':'application/json,text/html'}
    if origin:
        headers['Origin'] = origin
    req = urllib.request.Request(f'https://host{path}', headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            body = r.read(800).decode('utf-8','ignore')
            return r.getcode(), dict(r.headers), body
    except urllib.error.HTTPError as e:
        body = e.read(800).decode('utf-8','ignore')
        return e.code, dict(e.headers), body
```

## Authenticated SPA harness: CDP, Turnstile, and CF-protected APIs

Notes from a two-account tenant-isolation engagement against a Cloudflare-fronted
Angular SaaS (feature-flag service). Every item below cost real time; treat them as
prerequisites, not tips.

**1. `urllib`/`requests` get Cloudflare `Error 1010` — use `curl` + a browser UA.**
The same URL answered `401` to `curl` and `Error 1010: Access denied` to `urllib`
with the default `Python-urllib/3.x` UA. When an API is CF-protected, send
`-H "User-Agent: Mozilla/5.0 ... Chrome/…" -H "Accept: application/json"` and the
request reaches the app. Never conclude "403 = protected" from a library that never
got past the WAF. Cross-check with a second client before recording a status.

**2. CDP Network events only arrive while a command is in flight.** A harness that
buffers unmatched messages *inside* the send/receive call sees **nothing** if you
merely `sleep()` after the action — the events are still queued in the socket. Symptom:
"the click worked but no XHR was captured" (a false negative that sent me down two
dead ends). Fix: after any state-changing action, issue a drain — poll a property or
`Runtime.evaluate('1')` in a loop — so the socket is actually read, then inspect the
buffer.

**2b. Client MITM/CDP cannot reveal a gateway's server-side upstream connection.** If
browser capture shows only the customer API host, conclude exactly that; do not promise
to recover the model/provider base URL by scanning client traffic. Look for an actual
server-controlled URL field (BYOK/webhook/import), a disclosed response header/error,
or source/configuration evidence before attempting SSRF. A provider OAuth/token failure
with zero usage and zero charge proves an upstream failure, not a billing bypass: a free-
access finding requires actual model output plus an independently observed unchanged
balance. If a model-permission error is identical with and without credentials, record
the gate-order observation only — it is not an authorization bypass without protected
capability or data.

**3. Enumerate SPA chunks from the running page, not from `main.js`.** The main bundle
referenced 3 chunks; `performance.getEntriesByType('resource').filter(n=>n.endsWith('.js'))`
listed **47**. Download them all, then extract API literals with one regex
(`[\`"'](/api/v[12]/[A-Za-z0-9_\-/{}]+)[\`"']`) — that produced a 64-path map including
internal admin (`/api/v1/backoffice/*`) and the whole member/permission/webhook service
tree. Grepping only the chunks named in `main.js` will silently miss most of the API.

**4. In an Angular Material dialog, the first `#mat-input-0` is usually NOT the dialog
field** — it was the page's "filter" box, which is why a fill+submit looked successful
but changed nothing. Scope every selector to the dialog component
(`app-invite textarea`, `app-invite button`) and verify with a state read
(button `disabled`, chip count, form-control invalid classes) before clicking.

**5. Turnstile-gated endpoints: a solved widget is a reusable token for minutes.**
`POST /api/v1/invitation` demands `turnstileToken`. The widget solved on first render
(773 chars in `input[name=cf-turnstile-response]`) and then refused to solve again on
later renders. Turnstile validates against the requesting IP, so the working pattern is:
read the hidden input value in the browser, then replay it **immediately** in an API call
(API + browser share the same egress IP). Don't burn attempts re-rendering the widget.

**6. Check the plan's feature gates before designing the test.** Free tier returned
`402 {"Limitation":1}` for creating a restricted permission group and `402 Limitation 7`
for the audit log, so **role-limited RBAC could not be set up at all** (every member is
auto-assigned the full "Product Administrators" group). Likewise, admin endpoints that
need a paid feature answer `402` — that is a plan gate, **not** a finding. Confirm the
setup primitives (create limited role, invite, accept) exist on your tier before spending
hours on a privilege-escalation plan.

**7. Two-tenant matrix: the second auth path is worth building.** Besides
`dashboard-api` (Bearer from `localStorage['tokens']`), the product ships a Management
API (`api.configcat.com/v1`, Basic auth) whose credential is created by
`POST /api/v1/token {"name":…}` — **no Turnstile, no UI, token returned once**. Test
both surfaces with the other tenant's IDs on GET **and** PUT/DELETE/POST: here everything
cross-tenant returned `404 Resource not found` (fail-closed, correct) while `400` on a
malformed body only proved deserialization runs before the authz check — re-send a
**valid** body before calling that a bypass.

**8. Webhook URL validators: prove the negative, then stop.** A user-supplied webhook
URL plus `GET /api/v1/webhook/call` is a legitimate SSRF candidate. Confirm first that
the server actually fetches (callback received, `{"isSuccess":true,"result":"200 OK"}`,
origin IP logged), then map the filter: `127.0.0.1`, `[::1]`, `*.nip.io` and a
rebinding host were all rejected `400 "Webhook URL is not allowed"` — i.e. the validator
**resolves the hostname** and rejects private answers. One DNS-rebinding (TOCTOU) attempt
whose hostname *passed* validation but failed at execution is **inconclusive, not a
finding**: report "internal access not demonstrated", do not keep probing internal
infrastructure to force a result.

## Evidence to Capture

- Raw status code + body snippet for attacker-origin requests
- Response headers with `access-control-*`, `server`, `x-amz-*`, `cf-ray`
- Exact request/response pair for triage-ready PoC
- Timestamp + IP context if rate limiting is encountered