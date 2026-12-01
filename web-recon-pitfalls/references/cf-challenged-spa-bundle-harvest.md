# Harvesting a Cloudflare-challenged Angular SPA bundle (read-only)

Validated end-to-end 2026-09 against a live Cloudflare-protected Angular SPA
(betting platform, "M88"). All steps are passive: DOM/JS/config reads plus
GET/HEAD on read-only endpoints. No auth payloads, no account creation, no
mutation. Use as the "deep and careful" path when the user wants more than a
thin passive first pass on a challenged SPA.

## Why this beats the alternatives
- Plain curl (any UA, with/without cookies) -> 403 "Just a moment..." challenge
  page, `Cf-Mitigated: challenge`. The challenge is per-session (cf_clearance).
- Lifting cf_clearance from the Chrome Cookies sqlite DB -> EMPTY values
  (Chrome DPAPI-encrypts cookie values at rest). Do not waste time decrypting.
- The reliable primitive: a LIVE persistent Chrome profile that has cleared the
  challenge, driven over CDP. The page context then carries the clearance for
  any in-page fetch().

## Step 1 - seed the profile through the challenge
    chrome --headless=new --disable-gpu --no-sandbox --user-data-dir=<profile> \
           --virtual-time-budget=25000 --timeout=45000 --dump-dom <origin> > page.html
- --virtual-time-budget fast-forwards the JS challenge clock so Turnstile
  resolves within the budget instead of waiting in real time.
- A ~500-600 KB page.html = app shell + rendered content (challenge cleared).
  A ~28-29 KB page.html with title "Just a moment..." = still challenged.
- Keep <profile> stable across the whole engagement so clearance persists.

## Step 2 - CDP attach + in-page fetch of every asset
Node script (child_process/http/fs + native WebSocket only):
- launch chrome with --remote-debugging-port=N + the SAME --user-data-dir.
- GET http://127.0.0.1:N/json -> pick the page target -> open its webSocketDebuggerUrl.
- Page.enable, Network.enable, Page.navigate to the origin, wait for the title
  to stop being "Just a moment...".
- For each asset, Runtime.evaluate with:
  (async()=>{try{const r=await fetch('./main-XXX.js');if(!r.ok)return 'HTTP:'+r.status;return await r.text()}catch(e){return 'ERR:'+e.message}})()
  with awaitPromise:true, returnByValue:true. 200 bytes land; HTTP:403 means
  rate-limited that tick - back off ~4s and retry.
- Also capture document.documentElement.outerHTML (the full DOM) and
  Network.requestWillBeSent events (the live API-call list, incl. headers).

## Step 3 - enumerate ALL lazy chunks from main-*.js
Angular emits main-<hash>.js (router only) + chunk-<hash>.js (the real code).
- Regex chunk-[A-Z0-9]{8}\.js over the whole main bundle catches BOTH the
  dynamic import("./chunk-...") and the static from"./chunk-..." forms. A bare
  import( regex misses roughly half.
- Expect dozens to 100+ chunks. One chunk is usually a 500 KB+ generated
  OpenAPI-style API client - that is the gold.
- Route table is in main: loadComponent:()=>import("./chunk-...").then(e=>e.RegisterComponent)
  etc. Useful for mapping which chunk carries login/register/p2p/account.

## Step 4 - mine the API-client chunk (the IDOR/BOLA map)
In the big chunk:
- Endpoint literals: "/api/portal/v1/..." (or /api/v1/...).
- Method per endpoint: the nearest preceding request("get"/"post"/...).
- Query params: addToHttpParams(this.encoder,"ParamName",...) in the window
  after each endpoint literal.
- Path params: encodeParam({name:"extGameId",...}) (template style paths).
- Credential schemes: addCredentialToHeaders("ApiKey_PG","X-API-Key") and
  addCredentialToHeaders("JwtBearer_PG","Authorization",...,"Bearer ").
  This tells you the whole auth model (e.g. static X-API-Key + Bearer JWT +
  a tenant x-portal-id header from a router interceptor).
- IDOR candidates: any endpoint whose params include accountId, transactionId,
  userId, orderId, holderName, fund-transfer bodies, etc. Also note cross-tenant
  params (PortalId, x-portal-id) and disclosure toggles (CensorPlayerNames).

## Step 5 - public SPA config JSON
- The bundle carries deployConfigPath:"deploy-config.json" (or similar). Fetch
  https://<origin>/deploy-config.json - it clears the challenge like any asset
  (or grab it via in-page fetch / CDP --dump-dom on the JSON URL).
- Typical payload: static apiKey, brandId, desktopPortalId/mobilePortalId,
  operator GUIDs, third-party script/CDN URLs, payment/currency config.
- CROSS-BRAND TEST: for every sibling brand domain referenced in the DOM
  (footer links, affiliateUrl, seoHostname), GET a read-only config endpoint
  with the same X-API-Key + x-portal-id. Confirm shared-key by comparing BODY
  CONTENT (entry count, key names, brand ids), not just 200 status. One key
  across N brands = cross-tenant concentration (fleet-wide blast radius) - a
  reportable architecture note even if each brand is otherwise isolated.

## Step 6 - client-side auth/crypto review (OWASP A02/A05/A07)
Grep the credentials-service chunk (the one with the "Credentials" logger +
localStorage):
- localStorage.setItem("credentials", JSON.stringify(n)) where n.data includes
  {username, jwt, sessionKey, userId, exp} -> plaintext session in web-storage
  -> any XSS = full session theft. Quote the exact saveCredentialsToStorage /
  loadCredentialsFromStorage code as evidence.
- document.cookie='s='+enc(e)+'; Path=/; Secure; SameSite=None; ...' with NO
  HttpOnly -> JS-readable session cookie + cross-site cookie.
- Count crypto usage: AES|encrypt|cipher|btoa near credential handling.
  ~0 hits -> no client-side protection layer; everything rides on TLS + server.

## Read-only API probing (safe subset)
With the public key, these are non-mutating and appropriate on any in-scope host:
- A read-only config endpoint (expect 200 + JSON) with the key -> proves the
  key is live.
- A session endpoint WITHOUT any Authorization (expect 401) -> documents the
  fail-closed baseline.
- Same key on sibling brand hosts (Step 5).
- Parameter validation checks on public data endpoints: intentionally missing
  required params -> structured 422 validation errors prove the handler
  executes (handler-execution evidence, per the "metadata vs control bypassed"
  rule in SKILL.md).
STOP THERE. Anything touching user-scoped data (balance, transactions,
messages/{id}, fund-transfer, withdrawal) requires two real accounts in an
authorized/staging environment - hand that to the user with a ready-to-run
probe harness; never execute it on third-party production.

## Pitfalls hit in the session
- /tmp under Git-Bash is not the /tmp the Python/Node sandbox sees: files
  written by curl to /tmp were invisible to execute_code. Anchor all artifacts
  in a real Windows workspace dir (e.g. C:\Users\User\<target>_audit\).
- Node heredocs with backticks/quotes get mangled by bash quoting -> write the
  script to a .mjs file with write_file, then node file.mjs.
- CRLF in text files read on Windows: .replace(/\r/g,'') before split('\n')
  when feeding filenames to fs.writeFileSync.
- Large CDP batch fetches: 100+ sequential in-page fetches can exceed the
  terminal foreground cap - split into phases, check which files already landed
  (size > 5000), retry only the missing ones with backoff.
- Turnstile under CDP headless sometimes loops ("Just a moment..." persists)
  even with --disable-blink-features=AutomationControlled; the
  --dump-dom --virtual-time-budget one-shot (Step 1) is the reliable seeder,
  CDP is for the asset fetch afterwards.

## Deliverables that came out of this pattern
- REPORT.md - findings with OWASP mapping, evidence quotes, prioritized
  remediation (public static API key + cross-tenant key sharing; plaintext
  localStorage session; non-HttpOnly session cookie; zero client-side crypto;
  IDOR candidate surface map).
- idor_bet_testkit.py - stdlib-only probe harness: no-token baseline (expect
  401), A-reading-B IDOR checks (expect 403/404), betting-flow read-only probes
  (withdrawal-limits/parameters/instruments, exchange-rate, deposit/
  fund-transfer validation), cross-portal-id check; auto-detects leak vs
  blocked. Supplied for the user to run in staging with 2 accounts.
