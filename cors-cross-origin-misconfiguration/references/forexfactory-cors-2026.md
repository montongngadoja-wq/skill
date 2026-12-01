# ForexFactory CORS Misconfiguration — Discovery Notes (Aug 2026)

## Target
- **Program:** ForexFactory Bug Bounty (self-hosted, https://www.forexfactory.com/bug-bounty)
- **Scope:** *.forexfactory.com, *.cryptocraft.com, *.energyexch.com, *.metalsmine.com
- **Rewards:** Critical $5-10K, High $2.5-5K, Medium $250-1K, Low $100-250
- **Out of scope:** CORS configuration (explicitly listed), DoS, email sec, rate-limits, brute force, cookie flags, IDOR

## ⚠️ CORS IS EXCLUDED FROM SCOPE
The ForexFactory program explicitly excludes "CORS configuration" — this finding is NOT reportable to them. Documented here as a technique reference only.

## Finding
**mds-api.forexfactory.com** and **bds-api.forexfactory.com** reflect ANY Origin header with `Access-Control-Allow-Credentials: true`:

```
Origin: https://evil.com → ACAO: https://evil.com + ACAC: true
Origin: https://attacker.net → ACAO: https://attacker.net + ACAC: true
Origin: http://localhost → ACAO: http://localhost + ACAC: true
Origin: null → ACAO: null + ACAC: true
```

### Preflight (OPTIONS) — WORSE THAN EXPECTED
The preflight response allows full CRUD + Authorization header cross-origin:
```
HTTP/2 204
access-control-allow-origin: https://evil-attacker.com
access-control-allow-credentials: true
access-control-allow-methods: POST, GET, OPTIONS, PUT, PATCH, DELETE
access-control-allow-headers: content-type, x-auth-token, origin, authorization, x-requested-with, x-csrf-token
access-control-max-age: 86400
```
Impact: not just data theft (GET) — attacker can make POST/PUT/PATCH/DELETE requests with victim's auth context. The `authorization` in allowed headers means a cross-origin page can attach a Bearer token to requests if it can obtain one (e.g., via another XSS or leaked from window.FF).

CORS misconfig is consistent across ALL response status codes (200, 401, 422, 500) — even error responses include the reflected origin.

**Cookie behavior:** `__cf_bm` cookie set with `SameSite=None; Secure; Domain=forexfactory.com` — this cookie IS sent cross-origin automatically with `credentials: 'include'`.

**explorer-api** and **npd-api**: No CORS headers (not vulnerable).
**www.forexfactory.com**: Returns `ACAO: http://www.forexfactory.com` (hardcoded, ACAC: false) — NOT vulnerable.

## API Surface Discovered (unauthenticated)
- `GET /instruments?instruments=EUR/USD` → full instrument data (id, name, class, metrics, prices)
- `GET /indicators/news?instrument=EUR_USD&interval=D1&from=<ts>&to=<ts>` → news feed
- `GET /bars/offset-dates?instrument=EUR_USD&interval=D1&from=<ts>&to=<ts>&offset=0` → timestamps
- `GET /indicators/sessions`, `/indicators/futures`, `/indicators/breakers` → market data
- `POST /instruments` → 401 (requires Bearer token, set in window.FF.mds_api_bearer for logged-in users)
- `GET /instruments` (no params) → 500 Server Error (handler crash, no stack trace leak)

## Infrastructure
- Backend: Laravel/PHP (json error format, 422 validation, Carbon date parsing)
- All 4 sites (forexfactory/cryptocraft/energyexch/metalsmine) share same backend APIs
- window.FF config exposes: mds_api_endpoint, bds_api_endpoint, npd_api_endpoint, explorer_api_endpoint, calendar_feed_endpoint
- Forum: heavily customized vBulletin (vb_login_username, member.php?u=N, /admincp/ → 401 nginx)
- CDN: Cloudflare (WAF blocks UNION/SELECT keywords in params)

## Technique: Discovering Hidden API Subdomains
1. Fetch main homepage HTML
2. Search for `window.FF = {` or global config block
3. Extract all `*_api_endpoint` and `*_bearer` values
4. Each endpoint is a separate CORS testing target
5. Test with `Origin: https://evil.com` + check ACAO + ACAC headers

## Other Leads Explored (not exploitable)
- Search XSS: all reflections properly encoded (double-encoded even)
- SQLi on mds-api `from` param: 500s are PHP date-parse exceptions, not SQL errors
- Open redirect on /login?redirect=: always returns 200 (no 3xx)
- /admincp/ exists but nginx 401 (Basic Auth before app layer)
- Endpoint enumeration (user, account, me, profile, settings, session, alerts, watchlist, portfolio, orders, positions, favorites, notifications, trades, history, calendar, chart, config, status, health, docs, swagger): ALL 404 — MDS API is purpose-built for market data only
- `/bars` endpoint: returns empty data[] without Bearer auth (needs mds_api_bearer from logged-in session)
- `tradeexplorer/public-by-username?username=X`: returns 404 from curl (may need valid username or auth)

## PoC Template
A complete PoC HTML file was built at `/tmp/ff_hunt/poc_cors_forexfactory.html` that:
1. Makes cross-origin requests with `credentials: 'include'`
2. Demonstrates real-time price data exfiltration (instruments, news)
3. Shows preflight allowing all methods
4. Includes simulated C2 exfiltration code
5. Has remediation section (whitelist origins)
6. Has cURL evidence block

CVSS: 8.1 (AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N) — High due to preflight allowing write methods.
