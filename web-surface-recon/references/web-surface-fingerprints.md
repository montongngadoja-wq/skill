# Web-surface fingerprints & proxy/CORS/gateway recon recipes

Concrete bodies and probe commands for the passive (unauthenticated, GET/OPTIONS)
recon phase. The real value is recognizing **correct, hardened behaviour** so you do
NOT report it — and spotting the one thing that actually deviates.

## 1. Subdomain enumeration via Certificate Transparency (do this first)

```bash
curl -sS -m 90 -A "$UA" "https://crt.sh/?q=%25.<domain>&output=json"   # %25 = '%'
# also query the bare domain
```
Parse in Python (never eyeball): split each row's `name_value` on newlines, strip a
leading `*.`, lowercase, keep only `*.domain`, dedupe into a set.
This routinely surfaces `internal.`, `*-internal`, `staging`/`stg`, `*-be`, `*-fe`,
`vault*`, and env-prefixed hosts the marketing site never links — where the real
surface lives. A Cloudflare **403 on a host meant to be internal is the correct,
finding-free outcome** — note it and move on.
Then resolve candidates threaded (`socket.gethostbyname`) and probe only the live ones.

## 2. Gateway / framework fingerprints (read the 404 body, not just the status)

| Signature | Meaning |
|---|---|
| `{"message":"no Route matched with those values","request_id":"<hex>"}` | **Kong** API gateway, no matching route |
| `{"code":404,"message":"Cannot GET /path","path":"/path","timestamp":"<ISO>"}` | **Fastify** (Node) |
| `FST_ERR_CTP_INVALID_MEDIA_TYPE` | Fastify (also confirms it) |
| `server: cloudflare` + `__cf_bm`/`_cfuvid` cookies | Cloudflare edge |
| `x-powered-by: Next.js` | Next.js front-end |
| `x-powered-by: Jetty` | Java/Jetty back-end |

Kong probe set — a hardened gateway answers `no Route matched` to ALL of these, which
is CORRECT, not a finding: `/admin`, `/admin/routes`, `/admin/services`, `/status`,
`/metrics`, `/ping`, `/routes`, `/services`.
Then hit the SAME host with a known-good route (from the docs) to prove it is a live
gateway and not a dead vhost.

## 3. BFF / reverse-proxy confusion matrix

Modern SPAs expose `/api/proxy/public/*` and `/api/proxy/private/*`. The question is
whether the proxy can be tricked into reaching the private upstream or an attacker
host. Send the whole matrix and read the error strings:

```
/api/proxy/public/app/x             -> 403 "Invalid proxy path or method"   (allowlist)
/api/proxy/public/../private/app/x  -> 401 "Session cookie is required."     (normalized, policy still applied)
/api/proxy/public/%2e%2e/private/…  -> same as above
/api/proxy/public/app/../private/x  -> 404 "Invalid proxy host"
/api/proxy/public//private/x        -> 404 "Invalid proxy host"
/api/proxy/public/https://site/x    -> 404 "Invalid proxy host"
/api/proxy/public/http://127.0.0.1:8080/    -> 308 then 404 "Invalid proxy host"
/api/proxy/public/http://169.254.169.254/…  -> 308 then 404 "Invalid proxy host"
/api/proxy/public/@host/x           -> 404 "Invalid proxy host"
```

Verdict rules:
- `"Invalid proxy host"` / `"Invalid proxy path or method"` = allowlist working → **not a bug**.
- Traversal strings that get normalized and THEN still hit the private policy (401) =
  correct. It is only a bug if the private response body returns WITHOUT auth.
- An internal-IP / metadata URL that returns real content = SSRF → report at once.
- `308` is just curl re-sending; follow it before judging.

## 4. CORS — the correct-vs-vulnerable line

Send `Origin:` explicitly; read the response headers per (path × origin).
- ACAO echoed **only** for a specific allowlisted origin + `ACAC: true` → **correct, do not report.**
- ACAO = arbitrary attacker origin (`https://evil.example`) **and** `ACAC: true` → vulnerable (CWE-942).
- ACAO `*` with no credentials → usually benign for a public API.
- No ACAO → no CORS exposure.
Record the matrix; most mature targets only allowlist. (Also check the OOS list for "CORS" first.)

## 5. Open-redirect testing that ends in "no finding"

Some endpoints redirect but ignore the param entirely (hardcoded URL). Test the whole
param-name space, then confirm Location never changes:
```
params: redirect_uri | redirect_url | redirectUrl | url | next | returnUrl
values: https://evil.example/cb | //evil.example | https://site.com.evil.example
        https://site.com@evil.example | https://site.com%40evil.example
```
Byte-identical Location for all inputs = param ignored = **not a finding**.
(A `javascript:` value may trip a WAF 403 — that's the WAF, not the app.)

## 6. MCP server recon (newer surface, often no auth)

Find the real endpoint from the vendor docs site (`/docs` → getting-started usually
names it, e.g. `https://mcp.<vendor>.com/market-data/mcp`). Handshake is JSON-RPC over
POST; the server replies as SSE (`data: {...}`):

```bash
curl -sS -X POST "https://mcp.<vendor>.com/<path>" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  --data-binary '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{
     "protocolVersion":"2024-11-05","capabilities":{},
     "clientInfo":{"name":"probe","version":"1"}}}'
```
Then `tools/list`, `resources/list`, `prompts/list`. Parse the first `data:` line as JSON.
Read annotations: `"annotations":{"readOnlyHint":true,"destructiveHint":false}` = the
tool cannot change state (all-read-only tools = no state-change surface). Still try
payloads (`../../etc/passwd`, `<script>`, `' OR 1=1--`) in a tool argument: a clean
domain error (`{"code":-32603,"message":"... not found"}`) or a WAF 403 both = handled.
Only a reflected/executed payload = finding. A tool named in `instructions` but absent
from `tools/list` returns `{"error":{"code":-32602,"message":"tool not found"}}` — harmless.

## 7. Unauthenticated telemetry ingest

`POST /public/otel/v1/traces` (OTLP) returning `201 {"code":0}` without auth is usually
intentional front-end RUM ingest. Unbounded volume = potential spam, but that is a
DoS/traffic class which most programs exclude. Note it; do not chase it as a bug.

## 8. Catch-all SPA hosts

A host returning `200` + identical HTML for every path (e.g. `/metrics`, `/openapi.json`)
is a client-routed SPA, not real endpoints. Confirm by diffing bodies across paths; the
real API is in the JS bundle, not at those paths.
