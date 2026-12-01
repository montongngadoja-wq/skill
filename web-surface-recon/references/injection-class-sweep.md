# Injection-class sweep on a hardened, static/SPA fleet

Use when the authz/API surface is already mapped and the next instruction is "try other bug classes —
SQLi, XSS, SSTI, redirects". Most of such a fleet is static or SPA, so the deliverable is usually a
**counted negative sweep**, and the work is making sure every negative is real.

## Protocol: baseline delta, never a substring hit

1. For every param-bearing endpoint, fetch a **baseline** with a unique benign value (`zzbase1`).
2. Then fetch the payload URL. Compare, in this order: status code → body length → whether the payload
   string appears RAW (not escaped) → whether a *new* error token appears that is absent from baseline.
3. Only a delta counts. Static docs/marketing pages already contain `syntax error`, `SQLSTATE`, `49`,
   `SELECT` in code samples and pricing — a keyword grep without a delta manufactures three false
   positives in one call.
4. **SSTI needs a unique product, not a reflected brace.** `{{7913*7}}` reflected while `55391` is
   absent in the same body = JSON string echo, not template evaluation. Pick a product that cannot
   occur naturally.
5. **SQLi needs a new DB error string**, not just an error-looking page.
6. **Separate the edge from the origin.** A uniform `403` on the SQLi payload across every host in the
   sweep is a WAF signature match (Cloudflare block page), not a database error. Re-send the identical
   request with a benign value: `200` there proves the route is alive and the 403 was the edge.

## Class-by-class quick set

| class | probe | positive signal |
|---|---|---|
| XSS reflected | `"><svg onload=zzq9>` | raw `<`/`"` in body; specifically `</script>` intact inside a `<script>` block |
| SSTI | `{{7913*7}}`, `${7913*7}` | the evaluated product (`55391`) in the body |
| SQLi | `zz'||(SELECT/*a*/1)||'` plus `'` `"` `\` | new `SQLSTATE` / `syntax error` / driver name absent from baseline |
| open redirect | `//evil-zz.example/x` across hosts × paths × params | the **Location host** changes; identical Location for every value = param ignored |
| CRLF | `%0d%0aX-Inj:1` | the injected header appears in the response headers |
| host header | `X-Forwarded-Host` / `X-Host` / `X-Forwarded-Server` | reflection **plus** `cache-control`/`cf-cache-status` making it cacheable |

## Framework-specific escapes that end the class

- **Next.js `__NEXT_DATA__`**: `<` `>` `"` are emitted as `\u003c \u003e \"`. A query param or a request
  header reflected into that JSON is safe; do not report it.
- **`/_next/image?url=`** answering `400 "url" parameter is not allowed` = remote-host whitelist working.
- **RSC/flight payload**: reflected strings appear escaped inside the payload; a quote or backslash in a
  path usually gets 307-normalized back to `/`.
- **APQ / persisted-query GraphQL**: raw `query{...}` returning `422` or `PERSISTED_QUERY_NOT_FOUND` means
  only hash + variables are accepted — query-text injection is impossible and variables are JSON-typed.
  Record that and stop; do not build an injection campaign against it.

## SPA catch-all: path probing is meaningless

An identical 200 HTML shell for `/login`, `/debug/bootstrap`, `/notice`, `/sdk/v2/vardata` is client
routing. Server-side data exists only behind the GraphQL/REST endpoints with the session cookie — test
those, never the paths. A route name found in a bundle is a hint about the API's shape, not a probeable
endpoint.

## Authenticated replay without another browser round

- **Harvest httpOnly session cookies over CDP**: connect a small websocket client to the page's
  `webSocketDebuggerUrl` (from `http://127.0.0.1:<port>/json/list`) and send `Storage.getCookies`.
  Print cookie **names + count only** — never values, never the assembled header.
- **In-page `fetch()` can hang indefinitely** if the target route long-polls or the renderer is busy; a
  CDP eval timeout is not evidence the endpoint is dead. Replay the harvested `Cookie` header
  out-of-band with a raw TLS request helper against the same host — status codes come back instantly and
  you get real headers (`www-authenticate`, `set-cookie`, `cache-control`) the page fetch hides.
- Keep one authenticated control call (a known-200 endpoint) in the same batch, so a 401 across the
  board is attributable to an expired session rather than to a finding.

## Honest verdict shape

When the fleet is static marketing + SPA + S3 buckets and every class returns delta 0 / escaped /
WAF-blocked, write it as a negative sweep **with the per-class test counts** (e.g. "1,008 redirect
probes across 12 hosts, 0 hits"). That is the artifact the user wants; "no bugs found" without counts is
indistinguishable from not testing.
