# Single-spa / import-map micro-frontend portal recon (Kaufland seller portal, 2026-10-11)

Worked case: Intigriti program "Kaufland Marketplace" (T1 `kaufland.de`, T2 `/api`, `/api/secure`,
`sellerapi.kaufland.com`, `sellerportal.kaufland.de`, `sms.kaufland.de`, T3 `*.cdn.kaufland.de`,
`*.cloud.kaufland.de`, `account.kaufland.com/.de`). Every unauthenticated surface turned out hardened;
the deliverable was the ruled-out table + the authenticated handoff. This file is the recipe.

## Fingerprint: is this an MFE / single-spa shell?

- Shell HTML returns the **identical byte count** for every path (here 24,532 B for `/`, `/robots.txt`,
  `/login`) → SPA catch-all, not a dead host.
- `<script id="app-shell-config" type="application/json">` + `<meta name="importmap-type" content="importmap-shim">`
  + `es-module-shims` / `import-map-overrides` from a CDN + a `registerSW.js` → single-spa + import-map
  micro-frontend shell (this stack is common in large enterprise portals).
- Assets live on a separate static bucket (`static.cdn.kaufland.de/<mfe-name>/dist/...`).

## Step 1 — read the SERVED shell, not the CDN copy

`static.cdn.kaufland.de/seller-portal-app-shell/dist/index.html` returned the template with
**`${CDN_ROOT}` / `${CDN_URL}` placeholders unresolved**; the same shell served from
`sellerportal.kaufland.de` had them substituted *and* carried the inline config. Always parse the
shell from the application host.

## Step 2 — mine the inline config (highest value per request)

```json
{"APP_VERSION":"b3e04fd9","CDN_ROOT":"https://static.cdn.kaufland.de","APP_ENV":"prod",
 "PUBLISHER_URL":"https://sellerportal.kaufland.de/micro-frontends/publisher/manifest.json",
 "MKTPLACE_BFF_BASE_URL":"https://sellerportal.kaufland.de/api/mktplace-portal/frontend/bff",
 "SHOP_BASE_URL":"https://www.kaufland.de",
 "OPTIMISELY_SDK_KEY":"8vk5fwTHKjb8g5oGTBA9B",
 "MKTPLACE_PUBSUB_BASE_URL":"https://nchan.cloud.kaufland.de/api/mktplace-portal/frontend/pubsub"}
```

This one blob hands you: the BFF API base, the pub/sub host (often a *different* in-scope wildcard),
the MFE manifest URL, and the shop base. `OPTIMIZELY_SDK_KEY` = public client SDK key (not a secret —
do not report).

## Step 3 — the publisher manifest is the MFE inventory

`GET $PUBLISHER_URL` → `{"importmap": {"@mf/sfp": "…/sfp-frontend/dist/assets/sfp-frontend-<hash>.mjs",
"@widget/sp-sidebar": …}}` — **68 modules** in this case, one per business area (inventory, seller-deals,
price-automation, seller-insights, pd-import-widgets, signups, shared components). Nothing is
authenticated: these are public CDN artifacts and the real map of the portal's feature set.

## Step 4 — harvest the API inventory from the MFE bundles (public CDN)

1. Download the entry `.mjs` per MFE.
2. Grep for `path: "/..."`, `` `/${...}` `` template literals, and `"/v1/..."`-style literals — gives both
   SPA routes and API paths (`/v1/product-data/contact-form/{prefill,submit,instant-reply}`,
   `mktplace-portal/frontend/bff/{graphql,start-auth}`, `/v3/graphql`, `/v1/persona/{list,token}`).
3. Lazy chunks are imported by **hashed sibling names** (`marketplaceRestApiService-CTaQgfzq.mjs`,
   `dist-B9mQNR4l.mjs`). Resolve them by looping candidate base dirs — each MFE has its own
   `<mfe>/dist/assets/`; the first `200` wins:
   ```bash
   for b in pd-import-widgets/dist/assets sfp-frontend/dist/assets inventory/dist/assets …; do
     code=$(curl -sS -A "$UA" -H "$HDR" -o "$c" -w '%{http_code}' "https://static.cdn.kaufland.de/$b/$c")
     [ "$code" = 200 ] && break; rm -f "$c"; sleep 0.25
   done
   ```
4. The service layer often splits into `<name>-<hash>.mjs` + `dist-<hash>.mjs`; the endpoints you want
   may sit in the second file.

## Step 5 — probe the BFF unauthenticated and read the gate shape

Two distinct error envelopes told the whole story (NestJS BFF behind a session cookie + CSRF):

| Probe | Response | Meaning |
|---|---|---|
| `GET $BFF/token`, `/csrf`, `/v1/persona/list`, `/v1/persona/token`, `/graphql`, `/v1/product-data/contact-form/prefill` | `401 {"error":"USER_AUTHENTICATION_ERROR","statusCode":401,"message":"No cookie present in request.","path":…}` | session gate working on reads |
| `POST $BFF/v3/graphql {query}` and `POST …/contact-form/submit {}` **without** cookie | `500 {"statusCode":500,"message":"invalid csrf token"}` | CSRF is evaluated *before* auth on write routes |
| `GET $BFF/csrf-token` | `200 {"token":"4c5be9cc…"}` **with no XSRF cookie set** | anonymous token is unusable; replaying it still yields `500 invalid csrf token` |
| `GET $BFF/reset-session` | `200 OK` | intentionally public |

Verdict: correct posture. Do **not** file "unauthenticated GraphQL" / "missing CSRF" — the 500 is the
CSRF control rejecting you, and the writes are unreachable without a session.

## Step 6 — oauth2-proxy host: test `rd=`, expect the hardcoded callback

`GET sellerportal.kaufland.de/api/…/bff/start-auth` → `302` to
`seller-portal-auth-app.cloud.kaufland.de/oauth2/start?rd=https%3A%2F%2Fsellerportal.kaufland.de`.
That host is a **new in-scope name discovered from a redirect** (matched `*.cloud.kaufland.de`).

```bash
for rd in 'https://evil.example.com/' '//evil.example.com/' '/../../evil'; do
  curl -sS -A "$UA" -H "$HDR" -i "https://seller-portal-auth-app.cloud.kaufland.de/oauth2/start?rd=$rd" | grep -i '^location'
done
```
All three returned the same PKCE `302` to `account.kaufland.com/authz-srv/authz?…&redirect_uri=https%3A%2F%2F<self>%2Foauth2%2Fcallback&state=…` → **`rd` ignored, redirect_uri hardcoded ⇒ no open redirect**.
Also useful: this leaks the Relying Party's `client_id`, scopes, and that IAM lives on
`account.kaufland.com` (`/authz-srv/authz`) — check that IAM host's class against the program's
known-issues list before testing it (here: *all redirect issues on account.kaufland.com are OOS*).

## Step 7 — wildcard DNS ruins resolution as a liveness test

`*.cloud.kaufland.de` has a wildcard record: `grafana.`, `vault.`, `minio.`, `backup.` — everything
"resolved" to the same Cloudflare IPs. Vault/Jenkins/Grafana candidates looked alive until compared by
body:

- most → `404` with a **0-byte** body (wildcard default, host does not exist)
- `api.cloud.kaufland.de` → `403` **4,551 B** Cloudflare "Attention Required!" (real vhost)
- `nchan.cloud.kaufland.de` → `404` 0 B on every path tried (pub/sub base exists in config, channels unknown)

Rule: on a wildcard-DNS zone, *only* a distinct HTTP status/body/title proves a vhost. Never write
"host is live" from DNS, and never write "the wildcard proves these apps exist".

## Step 8 — RoE-mandated headers can collide with the WAF, and that is a handoff

The program demanded `User-Agent: X-Intigriti (<username>)` + `X-Intigriti: <username>` on every
request (max 5 req/s). The Tier-1 webshop answered **403 "Verifizierung erforderlich"** (Cloudflare bot
challenge) to that UA *and* to a browser UA — confirmed global by fetching the same URL through
`r.jina.ai` (which reported "Just a moment…"). A mandated non-browser UA is often what trips the bot
gate, so the highest-tier asset can be untestable by curl alone.

That is a **handoff, not a dead end**: the program FAQ allowed self-registration on the webshop using the
researcher's platform alias (`<username>@intigriti.me`). Ask the user for one authenticated request copied
from DevTools (Copy as cURL — includes the session cookie *and* `cf_clearance`), then run the
authenticated battery against the API with that header set. Never ask for cookies from a personal
account; only the dedicated test account.

## Verdict table produced (0 findings, all classes ruled out)

| Surface | Evidence | Verdict |
|---|---|---|
| `sellerapi.kaufland.com/v2/*` | uniform `401 {"type":"/problems/missing-or-invalid-request-header","message":"shop-timestamp header is missing."}`; `/health` 200 `ok`; docs public | HMAC header gate (`Shop-Client-Key/Signature/Timestamp`) working; needs seller creds |
| `sellerportal` BFF | 401 no-cookie on reads, 500 invalid-csrf on writes, `/csrf-token` unusable anon | session + CSRF enforced |
| `sms.kaufland.de` | all app paths from bundle (`/wrm/items`, `/inventories/…`, `/suppliers/…`, `/deliveries/update-delivery-note-number`) → `302` to IAM; `/oauth/check` without state → `403 Invalid state parameter passed in callback URL.`; `/actuator*` 404 | OAuth2 + state validation working |
| `*.cdn.kaufland.de` | `GET /` and `?list-type=2` → `403 <Code>AccessDenied</Code>` | S3 listing closed (correct) |
| `account.kaufland.de` | NXDOMAIN (also `datascience.cloud.kaufland.de`) | dead in-scope asset = park, not a finding |
| `seller-portal-auth-app.cloud.kaufland.de` | `rd=` ignored | no open redirect |

## Harness pitfalls hit here (MSYS/Git-Bash)

- **`bash script.sh > dir/run.log` fails if `dir` does not exist yet** — `raw/run.log: No such file or
  directory` and exit=1 before a single request. `mkdir -p dir` in the tool call, not only inside the script.
- **`while read -r h < file` carries the CRLF `\r`** when the file was written on Windows → the URL becomes
  `https://host\r/` and every curl reports `__META__000|0|`. Fix: `tr -d '\r' < hosts.txt > clean.txt`
  before looping, and sanity-check the first `__META__` line.
- Keep the safe capture shape: `curl -sS -A "$UA" -H "$HDR" -i -w '\n__META__%{http_code}|%{size_download}|%{content_type}|%{redirect_url}' "$u" > "raw/$n.txt"`
  and read the body with `awk 'BEGIN{p=0} /^\r?$/{p=1;next} p' file`. Never pipe the script into `head`.
