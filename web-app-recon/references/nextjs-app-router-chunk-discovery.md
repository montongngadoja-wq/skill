# Next.js (App Router) chunk discovery — full recipe

Observed: 2026-10-07 on logiq.logitech.io (Next.js app-router, `X-Powered-By: Next.js`, nginx front).
Result: ~750 KB of framework chunks from `/`, then **44 additional app chunks (~4.5 MB)** — the whole
authenticated service surface — from a single extra page fetch plus the webpack runtime map.

## The problem
For Next.js App Router, `/_next/static/<buildId>/_buildManifest.js` and
`/_next/static/chunks/app-build-manifest.json` **often 404**, and **the buildId is NOT in the root
HTML** (that is a Pages-Router artifact). So the usual "read the manifest" path is dead. Three
workable substitutes, in order:

## 1. Route-shell chunk harvesting (highest yield)
The root HTML only lists chunks for the `/` route (framework + landing page). Every other route
ships its own `app/<route>/page-<hash>.js` + a pile of shared numeric chunks.

**Key insight:** on client-side-auth apps (next-auth `useSession`, Amplify `Auth`, any
`status === "unauthenticated"` redirect), an authenticated route returns **HTTP 200 with the full
HTML shell + the complete `<script src>` list** even to an anonymous visitor — the auth gate runs in
JS, after the shell has already been served. So the chunk map is exposed without an account.

```bash
# 1) root, to learn the framework chunks
curl -s https://target/ | grep -oE '/_next/static/chunks/[A-Za-z0-9_.\-]+\.js' | sort -u
# 2) guess the app routes from the config/routing chunks, then fetch each as a plain GET
for p in home dashboard account settings admin; do
  curl -s -o "html_$p" "https://target/$p"
  grep -oE '/_next/static/(chunks|css)/[A-Za-z0-9_.\-/@()]+\.(js|css)' "html_$p" | sort -u
done
```
Route names to try first: `/home`, `/dashboard`, `/account`, `/settings`, `/admin`, `/login`, plus any
string you already saw in the root chunks (e.g. `/bedrock/oauth/cli-txs`). Note the
`app/(group)/route/page-<hash>.js` path form — **route groups `(...)` appear literally in the URL
path** and must be kept verbatim.

A 404 on a guessed route is information too (route is feature-flag gated, not absence of the app).

## 2. Enumerate dynamic chunks from the webpack runtime
The webpack chunk (small, e.g. `webpack-<hash>.js`, a few KB) contains the chunk-name map used by
`r.e(id)` lazy loading. It looks like:

```js
r.u=e=>"static/chunks/"+(({1465:"f5cf3357",2042:"reactPlayerTwitch",...})[e]||e)+
      "."+({1465:"be3ede2e56816238",2517:"ecd7542e46bba98f",...})[e]+".js"
```

Parse both objects and build `/_next/static/chunks/<name-or-id>.<hash>.js` for every entry. This
recovers lazy chunks that never appear in any HTML (media players, editors, viewers). Variables to
mine alongside it: `r.e(2517)` call sites in other chunks tell you which ids are actually reachable;
`r.p="/_next/"` gives the asset prefix.

Caveat: some ids in the map are only present in certain builds → expect a few 404s. That is fine.

## 3. Multi-environment config chunk (the inventory jackpot)
Next apps that switch backend hosts per environment frequently ship **all environments at once** in a
single chunk, gated by a build-time constant. Real shape:

```js
let n={APP_ENV:"development",AWS:{region:"us-east-1"},
  logiAIService:{apiBase:"https://dev-logiq-service.np.logitech.io"},
  CATALOG:{apiBase:"https://dev-logiq-catalog.np.logitech.io"},
  mcpGateway:{apiBase:"https://dev-logiq-mcp-gw.np.logitech.io"},
  gdrive:{connectorId:"7d51a2c3-8165-3e0b-9d4b-c6d1e1a82370"},skillsEnabled:!0},
  s="production";
s&&((0,r.$Z)(n,{dev2:{...},sandbox:{...},beta:{...},
  production:{logiAIService:{apiBase:"https://logiq-service.logitech.io"},...},
  local:{logiAIService:{apiBase:"http://localhost:8000"},WIS:{...},mcpGateway:{...}}}[s]),n.APP_ENV=s);
```

Grep for `apiBase`, `APP_ENV`, `endpoint`, `baseUrl`, `region:` inside the numeric chunks. One chunk
can hand you every `dev/dev2/beta/sandbox/staging/preprod/prod` host and the internal
`*.np.<corp>.io` / `*.vc.<corp>.io` naming scheme. Treat the hostnames as **inventory, not a finding**
(see `hardcoded-credential-triage.md`).

## Mining the numeric chunks for the request layer
The api-client modules are the ones with `fetch(`/`axios.create(`/`this.http.` + a Bearer/`LIDS`/custom
header. Grab the auth contract in one pass:
- scheme + header name + where the token comes from (`session.extra.accessToken`,
  `localStorage.getItem("token")`, Amplify `currentSession().idToken.jwtToken`)
- custom app headers (`API-TOKEN`, `x-amz-acl`, `x-logi-*`) — these reveal undocumented gateways
- every path segment, including template builds: `a+"/v1/users/"+t+"/prompt-style"` →
  `/v1/users/{userId}/prompt-style`.

## Pitfalls specific to Next.js app-router mining
- Do **not** conclude "only 3 endpoints" from the root HTML — that is the landing route. Fetch the
  app routes (step 1) before judging surface size.
- `__NEXT_DATA__` is Pages-Router; app-router streams RSC payloads instead. Absence of
  `__NEXT_DATA__` does not mean the bundle has no config.
- Chunk filenames collide across directories when you flatten them into one output dir — keep hashes in
  the filename (they are already there) or download into per-route dirs.
- Prefer `X-Powered-By: Next.js` + `/_next/static/chunks/main-app-*.js` as the app-router fingerprint
  (app-router always ships `main-app-*` and `webpack-*`, rarely `_buildManifest.js`).
- Route probing is **not** static mining: a GET to `/api/...` is an API hit you must disclose in your
  RoE note. Only probe HTML route paths (`/home`, `/login`), never `/api/*`.
