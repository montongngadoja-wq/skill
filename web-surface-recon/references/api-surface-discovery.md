# API & Schema Surface Discovery (unauthenticated)

High-yield, low-request techniques for finding an app's real API surface and schema
without an account. Every item here is a *discovery* step — always finish by judging
whether the exposed thing is a finding or correct-by-design (see SKILL.md verdict rules).

---

## 1. Micro-frontend `import-map.json` (biggest single win)

A module-federation host (`dcmfe.<domain>`, `mfe.<domain>`, `shell.<domain>`) usually
serves its import map publicly. It lists **every** micro-frontend module and the exact
hashed bundle URL for each:

```bash
curl -s "https://dcmfe.<domain>/import-map.json" | python3 -m json.tool
# {"imports":{"mfe-app-group-hub":"/assets/mfe-app-group-hub.<hash>.js", ...}}
```

Why it matters: each module name is a feature (`group-hub`, `certification`, `grading`,
`portfolios`, `workspace-publication`, `ai-tutor`, `sandbox`). Download them all and grep
— the bundles carry the **internal host map** (`urls:{...}`), API base URLs, feature-flag
keys, and path literals. In one real case this single file turned ~25 known hosts into
40+ and surfaced a Strapi CMS host and a campaign-service host.

Download + extract in one pass:

```python
import json, subprocess, os
UA = "Mozilla/5.0"
d = json.load(open("import_map.json"))["imports"]
os.makedirs("js/mfe", exist_ok=True)
for name, url in d.items():
    full = url if url.startswith("http") else "https://dcmfe.<domain>" + url
    subprocess.run(["curl", "-s", "-m", "60", "-A", UA,
                    "-o", f"js/mfe/{name.replace('/', '_')}.js", full])
```

Then grep the `urls:{...}` config blocks for the authoritative host list:

```bash
grep -oh -E 'https://[a-z0-9.-]+\.<domain>' js/mfe/*.js | sort -u
grep -oh -E '\{environment:[^}]*urls:\{[^}]*\}' js/mfe/*.js | head
```

**Verdict:** an exposed import map is not itself a finding. It is recon. Its value is the
bundles it unlocks.

---

## 2. API-spec leakage (Swagger / OpenAPI / Strapi)

Probe these on every API host and on any CMS/admin host — cheap, and often wide open even
when the API behind them is auth-gated:

```
/docs        /docs-json     /docs-json/      /openapi.json
/swagger.json  /swagger-ui.html  /api-docs   /v3/api-docs
/documentation  /documentation/openapi.json   (Strapi)
/graphql        /graphiql
```

Strapi specifically: `/documentation` renders Swagger UI and
`/documentation/openapi.json` returns the **full spec** (often MBs) listing every content
type and 150+ endpoints. Real case: `cms.<domain>/documentation/openapi.json` → 5.16 MB,
172 endpoints, all content-type names disclosed.

**Verdict:** a spec listing endpoints that all return `401 {"message":"Unauthorized"}` is
**Info/Low** — the spec leak is the only exposure. Do not report "API endpoints
discovered" when every one denies you. Confirm by testing a handful of the spec'd paths;
if they are uniformly 401/403, note the spec leak and move on.

---

## 3. GraphQL schema enumeration when introspection is disabled

Introspection is usually off. Two fallbacks still leak the schema.

**(a) Field suggestions in validation errors.** Send a query selecting a bogus field; the
error names the type and, for near-misses, suggests real fields:

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"query":"{ me { __typename } }"}' https://<host>/graphql
# {"errors":[{"message":"Cannot query field \"me\" on type \"Query\".
#             Did you mean \"me\" ...?"}]}
```

Workflow:
1. Probe common root fields (`me`, `user`, `users`, `viewer`, `courses`, `tests`,
   `leaderboards`, `node`). `Cannot query field X on type Query` tells you which do NOT
   exist; a field that yields a *different* error (auth) exists — keep going.
2. For each existing field, enumerate its return type by selecting subfields; the error
   `Cannot query field "Y" on type "T"` leaks the type name `T`.
3. Enumerate `T`'s fields the same way, one candidate at a time.

**Pitfall:** after several bad guesses the server may swap suggestions for
`[Suggestion hidden]?` — a suggestion limiter. Blind guesses still work; just don't rely
on suggestions any more.

**(b) Unauthenticated resolvers.** Some root fields resolve without auth by design
(`courses` catalog); some return 401 (`me`). Test each with no credentials and read the
*failure type*:
- `401` / `"Forbidden resource"` → auth-guarded, correct.
- `200 {data:{field:null}}` or `{data:{field:[]}}` → resolver ran, no auth required. This
  is where you look for IDOR / over-exposure. An **empty list for a guessed slug is not
  proof of anything** — you need a *valid* identifier to test with. Guessing 15 slugs and
  getting `[]` for all of them is a dead end, not a finding.

**Verdict:** schema disclosure alone is Info. An unauthenticated resolver returning
*another user's* data is the finding.

---

## 4. `/health` sweep (cheap, tells you the stack)

Sweep `/health` on every discovered host. Node/Fastify services commonly return:

```json
{"duration":0.02,"status":"ok","integrations":{
  "postgres":{"alive":true,"required":true},
  "redis":{"alive":true,"required":false}}}
```

That names the DB/cache/queue (`dynamodb`, `sidekiq-redis`, `queueRedis`,
`credentialsApi`, `skill-assessment-db`) — useful for fingerprinting and for spotting a
`"status":"degraded"` service. Also try `/healthz`, `/-/healthy`, `/actuator/health`.

**Verdict:** internal integration names + liveness = **Info/Low**, near-universally OOS on
mature programs. Record, don't report.

---

## 5. Bundle-served scripts (DOM sinks)

Some features ship as a `<script src="https://<host>/api/v1/<widget>?locale=...">` that a
public page injects. Worth reading, because their output executes in page context. Check
for:
- Params read from the **script's own src**
  (`new URL(document.currentScript.src).searchParams.get("x")`) — a candidate open
  redirect / injection *if* the value reaches a sink.
- DOM sinks: `innerHTML`, `insertAdjacentHTML`, `document.write`, `eval`,
  `createContextualFragment`.

**Verify the param is actually used before claiming anything.** In one real case a
`?target=` param was read into a variable that was then never referenced — dead code, not
a vulnerability. Grep the variable's other occurrences; if there is exactly one, it is
dead. Also diff the response across param values: byte-identical output for every value
means the server ignores it.

---

## 6. Correlation: bundle path ↔ host

Bundle greps produce hundreds of path literals with no host attached. When a bundle file
contains exactly one API host, every API-looking path in it almost certainly belongs to
that host — a cheap, good-enough correlation:

```python
import re, os, collections
host_paths = collections.defaultdict(collections.Counter)
PATHRE = re.compile(r'["\'`](/[a-zA-Z0-9_\-/{}\.\$:]{2,80})["\'`]')
HOSTRE = re.compile(r'https?://([a-z0-9\-\.]+\.<domain>)')
for f in os.listdir("js/mfe"):
    t = open("js/mfe/"+f, encoding="utf-8", errors="ignore").read()
    hosts = [h for h in set(HOSTRE.findall(t))
             if any(k in h for k in ("api", "service", "hub", "lms", "cms"))]
    for h in hosts:
        for p in PATHRE.findall(t):
            if p.startswith(("/api", "/v1", "/v2", "/user", "/graphql", "/health")):
                host_paths[h][p] += 1
for h in sorted(host_paths):
    print(h, host_paths[h].most_common(15))
```

Then probe the top paths per host. Paths that appear in several unrelated bundles
(`/api/translations/courses`, `/api/sendsinglelogin`) are the shared/legacy ones — often
the only unauthenticated surface, and usually low value.
