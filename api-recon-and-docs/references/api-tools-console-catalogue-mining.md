# Unauthenticated API catalogue mining + auth-gate mapping

Recipe for an **API-only** bounty target (the in-scope asset is the API host itself):
map the whole private API before you hold a key, and read the authz model off a
status-code sweep instead of guessing.

---

## 1. The vendor's own console leaks the endpoint catalogue

API programs almost always expose a human console/tool page on the same host as the
API (`GET /` returns HTML, not the API's JSON envelope). That page is a front-end for
the *internal* API, so it usually loads a config JSON that defines every endpoint,
verb, required param and default.

**Find it:** list every `<script>` tag on `/` — including inline ones — and look for a
`src` that is a *data/config* path rather than `.js`:

```html
<script type="text/javascript" src="/data/json/path">
```

That file typically starts with a namespace assignment, not pure JSON:

```js
var CCC = CCC || {}; CCC.API = CCC.API || {}; CCC.API.FIELDS = { "AssetManagement": {...} }
```

**Parse it:** slice at the namespace marker, take the first `{`, strip trailing commas,
`json.loads`:

```python
i = t.index("CCC.API.FIELDS")
body = re.sub(r",(\s*[}\]])$", r"\1", t[t.index("{", i):].rstrip().rstrip(";"))
# per-subcategory: Info.HttpVerb, Simple (URL), Info.Parameters[] = {name, type, required, defaultVal}
```

Flatten to a table `category \t name \t verb \t url \t param_count` and write it to disk;
re-derive everything else from that file instead of re-parsing 900 KB of JS.

**Pitfall that costs a full sweep:** the catalogue's URL field is an **absolute URL**
(`https://api.example.com/asset/v1/top/list`). Concatenating it onto a base URL yields
`https://api.example.comhttps://api.example.com/...` and every request dies with
`getaddrinfo failed` — 121 identical failures that look like a stripped/output problem.
Normalise (`u.split("//")[-1]` → keep path) and **fire one request and print its status
before looping**.

## 2. Read the catalogue before probing anything

The shape of the catalogue is the finding map:

- Write verbs on admin nouns (`asset/v1/add`, `symbol/update`, `comment/update`,
  `assign/update`) = back-office functionality; the program's "unauthorized access to
  administrative/back-end functionality" clause is exactly this list.
- Read verbs carrying an identity param (`user_id`, `client_id`, `created_by`,
  `contact/list`, `user/fees/*`, `overview/users`) = BOLA/IDOR candidates once you have
  any valid key.
- Infra-flavoured reads (`proxy-swarm/*-config`, `index-discovery/*-host-metadata`,
  `exchange-discovery/*hosts`) = internal topology; leaking it is real but low.
- A catalogue reachable unauthenticated is **endpoint inventory, not data** — usually
  P5/informational. Do not lead a report with it; use it to aim.

## 3. Auth-gate sweep (unauthenticated)

Sweep every GET in the catalogue with no key, no body, and record status + length +
first ~120 bytes. Exclude anything mutating first — filter the path for
`add|update|delete|remove|migrate|generate|create|approve|reject|increase|set_|/new`.

### Status semantics — this is the authz model, not noise

| Status | Meaning | What to do next |
|---|---|---|
| **401** `valid auth key or api key required` | Auth is checked **before** parameter validation | Gate is in front of the handler. Move on; do not fuzz paths |
| **400** `X is a required param` | Params validated **before** auth | Endpoint is intended-public or uses its own capability token; fill params and re-probe |
| **403** `Not authorized` | Per-endpoint ACL *after* param validation | Endpoint exists with its own credential (`view_key`, invite token)
| **404** `Path does not exist` | Strict route table | No `//`, `./`, `%2f`, trailing-slash or case tricks — stop trying them |
| **405** `Method not allowed` | Verb enforced | — |
| **200** | Public by design | Read it, judge impact |

A uniform 401 across a whole host is a **pass**, not a bug: report the surface as
auth-gated and pivot to the key ladder.

### Bypass probe set (cheap, run once)

`path/`, `//path`, `/./path`, `%2f`-encoded, UPPERCASE path, `X-Original-URL`,
`X-Rewrite-URL`, `POST`/`OPTIONS` on a GET route, `?auth_key=1`, `Cookie: auth_key=1`,
`Authorization: Bearer 1`. On a well-built gateway all of them give 404/401 — that is
the negative result that justifies the next step instead of more guessing.

## 4. The money is the key ladder, so name it early

An API program that requires a key (usually a **free** key from the vendor's main site,
signed up with the platform alias email) has one decisive question:

> Does a *normal customer* key reach the *back-office* endpoints in the catalogue?

Yes on a read = vertical privilege escalation / internal data exposure (P2–P3).
Yes on a write = P1. No (401/403 with a valid low-tier key) = working as designed, and
the remaining surface is the documented-data API: BOLA on IDs, tenant boundaries, param
injection, quota/authz differences between tiers.

Say this out loud to the user as the next step instead of declaring the target dead:
they sign up, they send **the key only** — never a password, never a session cookie.
