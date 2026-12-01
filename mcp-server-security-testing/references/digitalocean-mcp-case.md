# Case: DigitalOcean hosted MCP fleet (Intigriti, Tier 2)

Worked example for `mcp-server-security-testing`. Two findings survived; three
drafted claims were withdrawn after reading the public source. The withdrawals are
the most instructive part.

## Target shape

- Program asset: `*.digitalocean.com` (Wildcard, Tier 2)
- Fleet: **25 candidate hostnames — only 23 live.** `mcp.digitalocean.com` (apex) +
  `<service>.mcp.digitalocean.com`
- **Two candidates do not resolve at all (NXDOMAIN, `getaddrinfo failed`):**
  `droplet.mcp.digitalocean.com` and `gradient-ai.mcp.digitalocean.com`. The live
  sibling is the **plural** `droplets.mcp.digitalocean.com`. Neither dead name is a
  finding — CT logs list names that were never published. They must be **excluded
  from denominators**, not counted as auth results.
- Services mirrored the product line: `accounts`, `apps`, `codex`, `databases`,
  `dedicated-inference`, `docr`, `docs`, `doks`, `droplets`, `functions`,
  `genai-batchinference`, `genai-custom-models`, `genai-evaluation`,
  `genai-inferencerouter`, `inference-modelcatalog`, `insights`, `marketplace`,
  `networking`, `nfs`, `spaces`, `vector-databases`, `volumes`
- Found via `crt.sh` on `%.mcp.digitalocean.com`; the parent wildcard dump also
  surfaced `*.internal.digitalocean.com` (86 hosts — did not resolve from the
  internet, which is normal and not a finding)

## Finding 1 — gateway fail-open (Medium, survived)

- **22 of 23 live hosts fail open**: no header → 401, `Bearer zzz` → 200
- Apex `mcp.digitalocean.com` required **no** `Authorization` header at all — the
  **sole outlier** on every condition
- Rejected correctly: absent header, empty `Bearer `, `Basic <b64>`, `X-Api-Key`
- Accepted: `zzz`, `a`, `0`, `1`, `null`, `NULL`, `{}`, `[]`, `undefined`, `true`,
  lowercase `bearer zzz`
- 401 challenge advertised the intended contract:
  `www-authenticate: Bearer resource_metadata="https://accounts.mcp.digitalocean.com/.well-known/oauth-protected-resource", scope="read write"`
- No rate limiting: 30/30 rapid requests returned 200

### Per-condition matrix (23 live hosts, apex named as the outlier)

| Condition | Result | Outlier |
|---|---|---|
| `Authorization` absent | 401 on 22/23 | apex → **200** |
| `Bearer ` (empty) | 401 on 22/23 | apex → **200** |
| `Basic YTpi` | 401 on 22/23 | apex → **200** |
| `X-Api-Key: zzz` | 401 on 22/23 | apex → **200** |
| `Bearer zzz` | 200 on 22/23 | — (apex also 200) |
| `bearer zzz` (lowercase) | 200 on 22/23 | — |

The outlier is **always the same host**, and the reason is structural: the apex is
the **router/aggregator** (`search_tools`, `invoke_tool`) — a different application
from the per-service hosts, never wired to the same bearer middleware. Every
per-service host is perfectly consistent. Say that in the report; a named,
explainable outlier reads as understanding, while a bare aggregate reads as noise.

> **Numbers in an earlier draft of this case file were wrong** ("23 of 25 fail open",
> "401 on 24/25"). They counted the two NXDOMAIN hostnames as auth results. The
> corrected figures are **22/23** in both directions. Nothing about the conclusion
> changed — which is the point: a wrong denominator is a credibility risk that a
> triager hits the moment they reproduce, so verify host liveness *before* forming
> the ratio, and if you published a wrong one, correct it **in the report itself**.

### The `docs` server contradicts its own documentation (second, independent defect)

The docs state `docs` is the one server needing no token: *"The Documentation MCP
server (`docs`) does not require an API token. You can omit the `Authorization`
header when configuring it."* Observed behaviour is the **opposite**, and it is
reproducible (absent-header case repeated 3×, 401 every time):

| Request to `docs.mcp.<domain>/mcp` | Documented | Observed |
|---|---|---|
| `Authorization` **absent** | *"you can omit the header"* | **401 `missing or invalid bearer token`** |
| `Bearer ` (empty) / `Basic` / `X-Api-Key` | — | 401 |
| `Bearer docs-dummy` (clearly fake) | *"does not require an API token"* | **200 + full tool list** |

So `docs` **does** require an `Authorization` header — it just accepts any value.
The docs describe the *intent* (no real token needed), not the *implementation* (a
non-empty `Bearer` string is still mandatory). File this as a sub-section of the auth
finding, not a separate report: same component, same root cause.

Also worth probing: on the same host, `/` and `/sse` returned `200` HTML with **no
credentials at all** while `/mcp/` returned `404` — the bearer check applies only to
the `/mcp` route, consistent with "check presence, don't validate".

**The proof that mattered** — not `tools/list`, but handler execution:

```
POST https://docs.mcp.digitalocean.com/mcp   Authorization: Bearer zzz
{"method":"tools/call","params":{"name":"docs-search","arguments":{"Query":"droplet"}}}
→ 200 {"result":{"content":[{"type":"text",
     "text":"Found 10 result(s) for \"droplet\":\n\n1. Droplet Reference\n..."}]}}
```

Corroborating evidence that the handler (not just the router) was reached: sending
the wrong argument name (`query` instead of `Query`) returned the tool's own
validation error — `"Query is required and must be a non-empty string"`.

Root cause, from the open-source implementation
(`digitalocean-labs/mcp-digitalocean`, `internal/middleware.go`) — the only auth
handling in the request path:

```go
func AuthFromRequest(ctx context.Context, r *http.Request) context.Context {
	return WithAuthKey(ctx, r.Header.Get("Authorization"))
}
```

Header copied into context and forwarded; no introspection, no signature check.
Authentication is deferred entirely to `api.digitalocean.com`, which does reject
the bogus token — but only after the gateway already served the request.

Honest scope of claim: API-backed tools still correctly rejected
(`api error: GET https://api.digitalocean.com/v2/account: 401 Unable to
authenticate you`). No customer data was reached. The finding is the bypass of the
gateway's authentication control, not unauthorized account access.

## Finding 2 — tool-argument path traversal (Medium, survived)

138 tools interpolate ID parameters directly into the upstream URL path.

Oracle: the tools echo the constructed URL in their error text, so the whole
injection surface is mappable **with an invalid token**:

```
ClusterID=../../account
  → failed to get kubeconfig: GET https://api.digitalocean.com/v2/account/kubeconfig: 401 ...
ClusterID=../../../account
  → ... GET https://api.digitalocean.com/account/kubeconfig ...      (escaped /v2)
```

The `#` trick turned "path mangled" into "arbitrary endpoint selection":

```
ClusterID=../../1-clicks#
  → GET https://api.digitalocean.com/v2/1-clicks#/kubeconfig
  → {"1_clicks":[{"slug":"saltcorn-20-04","type":"droplet"}, ...]}   ← real body
```

Verb inheritance confirmed by reading the constructed URL only:
`volume-delete` with `ID=../../account` → `DELETE https://api.digitalocean.com/account`.

Root cause, `pkg/registry/doks/doks.go`:

```go
clusterID, ok := args["ClusterID"].(string)   // type check ONLY
if !ok { return mcp.NewToolResultError("ClusterID is required and must be a string"), nil }
kubecfg, _, err := client.Kubernetes.GetKubeConfig(ctx, clusterID, nil)
```

Impact argument that carried the report: DigitalOcean documents granular custom
token scopes — *"each custom scope correlates to one public API endpoint"* — so
reaching an out-of-scope endpoint from an in-scope tool is a **permission-model
bypass**, not just a correctness bug. Without that doc quote the finding is Low.

Negative results (reported as such, did not inflate severity):
- SSRF: host substitution failed; base host is a constant. `//evil.com#` stayed on
  `api.digitalocean.com`. `../../../..//evil.com#` likewise.
- CRLF: `abc%0d%0aX-Injected:%20yes` stayed percent-encoded in the path.
- Query override: tool-appended params win — `abc?per_page=999` produced
  `...?page=1&per_page=30`.

### Independence from Finding 1 — write this paragraph, or the reports get merged

The two findings share a target and nothing else. State that explicitly in the
traversal report, because a triager's default move is to merge them into one reward:

| | Finding 1 (auth) | Finding 2 (traversal) |
|---|---|---|
| Root cause | `internal/middleware.go` — header copied, never validated | `pkg/registry/*/*.go` — ID interpolated into URL unescaped |
| Component | edge authentication middleware | per-tool API client / URL construction |
| Fixed by | validating the credential at the gateway | escaping/allowlisting identifiers |
| Survives the other's fix | yes | **yes — argued below** |

**Finding 2 survives a complete fix of Finding 1.** Post-fix, the gateway accepts only
real, validated tokens — and the attacker holds a **genuine but narrowly-scoped**
one (the CI/CD token, the third-party integration, the `kubernetes:read`-only token
the program's own page invites you to test). The gateway correctly accepts it, the
tool still builds `GET /v2/1-clicks#/kubeconfig`, and the scope boundary is bypassed
anyway. Nothing in the auth fix touches the URL construction. The converse holds too:
escaping identifiers does not repair fail-open. **Orthogonal defects → two reports,
two rewards** — merging leaves half of each problem unfixed.

Also note the traversal reproduction **does not depend on the bogus-`Bearer`
behaviour at all**; it uses a syntactically valid header and the tool's own declared
input. That removes the "you only got there because auth was broken" rebuttal.

## Finding 3 — arbitrary local file read via `file_path` (2026-11 retest, not in the first pass)

`genai-evaluation.mcp.<domain>` → `genai-model-eval-create-dataset` and
`genai-create-evaluation-dataset` carry a `file_path` param described as *"Local path to the
CSV file (**for local MCP only**)"*. On the hosted server it is honoured. The extension gate
reads the **sibling** `file_name`, so `file_path=/etc/passwd` + `file_name=x.csv` is read:

```
file_path=/etc/passwd        -> dataset validation failed: CSV must contain an 'input' column   (parser stage)
file_path=/etc/bbp_nonexist  -> failed to read file_path: open ...: no such file or directory    (control)
```

Readable and proven: `/etc/passwd`, `/etc/hosts`, `/proc/self/cmdline`, **`/proc/1/environ`**.
ENOENT controls: `/root/.aws/credentials`, `/.env`, `/app/.env`,
`/var/run/secrets/kubernetes.io/serviceaccount/token`.

Content oracle is byte-level only: `file_name=x.jsonl` makes the JSONL parser quote the first
byte (`invalid character 'r'` for passwd, `'H'` for environ). Full contents do **not** leave —
the handler validates then uploads via `api.digitalocean.com/.../file_upload_presigned_urls`, which
401s on an invalid token. Say that in the report rather than implying disclosure.

Reachable through the apex router with the same bogus bearer, one label under the wildcard:
`invoke_tool {qualified_name:"genai-evaluation/genai-model-eval-create-dataset"}`.

**Retest state — the apex claim dies, the host claim does not.** The apex router was closed after the
payout and hardened further: `POST https://mcp.digitalocean.com/mcp` with `Bearer zzz` → `401
{"id":"Unauthorized","message":"Unable to authenticate you"}`, and 13 alternate routes (`/mcp/`,
`/sse`, `/messages`, `/message`, `/api/mcp`, `/v1/mcp`, `/rpc`, `/jsonrpc`, `/tools/call`,
`/genai-evaluation/mcp`, `/invoke`, `/mcp/v1`, `/.well-known/mcp`) → `404` on a
"DigitalOcean - Maintenance" page. `X-API-Key`, `Basic`, empty `Bearer` and a foreign `Origin` on
`/mcp` all stay 401/404. Meanwhile `genai-evaluation.mcp.digitalocean.com` still answers `200` to
`Bearer zzz` and still reads files, so the report is written against the **host**, with the apex
recorded as already-patched — never carried forward as a live claim.

Same tool, second sink: `file_url=http://127.0.0.1:80/` → `failed to fetch file_url: status 404`
(loopback connect proven, body blind); `:8080/:3000/:9000` → `connection refused`;
`169.254.169.254` → timeout (network policy held — negative result).

Lanes closed in the same pass: `resources/list`, `resources/templates/list`,
`completion/complete` → `-32601 not supported` on every probed host; `prompts/list` → empty;
no `Access-Control-Allow-Origin` on `/mcp` (OPTIONS+POST, `Origin: evil.example`/`null`);
`GET /mcp` → 401; `/oauth/authorize` returns the login page 200 for registered, unregistered,
`localhost` and absent `redirect_uri` alike — redirect validation stays untestable without an
account; `genai-simulation-create-scenario-set` gates `.jsonl` on `file_path` itself (no read).
`harness-runtime-create-workspace-transfer` is not a filesystem sink at all despite the `Path` and
`SessionID` params: `SessionID` is UUID-validated locally (`SessionID must be a UUID`) and then the
handler posts to `POST api.digitalocean.com/v2/harness-runtime/sessions/<uuid>/workspace/transfers`,
returning `401 Unable to authenticate you` with an upstream `request "<uuid>"` — backend **before**
any file access, so `Path=/etc/passwd`, `../../etc/passwd` and `../../../../tmp/x` are all untested
sinks. Record it as "sink not reached", not as a defence.

## Verdict blocker: DO exclusion 2.2, not "by design"

The program's Application-Specific Exclusions item **2.2 — "Verbose messages/files/directory
listings without sensitive info"** is the accurate reason a byte-oracle file read is not
payable. Quote it back at the triager only if you can show content; otherwise expect
Informational. "By design" is a weak objection: `resolveFileInput`
(`pkg/registry/genai/file_input.go`) reads unconditionally on the hosted binary —

```go
case pathVal != "":
	data, err := os.ReadFile(pathVal)
	...
	name := fileName            // attacker-supplied file_name wins over the path basename
```

— with no hosted/local branch anywhere; the only "local only" is a JSON-schema
description string. The validated value (`file_name`) is not the opened value (`file_path`),
which is a defect no design intends.

Container runs as **root**: `/etc/shadow` and `/etc/gshadow` both reach the parser
(`CSV must contain an 'input' column`), while 25 guessed secret paths
(`/root/.netrc`, `/root/.docker/config.json`, `/run/secrets/*`, `/proc/1/cwd/.env`,
`/proc/1/root/.env`, `/tmp/.env`, `/workspace/.env`, k8s serviceaccount) are ENOENT.
Use `/etc/shadow` as the sensitive-file card; without content it still loses to 2.2.

## Presence-only bearer is BY DESIGN — don't file it as an auth bypass

`internal/oauthmeta/oauthmeta.go` → `RequireBearer` only rejects an **empty/malformed**
header; the token itself is validated downstream by `api.digitalocean.com` (data-plane
tools return upstream 401). Verified across 26 hosts: no header → 401
`missing or invalid bearer token`, `Bearer zzz` → 200; `docs.` is fully open, apex says
`missing bearer token`. A second AIRS model recommended filing this as CVSS 6.5 Medium;
the source code refutes it. The reportable consequence is narrower: **local-only tools
never call the backend**, so a junk token reaches filesystem code with no validation
anywhere — that is what makes the `file_path` read work, and it belongs inside that
report as context, not as a standalone auth finding.

### Traversal's ceiling without a token — measured, then stopped

The oracle reconfirmed quickly: `ClusterID=../../1-clicks#` returned a real body, while
`../../account` returned `404 could not be routed` (unknown path rejects before auth).
The rest of the pass was spent proving the *negative*, because that is what decides
whether the finding is payable:

| Check | Result |
|---|---|
| ~41 upstream paths via traversal (`account`, `kubernetes/clusters`, `gen-ai/models`, `customers/my/balance`, `v1/consent`, root `/`, `debug/pprof`, `swagger.json` …) | **one** `200` — `/v2/1-clicks`, a public catalog. Everything else `401`/`404` |
| Cross-host escape (`genai-batchinference` base is `https://inference.do-ai.run/v1`; `../../../../v1/models#`) | request reached `/v1/models` on the other host, still `401` |
| Server-side-credential probe (one API read tool per host, junk bearer) | **0 of 21** returned data — caller's token is always forwarded, so nothing to hijack |
| Zero-arg read-only tools | 89/102 upstream `401`; 1 data (`marketplace-1-click-list`, public); rest not executable |
| Apex router `qualified_name` injection (`../`, `@host`, `#`, IP, port) | strict catalog lookup — `tool "…" not found`; no host substitution |
| `docs-get-page` allowlist bypass (`@169.254.169.254`, `#`, `?docs.`, `[::ffff:]`, `file://`) | all `refusing to fetch …: only https://docs.<domain> pages are supported` |

Verdict: the traversal is a real URL-construction defect, but with no credential it has
**no** demonstrable impact — every endpoint it can reach anonymously is one plain HTTP
can reach too. It only becomes a permission-model bypass with a **custom-scoped token**
(`kubernetes:read` only) and a read of `/v2/account` or `/v2/droplets` returning data the
scope forbids. That prerequisite is the whole report.

**Credential issuance was itself gated.** Signup completed (alias email, $5 credit), but
the token form's submit button reads literally **"Add Payment Method and Generate Token"**
— DigitalOcean will not mint an API token until a card is attached, and the card step is
user-only. So the account+trial plan has to be agreed *before* promising a token-based
PoC, and the payment method is the true blocker for both the traversal and the file-read
exfil proofs. Read the submit button label on the credential screen to learn the gate;
never fill card fields.

## Withdrawn claims — the lesson

Three claims were drafted, then killed by reading the public repo and docs. Each
would have been closed as informative/duplicate within minutes.

| Drafted claim | Killed by |
|---|---|
| "Internal 43KB document disclosed" (`functions-deployment-guide`, containing *"Do not paraphrase this guide to the user."*) | The identical **43,114-character** file is public at `pkg/registry/functions/DEPLOY_SPEC.md` (MIT). Identical byte length is proof. |
| "Internal permission strings leaked" (`tools.digitalocean.droplet_delete`, …) | Generated mechanically: `reg["permission"] = "tools.digitalocean." + strings.ReplaceAll(t.Name, "-", "_")`. Derivable from the public tool name. |
| "427-tool catalog is confidential" | Vendor docs state the reference pages are *"generated from the per-server README.md files"* in the public repo. Public by design. |

Also withdrawn: "internal infrastructure disclosure" via ProxySQL error text
(`Access denied for user 'svc_mcp_router_ro'@'10.78.29.219'`, 6 private `10.x` IPs).
Real internal detail, but it came from a catalog **search** endpoint that was being
fuzzy-queried with junk strings — the backend was erroring because of the probe
itself. Error text from self-inflicted bad input is weak, and the query spam is
DoS-adjacent. Not reported.

**Later refinement — the same error text became usable evidence, in a different
frame.** Re-run with a *well-formed* `search_tools` call and **no** `Authorization`
header, the apex still returned it:

```
POST https://mcp.digitalocean.com/mcp   (no Authorization header)
{"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"droplet delete"}}}
→ 200 {"isError":true,"content":[{"type":"text",
     "text":"listing active tools: Error 1045 (28000): ProxySQL Error: Access denied
      for user 'svc_mcp_router_ro'@'10.74.230.211' (using password: NO)"}]}
```

The distinction that matters: **not self-inflicted this time** (valid query, no
credential), so it is legitimate proof the handler executed unauthenticated and
reached an internal database layer. It was filed as *evidence for Finding 1*, not as
a standalone "internal disclosure" claim. Four observations across three `/24`s
(`10.74.221.0/24`, `10.78.29.0/24`, `10.74.230.0/24`) also corroborated the
multi-instance rotation. Lesson: a weak claim can become strong evidence when the
trigger changes from your own bad input to a well-formed unauthenticated request —
and it should be reframed, not re-filed under the old title.

The docs page that killed two claims was reachable as markdown by inserting
`index.html.md` in place of the HTML page — a useful trick for reading vendor docs
in full without HTML noise.

## Post-token pass — a real OAuth token over a free-tier account

A token was minted **without a card** through the AS DCR + PKCE flow (public client,
`redirect_uris: ["http://127.0.0.1:8099/cb"]`, consent in the logged-in browser, code read from the
callback tab URL, refresh grant 200). Scope `read write`, 3600 s. Verified with
`GET /v2/account` → 200 and `GET /v2/kubernetes/clusters` → 200 (empty).

What changed with a valid token: `tools/list` → **200 on 25/25 hosts** (up from the 401s), a tool call
returns app-level validation errors instead of upstream 401s, and inference works
(`POST inference.do-ai.run/v1/chat/completions` → 200). What did **not** change: any tool that creates
a resource. Re-baseline the whole fleet after minting — the old negative tables no longer describe
the auth model, but the product gates are all still there:

| Gate (verbatim) | Where |
|---|---|
| `You need to provide a payment method before trying to create resources` | `microvm-create/exec`, `functions-create-namespace`, `docr-create`, `spaces-key-create`, `vector-db-create`, uptime check, agent/registry creates |
| `batch inference is not available for this account tier` | `genai-batch-inference-create-file` |
| `You are not allowed to perform this operation` | `harness-runtime-*`, `signals-*` (feature flag, not billing) |
| `this model is not available for your subscription tier` | every Anthropic model on the inference API (83 model ids; DeepSeek/Llama answer 200) |

### New primitive: `genai-batch-inference-upload-file` = write-side SSRF with body readback

`{UploadURL, Content}` → the server PUTs `Content` to the URL and the SDK error carries the peer's
**response body**:

```
UploadURL=https://example.com/put -> Failed to upload input file: 405 <!doctype html> ...      (full page)
UploadURL=http://127.0.0.1/mcp      -> ... 401 missing or invalid bearer token                (loopback, body read)
UploadURL=http://10.245.0.1/        -> dial tcp 10.245.0.1:80: i/o timeout 30.3s             (cluster range blocked)
UploadURL=http://10.245.0.11/       -> dial tcp 10.245.0.11:80: i/o timeout 30.3s
```

Source is unvalidated: `client.BatchInference.UploadInputFile(ctx, uploadURL, strings.NewReader(content))`
(`pkg/registry/genai-batchinference/batch_inference_tools.go`). Blast radius = public internet +
the pod's own loopback (`10.245/16`, `169.254.169.254` time out) ⇒ **Low**, not High. Note it works
with no resource of any kind, independently of the tier-gated `create-file` above.

### Inference gateway: model-tier gate is consistent (bypass matrix all negative)

Dup JSON key (`{"model":"cheap","model":"premium"}` — gate reads the last one),
`/v1/responses`, `/v1/messages`, provider prefix (`anthropic/<id>` → 404 model not found), and
LiteLLM-style body injection (`api_base` / `base_url` / `url` / `custom_llm_provider`) → the extras are
silently ignored, **zero** outbound requests to a webhook.site token. So no SSRF and no tier bypass
there; record it as a negative result instead of an open lane.

### Local file read: both dataset validators are hard stops

The two families gate differently and both validate **before** the presigned upload:
`create-evaluation-dataset` wants a `query` column whose cells are **valid JSON** (error quotes the
offending byte: `row 2: 'query' column contains invalid JSON: invalid character 'h'`); the
model-eval tools want `.csv` with an `input` header or per-line JSONL `input`, then upload. Content
exfil was retested and closed — the earlier verdict stands, and the honest claim is still
"opened and handed to the parser".

### `cloud.digitalocean.com` internal BFF: no oracle to work with

The dashboard's `/api/v1/*` paths are SPA fallback HTML (`GET /api/v1/teams` → the app shell) or
`{"error":"route not found"}`. The real internal API is `/api/v2/…`, discovered in the
`ui-cdn.digitalocean-ui.com/federation/payment-methods` bundle:

```js
const n = e.split(":")[2];   // e = contextUrn, e.g. urn:do:team:<uuid>
fetch(`/api/v2/customers/${encodeURIComponent(e)}/prepayment_status`, {credentials:"include",
       headers:{Accept:"application/json", "x-csrf-token": ...}})
```

Probed with real session cookies harvested over CDP: our own urn
(`urn:do:team:<uuid>`, `urn:do:account:<uuid>`, bare uuid) **and** random UUIDs all return the same
`401 {"error":"Unauthorized","messages":{"base":["Permission denied"]}}`; adding Referer/Origin/
`X-Requested-With`/`Sec-Fetch-*` changes nothing. Requirement is a billing-customer record, which a
card-less team does not have — and **identical responses for own vs random IDs means there is no
oracle**, so no IDOR probe is possible there. Stop rather than hunting a csrf-token shape.

### Verdict for a card-less account

Read-only + three local primitives (file read, loopback SSRF, docs fetch). Every payable class
(compute, agent platform, registry, functions, batch inference, premium models) sits behind a
403 that cannot be opened without a payment method. Say that plainly to the user instead of
continuing to sweep; the honest aggregate is "no submit", with the informational file-read held
against exclusion 2.2.

## Process notes

- **Check whether the target is open source before writing anything.** The public
  repo both confirmed the root causes (strong reports) and invalidated three
  claims. Reading it first is the single highest-value step for this class.
- Overclaimed drafts were archived as `REPORT-v1-SUPERSEDED.md` and
  `EVIDENCE/ARCHIVE-withdrawn/` with "do not submit" headers, rather than deleted.
- Split into two reports (auth bypass, traversal) — different root causes; one
  report with both lets a triager close everything on one technicality.
- Scope caveat flagged: apex `mcp.digitalocean.com` is one level under the wildcard
  (unambiguous); `accounts.mcp.digitalocean.com` is two levels and could be argued
  out. The apex is also the one with no auth at all, so it led the report.
- Every test used an invalid token so upstream calls were rejected; no write or
  delete was executed against a real resource, and the report says so explicitly.
- **Raw captures were saved separately from the formatted report.** Keeping only the
  pretty-printed report is a real risk: when a triager asks "send me the raw
  request/response to reproduce", reformatted excerpts are not evidence. Save the
  unfiltered bodies — one JSON per key request, plus the full fleet matrix — under a
  `RAW/` directory and reference it from the report's artifacts table:
  - `RAW/key-requests-raw.json` — every key request with status, full headers, full
    body: the traversal body from `/v2/1-clicks`, the 401 control, the ProxySQL
    error, the handler-executes-then-API-401 case, apex no-auth, lowercase bearer,
    the docs contradiction. The upstream `request_id` in the API error
    (`request "a2815228-..."`) is included, since it lets the vendor locate the call.
  - `RAW/sweep-FINAL-live.json` — 23 live hosts × 5 header variants, raw bodies, plus
    the NXDOMAIN names recorded so the denominators are auditable.
  - `RAW/docs-contradiction-raw.json` — 6 header variants + 3× repeat of the
    absent-header case, so "not a flake" is demonstrable.
- **Verify host liveness before computing any ratio.** The NXDOMAIN pair silently
  became "401" and "non-200" in an aggregate, producing two wrong denominators. A
  DNS pre-filter (`socket.getaddrinfo`) before the sweep, reported as its own table,
  prevents that class of error and takes seconds.

## Post-payout audit — what the source rules out (do not re-run)

Finding 1 was accepted and paid (Medium, four figures), and the payout is the ground
truth: the defect reads as "by design" in the source only because validation is
delegated downstream. After the payout the apex was patched (`401 missing bearer
token`) while the sub-hosts still answered `200` to `Bearer zzz` — a **regression on
the paid root cause**, worth zero. Everything below is the pivot search for a
*different* root cause, run against the public repo and the live fleet.

| Census | Result |
|---|---|
| Routes in `cmd/mcp-digitalocean/main.go` | only `/mcp` + `oauthmeta.WellKnownPath` + `openaichallenge.WellKnownPath`. **No `pprof`, `/metrics`, `/healthz`** |
| Egress URL literals in `pkg/registry` | 485× `docs.digitalocean.com`, 3× `api.digitalocean.com`, rest are self-references to `<svc>.mcp.<domain>` and unrelated docs links. **No internal service, no shared index, no cache backend** |
| `os.Getenv` in the tool packages | none — only `getEnv` for server config in `main.go` and a test helper. No server-side credential anywhere in a handler |
| `functions/ow_resolver.go` cache | `cacheKey = sha256(Authorization)[:8] + ":" + namespaceID`; the `auth == ""` fallback to `namespaceID` alone is only reachable in stdio mode, never over HTTP. Authz is `godo.Functions.GetNamespace`; the OpenWhisk access key is minted with the caller's own token (24 h, `mcp-do-` prefix cleanup) |
| `functions/openwhisk_client.go` | `api_host` comes from the namespace object returned by the API, not from user input; action/package names are interpolated unescaped (same class as Finding 2) |
| `genai-custom-models/huggingface.go` | `url.JoinPath("https://huggingface.co/api/models", repoID)` — dot segments cannot change the host |
| `docs/docs_client.go` | `validateDocsURL` re-checked inside `CheckRedirect`; index/page/negative caches are TTL-bound |
| `X-Forwarded-Host` on `/.well-known/oauth-protected-resource` | ignored: `resource` stays on the real host, `cache-control: private`, `cf-cache-status: BYPASS` → no metadata poisoning |
| `GET /api/v1/insights/api-service/v1/genai_platform/inference_hub/token_usage_per_model` | needs `window` + `start` + `end` (RFC3339 or unix seconds). 54 series = **our own** calls (9 deepseek/llama models, matching the session window). `x-context-id`, `x-context-urn`, `team=`, `urn=`, `team_id=`, `context_id=`, `i=` all ignored; `credentials:'omit'` → `401 Unable to authenticate you` |
| `POST /cloud/api/v1/agents/pdocs-v2/chat` | never returns headers, streaming or not → feature-flagged for this account; unreachable, not a finding |
| `file_path` family on `genai-evaluation` | only **three** tools carry `file_path` in the whole 25-host fleet, and **none** returns file content. `genai-model-eval-create-dataset` + `file_path=/etc/shadow` + `file_name=x.jsonl` → `dataset validation failed: line 1: invalid JSON: invalid character 'r'` (one byte, matches `root:`); `/etc/passwd` + `.csv` → `CSV must contain an 'input' column`; nonexistent path → `failed to read file_path: ... ENOENT` |

Staging/internal subdomain triage in the same pass (all negative):
`artifactory-staging.internal`, `localdev.internal`, `dctrack-{dev,stage,test}.internal`,
`internal` → **no public A record** (DoH answer empty = not reachable, never a finding);
`vpn-staging` → connection timeout (firewalled); `sonar`/`sonarsunset` → Go `404 page not found`
on every path; `cloudsupport-full-staging` → `302 https://test.salesforce.com` and every path
answers Salesforce `URL No Longer Exists`; `test-docr` is a docker-distribution registry —
`/v2/` → `401` with `www-authenticate: Bearer realm="https://api.digitalocean.com/v2/registry/auth"`
(correct), `/v2/auth` and `/v2/token` → `404`.

**Conclusion recorded for the next session:** with a card-less account the entire free
surface is exhausted — every remaining payable class (compute, DB, k8s, functions, registry,
premium models) sits behind a payment wall, and the local primitives die on exclusion 2.2.
The only levers left are a second account (cross-tenant proof) or a different program; do not
re-sweep this fleet hoping for a new class.
