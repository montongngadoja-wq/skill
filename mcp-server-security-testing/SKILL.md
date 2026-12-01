---
name: mcp-server-security-testing
description: "Test hosted MCP fleets: auth fail-open, traversal, SSRF, file read."
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [security, bug-bounty, mcp, api, auth-bypass, path-traversal, ai-infrastructure]
    related_skills: [authorized-bug-bounty, web-app-recon, web-recon-pitfalls, web-app-api-extraction]
---

# Hosted MCP Server Security Testing

## When to Use

Use when a target org runs hosted MCP (Model Context Protocol) servers — usually a
fleet at `<service>.mcp.<domain>` plus an apex router at `mcp.<domain>`. Typical
trigger: subdomain enumeration surfaces many `*.mcp.*` hosts. Also use when asked to
test an AI/agent infrastructure surface, an MCP gateway, or a "tool catalog" API.

MCP fleets are a strong target class because they are new (2025+), shipped fast,
and sit in front of a real cloud API. They are also **frequently a dead end** — read
§8 (False-positive gates) BEFORE writing anything up.

## 1. Recon — find the fleet

CT logs are the best source; MCP hosts are TLS-terminated and get logged:

```bash
# crt.sh JSON (retry on 502 — it rate-limits hard)
curl -s "https://crt.sh/?q=%25.mcp.<domain>&output=json"
# Also pull the parent wildcard to catch the apex and siblings:
curl -s "https://crt.sh/?q=%25.<domain>&output=json"
```

Naming to grep for in the full parent dump: `.mcp.`, plus service names
(`accounts`, `apps`, `databases`, `doks`, `droplets`, `functions`, `spaces`,
`networking`, `insights`, `marketplace`, `docs`, `volumes`, `genai-*`, ...).
The service list usually mirrors the vendor's product line, so a vendor docs page
often predicts the hostnames.

Then: resolve + probe each host. Many hosts in CT logs are internal-only and will
not resolve from the internet — that is normal, not a finding.

## 2. Map the auth model first

Every MCP host publishes its auth contract. Fetch these before probing:

```bash
curl -s https://<service>.mcp.<domain>/.well-known/oauth-protected-resource
curl -s https://<service>.mcp.<domain>/.well-known/oauth-authorization-server
curl -s https://<service>.mcp.<domain>/.well-known/openid-configuration
```

And read the 401 challenge:

```bash
curl -si -X POST https://<service>.mcp.<domain>/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}'
# look for: www-authenticate: Bearer resource_metadata="...", scope="read write"
```

The `resource_metadata` URL tells you the RFC 9728 resource + its authorization
server. That is the documented, intended auth path — note it for the report so you
can contrast intended vs actual.

### Probe the documented exemption too — docs often contradict the implementation

If the vendor docs name a server that needs **no** token ("the docs server does not
require an API token; you can omit the `Authorization` header"), test exactly that
claim on that host. Twice now the observed behaviour was the **reverse** of the
documented one: omitting the header returned `401 missing or invalid bearer token`,
while an obviously fake value (`Bearer docs-dummy`) returned `200` and the full tool
list. The server really did require an `Authorization` header — it just accepted any
value. The docs described the *intent* (no real token needed), not the
*implementation* (a non-empty `Bearer` string is still mandatory).

Repeat the absent-header case 3× before writing it up, so "not a flake" is
demonstrable. File it as a **sub-section of the auth finding** (same component, same
root cause) rather than a separate report. It strengthens the main finding: the edge
neither validates credentials nor honours its own documented exception.

While you are there, probe the other routes on the same host (`/`, `/sse`, `/mcp/`).
Finding `200` HTML with no credentials on `/` and `/sse` but `404` on `/mcp/` tells
you the bearer check is scoped to one route only — consistent with "check presence,
don't validate".

### Probe the OAuth layer too — DCR acceptance is NOT the finding

Hosts that publish `oauth-protected-resource` usually also expose **dynamic client
registration** (RFC 7591). A registration endpoint that returns 200/201 for an
**arbitrary `redirect_uri`** — `https://attacker.example`, `http://localhost`, or none
at all — looks alarming and is usually **not** a finding: DCR is *designed* to accept
registrations. The real gate is the **authorization** endpoint, so test that before
writing anything.

Register a client, then drive `/authorize` through a matrix:

| Probe | Expected if correct |
|---|---|
| registered `redirect_uri` | 30x / consent page |
| unregistered `redirect_uri` | **403/400** |
| `http://localhost` (unless allowlisted) | rejection |
| no `redirect_uri` | rejection |
| garbage `client_id` | rejection |

All negatives rejected = redirect_uri validation is correct = **no finding**. Record it
as a negative result (§7) — it is evidence, not a failure.

**Order-of-validation gotcha.** `/authorize` may validate `state` (or another
parameter) **before** it ever looks at `redirect_uri`. A naive probe then returns a
`state` error and you never reach the code you meant to test — and you may wrongly
conclude redirect_uri is validated *or* unvalidated from an unrelated rejection.
Supply a syntactically valid `state` to clear the first gate, then vary
`redirect_uri` with everything else held constant. Only then is the result about
`redirect_uri`.

Note also that the MCP path is **not always `/mcp`**: at least one major vendor serves
its MCP endpoint at **`/`** (root) and returns 404 on `/mcp`. Probe `/`, `/sse`, and
`/mcp` and treat a 404 on one as "wrong path", not "not an MCP server".

### 2b. A one-tool unauthenticated catalog is usually the bootstrap, not the catalog

Some servers advertise `capabilities.tools.listChanged: true` and answer an unauthenticated
`tools/list` with **exactly one** tool whose job is to mint a credential — e.g.
`get_instant_api_key`: *"Create a free API key without signup or a wallet"*, backed by a plain
REST `POST /api/v2/auth/keys`. Read that tool before drawing any conclusion:

- It is **not** evidence the catalog was stripped, nor that auth is missing. The real catalog
  appears only once the key is presented (`X-API-KEY` / `Authorization: Bearer` — the
  `initialize` instructions and `Access-Control-Allow-Headers` name which).
- It **is** the answer to "does this program need an account?": a bootstrap key means the whole
  authenticated surface is reachable with no signup, so the program grades Q8 TINGGI rather than
  RENDAH.
- Mint once, then re-run `tools/list` with the key and diff. The delta is the authorization map:
  which tools exist only for a key holder, which of those act on the caller's account, and where
  the account-boundary bugs live.

Minting is IP-rate-limited and the refusal arrives **inside a 200** as `isError: true` with
`429 Too Many Requests (retry after 2086s)` in the text. Read the body, not the status.

The counter is a **sliding window, not a fixed deadline**: it ticks down while you leave the
endpoint alone and **re-arms to a full window on every attempt**. Observed on one host:
`retry after 1685s`, then after a few probes in between, `retry after 4286s` — a ~70-minute lock
produced entirely by checking too often. So a "check every few minutes" loop can hold the
credential offline for hours while looking like patience.

Rule: mint **once**, read `retry after`, do the arithmetic against the wall clock, then make
exactly **one** attempt at or after that instant. Anything earlier is not a measurement, it is a
reset. Note the documented REST alternative, and spend the wait on the anonymous surface (§2c).
Wait in **one cell** (~280 s) at a time: a code cell that runs past ~300 s is killed and takes the
kernel's loaded state with it, so two chained sleeps inside one call lose the harness you built.

### 2c. Map the authenticated catalog BEFORE you hold the credential

A gated server still leaks its tool names: dispatch knows them and the auth check sits at the
handler. `tools/call` a guessed name with no key and read the error.

| Response | Meaning |
|---|---|
| `401` / `isError` "requires an API key for application access" | **the handler exists** |
| `-32601` / "Unknown tool" | no such tool — the name is free |

Seed the guesses from the widget/resource names, the vendor docs, and the product CLI/SDK
subcommands (`search_collections`, `get_token_balances`, `create_listing`, …). The 401-vs-unknown
split then confirms which exist, and it establishes that the gate is **per-dispatch, not
per-catalog** — the distinction that decides whether a missing key is a real control or only a
hidden list. That map is what you diff against the post-mint `tools/list`.

Rows worth running once and recording either way on any Streamable-HTTP MCP host:

- **Session lifecycle.** `Mcp-Session-Id` absent → `400 ... header is required`; a fabricated id,
  or one containing `../admin`, → `404 Session not found`; an issued id is 64 random hex chars (not
  a sequenceable UUID). Proper per-connection state ⇒ calls cannot be replayed across sessions.
- **JSON-RPC batch.** A top-level array mixing `initialize` and `tools/call` → the same 401 per
  element. Some gateways only authorise the first element; this one did not.
- **Protocol downgrade.** `Mcp-Protocol-Version: 2024-11-05` → the same 401. Version negotiation
  is not an auth bypass.
- **Resource URIs.** `resources/read` with `ui://…/../../etc/passwd`, `file:///etc/passwd`,
  `http://169.254.169.254/…` → normalized or `-32602 Resource … not found`. No fetch, no traversal
  — a negative result to keep. (A body containing `../` may also draw a WAF `403` HTML page; that
  is the edge answering, not the server.)
- **`resources/list` is unauthenticated and worth reading.** `ui://widget/...` entries return
  hundreds of KB of React per widget with no key, revealing the data contract and endpoint
  literals. Count `innerHTML`/`dangerouslySetInnerHTML` hits, then **attribute every one**: a
  bundled React/DOM library accounts for all of them, and only an app-level sink matters.
- **`GET /mcp` and `/sse` hold the connection open** sending nothing. A read timeout there is the
  SSE transport working, not a fault — never `await` it inside a harness with a per-call timeout.

The host's `.well-known/oauth-protected-resource` may name a **different** resource host
(`"resource": "https://api.<brand>"`) and enumerate per-action scopes
(`urn:zitadel:iam:org:project:role:write:orders`, `…:read:wallets`). That scope list is the
map to aim the hunt at, and it is also a Q9 warning: the host owning the data often appears
nowhere in the program's target table, so the finding must be reachable through the listed host.

## 3. The core test — fail-open matrix

For EVERY host, compare **no header** vs **a meaningless bearer value**:

| Probe | Expected if correct | Finding if |
|---|---|---|
| no `Authorization` | 401 | **200** → missing auth entirely |
| `Authorization: Bearer zzz` | 401 | **200** → fail-open |
| `Authorization: Basic <b64>` | 401 | **200** → wrong-scheme accepted |
| `X-Api-Key: zzz` | 401 | **200** → wrong-scheme accepted |

Run the whole fleet in one pass and emit a matrix. See
`scripts/mcp-fleet-probe.py` for a runnable version.

### Verify each host is LIVE before you compute any ratio

CT logs contain names that were never published. Before the sweep, DNS-resolve every
candidate and **split the fleet into live and dead**, reporting the dead ones as
their own small table (`NXDOMAIN` / `getaddrinfo failed`) — they are not auth
results and must not sit in the denominator:

```python
import socket
try: socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)   # live
except Exception as e: dead[host] = f"{type(e).__name__}: {e}"
```

This matters more than it looks. In the DigitalOcean case two NXDOMAIN names
(`droplet.mcp...` — the live sibling is the **plural** `droplets.mcp...` — and
`gradient-ai.mcp...`) were silently counted as `401` and as `non-200`, producing
**two wrong denominators** (`24/25`, `23/25`) that shipped in a draft. The correct
figures were `22/23`. A triager hits that on the first reproduction attempt, so:

- Filter by liveness first, then form the ratio.
- **Name the outliers explicitly, per condition** — never report only an aggregate.
  "401 on 22/23; the outlier is always `mcp.<domain>` (apex), because it is the
  router/aggregator app and was never wired to the same middleware" reads as
  understanding. "24/25 reject" reads as noise, and invites the triager to go looking
  for the missing one.
- If a wrong ratio did ship, **correct it inside the report**, in a short visible
  note. Self-correction is read as rigour; an unexplained discrepancy is read as
  sloppiness.

**Probe the wrong schemes too — the apex is often a different defect than the
fleet.** Two distinct bugs hide in this matrix, and conflating them weakens the
report:

- *Sibling hosts fail open*: they reject absent/empty/`Basic`/`X-Api-Key` but accept
  any non-empty `Bearer` → a format-or-presence check with no validation.
- *Apex has no auth check at all*: it returns 200 for **every** variant, including
  absent, `Basic`, and `X-Api-Key`, which the siblings reject. That is not
  "fail-open", it is "no authentication on this route" — a stronger, simpler claim.
  Verify by running the full scheme matrix against the apex, not just no-header.

A router/apex whose auth behaviour differs from its own siblings is worth stating
explicitly in the report; it usually means the apex route was never wired to the
middleware.

Accepted-vs-rejected value matrix (test a few, report the pattern):

- **Rejected (correct):** absent header, `Bearer ` (empty), `Basic <b64>`, `X-Api-Key`
- **Often wrongly accepted:** `zzz`, `a`, `0`, `1`, `null`, `NULL`, `{}`, `[]`,
  `undefined`, `true`, lowercase scheme `bearer zzz`

A gateway that accepts a *constant* string is checking **presence + format only**.

## 4. CRITICAL: separate "metadata served" from "tool executed"

This is the single biggest overclaim trap in this class.

`initialize` / `tools/list` / `prompts/list` returning 200 proves only that the
gateway's front door opened. **It does not prove the authentication control is
bypassed in a meaningful way** — those methods may legitimately be unauthenticated
in the MCP spec, and the catalog may be public by design.

To claim a real bypass you must show **a tool handler executing**:

1. Call a tool with the bogus token and a **deliberately invalid argument**.
2. If the tool's OWN validation fires (e.g. `"Query is required and must be a
   non-empty string"`), the handler was reached — the gateway let it through.
3. Then call it correctly and check whether **real data** comes back.
4. Contrast: same call with no header → 401.

Only step 3 + step 4 together make it a finding. Report which tools execute and
which still fail, and be explicit that API-backed tools may still correctly reject
(e.g. `api error: ... 401 Unable to authenticate you`). That honesty is what keeps
the report from being closed as invalid.

## 5. Enumerate the tool catalog — bounded

`tools/list` on each host gives names, descriptions, and full `inputSchema`. The
schema is what you need for §6 (find every string ID parameter).

**Do not spam fuzzy queries at catalog search tools** (`search_tools`, etc.). Send
a handful of meaningful queries; if the backend errors, stop. Repeated junk
requests look like a DoS attempt and can burn the report's credibility.

## 6. Tool-argument injection (path traversal)

Many MCP tools build their upstream API URL by interpolating a caller-supplied ID
straight into the path. In the open-source implementations this is visible as a
type-assert-then-pass pattern:

```go
clusterID, ok := args["ClusterID"].(string)   // type check ONLY
if !ok { return error("must be a string") }
client.Kubernetes.GetKubeConfig(ctx, clusterID, nil)   // straight into the URL path
```

Find candidates: parse the catalog and select tools with a **string-typed**
`ID` / `Name` / `UUID` / `Key` / `*Id` parameter. Test each with `../` sequences.

### The oracle: error text echoes the constructed URL

Many tools return the upstream URL in their error message:

```
failed to get kubeconfig: GET https://api.<domain>/v2/account/kubeconfig: 401 ...
```

This gives you the constructed URL **without needing a valid token** — you can map
the whole injection surface read-only. Use it to enumerate, then confirm on one or
two with a real response body.

### The `#` trick — neutralise the tool's own path suffix

A tool that appends a fixed suffix (`.../<id>/kubeconfig`) normally defeats
traversal, because your `../` lands mid-path and the suffix remains. Append a
fragment:

```
ClusterID = "../../1-clicks#"
   →  GET https://api.<domain>/v2/1-clicks#/kubeconfig
```

HTTP clients strip the fragment before sending, so the suffix is discarded and the
request hits the endpoint you chose. **This is the difference between "path gets
mangled" (low value) and "arbitrary endpoint selection" (real finding).** Confirm
by getting a genuine response body back from the unrelated endpoint.

Escalation checks, in order:
- **Depth:** `../` × N escapes the API version prefix (`/v2/` → `/`).
- **Verb:** the HTTP method is inherited from the tool, so a read tool can produce
  `DELETE` / `POST` upstream.
- **SSRF:** try host substitution (`//evil.com#`, `https://evil.com#`, `@evil.com#`).
  Usually **fails** — the base host is a constant. Report the negative result.
- **CRLF:** try `%0d%0a` in the ID. Usually stays percent-encoded — negative result.

### Before you invest in traversal: settle the credential question in one pass

An endpoint-selection bug pays only if it changes **what a credential can do**. Three
cheap measurements decide that, and all three are doable with a junk token:

1. **A public endpoint does not count.** Anything that answers `200` to a junk bearer
   is equally reachable with plain HTTP, so traversal added nothing. Sweep ~40 candidate
   upstream paths through the oracle (`<id>="../../<path>#"`) and bucket by status. If
   the only `200` is a public catalog (`1-clicks`, `regions`, marketplace listing), the
   traversal has **no** unauthenticated impact — write that down and stop drafting.
2. **Does the gateway hold its own credential?** This is the only shape that gives
   impact without a token: a host whose tool round-trips with a **server-side** token
   would let traversal reach arbitrary endpoints as the server. Test fleet-wide — one
   read tool per host that hits the vendor API, called with a junk `Bearer`, classified
   by response: `200 + JSON` = server-side credential (critical), `upstream 401` =
   caller's token forwarded (nothing to steal). ~20 hosts, ~30 s.
3. **Any route unauthenticated by gap, not by design?** Call every zero-argument
   read-only tool (`inputSchema.required == []` **and** `readOnlyHint`) with the junk
   bearer. In one 25-host fleet 89 of 102 returned an upstream `401` and exactly one
   returned data (the public marketplace catalog) — auth was uniformly enforced, so the
   traversal had no token-free path at all.

All three negative ⇒ the finding **requires a valid narrowly-scoped token of your own**
to be demonstrable. Put that in the impact line ("escalation within one's own token
scope") instead of implying anonymous access, and plan account creation as part of the
engagement up front — credential issuance itself can be gated, and when it is, the OAuth
AS is usually the way around it (§6e).

## 6b. The other two tool-layer primitives: `file_path` and `file_url`

Traversal (§6) is only one of three injection shapes in a tool catalog. Sweep all three — different
root causes, so each survives a fix of the others:

| Param shape | Names to grep in the catalog | Primitive |
|---|---|---|
| interpolated resource ID | `ID`, `Name`, `UUID`, `*Id` (string-typed) | path traversal / endpoint selection |
| local filesystem path | `file_path`, `filepath`, `path`, `local_path`, `dataset_file_path` | **arbitrary local file read** |
| server-side fetch | `file_url`, `Url`, `URL`, `UploadURL`, `image_url`, `dataset_file_url` | **SSRF** |

Build the candidate list mechanically: walk every tool's `inputSchema.properties` and bucket each
param by name **and** description. The description is the tell.

- *"Local path to the CSV file (for local MCP only)"* → the vendor believes this runs only on a
  client-side MCP server. On a **hosted** server that belief is wrong, and the param becomes a
  file-read primitive. Highest-yield line in a whole catalog.
- *"HTTP(S) URL the server can fetch the CSV from"* → an explicit server-side fetch. No allowlist is
  promised, so test whether one actually exists.

### `file_path` on a hosted server — prove the read with a differential oracle

You do not need the contents to prove the read. Send the same call twice — a path that certainly
exists, a path that certainly does not — and compare the **error stage**:

| Path | Response | Meaning |
|---|---|---|
| `/etc/hostname` | `dataset validation failed: CSV must contain a 'query' column` | file **read**, failed at the parser |
| `/etc/passwd`, `/proc/self/environ` | same parser error | file **read** |
| `/etc/bbp_does_not_exist` | `failed to read file_path: open ...: no such file or directory` | **control** — ENOENT |

The two responses come from *different layers* — one from the filesystem, one from the parser. That
gap is the proof. State it that way ("the handler opened the file and handed it to the parser")
instead of claiming you read the contents.

**Siblings in one family gate differently.** In one fleet five tools accepted a `file_path`, but only
one lacked an extension check; the other four answered `file must have .csv or .jsonl extension`
before touching the filesystem. Test and report per-tool, never per-family — a check in one implies
nothing about the rest.

**The extension gate may be reading a DIFFERENT parameter than the one you sent.** This is the
highest-cost mistake in this section, so read it before concluding a sink is closed:

```
{"file_path": "/etc/passwd"}                        -> "file must have .csv extension"   # looks closed
{"file_path": "/etc/passwd", "file_name": "x.csv"}  -> "CSV must contain a 'query' column"  # file READ
```

The gate consumed `file_name`, not `file_path`. The path was never validated at all. A whole family of
"arbitrary local file read is dead here" conclusions is wrong for exactly this reason, so:

1. Dump the tool's full `inputSchema.properties` and **vary every sibling independently** before
   declaring a sink closed. `file_name`, `file_type`, `format`, `extension`, `dataset_paradigm` are
   all plausible gate inputs.
2. When an error names a property, work out **which argument that check actually read**. The natural
   assumption — that it inspected the path you supplied — is the one that burns you.
3. Always pair a positive and a negative control on the same code path: real path + correct sibling →
   content-derived error; nonexistent path + same sibling → `ENOENT`. Only the pair separates
   "read happened" from "string validation happened".
4. Treat "provide exactly one of `file_path`, `file_content`, `file_url`" as a **masking** condition.
   Filling one branch hides the others; sweep one parameter per request.

Full write-up and the harness-audit corollary: `references/parameter-sibling-traps.md`.

### Escalating the read to a disclosure — and where the chain stops

An existence oracle is real but weak. To escalate, find a handler that **echoes file-derived bytes**
in an error. Calibrate the echo first with the inline content param (no fetch needed) — CSV/JSON
parsers that quote the offending byte are ideal: `invalid character 'h' looking for beginning of
value`, `parse error on line 1, column 2: bare " in non-quoted-field`. If an echo exists, point
`file_path` at the target and let the parser quote it.

**Where it dead-ends:** a handler that reads the file, validates it, then uploads to the vendor's own
API is not an exfil path. With no valid token the upload returns `401` and nothing leaves. Report the
read and say plainly that content exfil was blocked at that hop — never imply disclosure you did not
get.

### Mapping the container when the only primitive is a read

With `file_path` open you have no directory listing, so build the map from files that always exist:

- **`/proc/1/root/<path>`** reaches the same rootfs by a second route — PID 1 shares the mount
  namespace, so `/proc/1/root/etc/passwd` reads exactly when `/etc/passwd` does. Use the pair as a
  corroborating path, and worth noting in the report as proof the traversal is not string-filtered.
- **Read one root-owned file to establish the reader's privilege.** `/root/.bashrc`, `/etc/shadow`
  and `/etc/gshadow` reaching the parser (rather than `ENOENT`/`permission denied`) proves the
  handler runs as root — a one-line impact upgrade that costs one request. Pair it with the guessed
  secret paths that came back `ENOENT` so the difference between "reads anything" and "nothing
  sensitive was present" stays visible.
- Always-readable layout files: `/proc/self/maps` (library + binary paths), `/proc/self/mountinfo`
  (mounts, host paths), `/proc/self/cmdline` (entrypoint), `/proc/1/cmdline`, `/etc/os-release`
  (distro, and its quote makes a nice `parse error on line 1, column N` content oracle).
- **Do not build a finding on guessed deployment paths.** `/app/config.yaml`, `/app/.env`,
  `/opt/mcp/server.env`, `/home/mcp/.bashrc`, `/config/.env`, `/workdir/.env` all returned `ENOENT` on
  a minimal image. A guessed-path `ENOENT` is a negative result, not evidence the read is narrow —
  enumerate, do not guess, and if the logins cannot be located say so instead of implying there are
  none.

### An upstream 401 or a schema error BEFORE the read is not a negative result

Multi-purpose tools validate their `required` properties and call the vendor API **before** they touch
any file, so a failure there leaves the sink completely untested:

```
run-workflow (no candidate/judge model) -> missing properties: ["candidate_model_name" "judge_model_name"]
run-workflow (+ those filled)           -> failed to list models ... GET api.<domain>/v2/gen-ai/models: 401
                                           ^ never reached dataset_file_path
```

Ordering to assume: **schema validation → upstream auth/catalog call → file read → parse → upload.**
Report such a tool as "sink not reached", never "sink closed", and keep it out of the negative-results
table where it would read as a tested defence.

**The same family may name the parameter differently.** Here the workflow tools took
`dataset_file_path` and accept exactly one of `dataset_file_path` / `dataset_file_content` /
`dataset_file_url`, while the dataset tools took `file_path`. A rejected or ignored name says nothing
about its siblings — dump `inputSchema.properties` per tool and sweep every alias before concluding
anything about the family.

### `file_url` — grade SSRF evidence honestly

Four distinguishable outcomes, ascending in proof. Bucket every probe into one:

| Observed error | What it proves | Value |
|---|---|---|
| `status 404` / `status 500` | **TCP connect succeeded**, peer answered | strongest — a real request landed |
| `dial tcp <ip>:<port>: i/o timeout` | route attempted, silently dropped | network policy blocks that range |
| `dial tcp: lookup <host> on <resolver>: no such host` | **DNS attempted**; resolver IP leaks | infra disclosure, not reach |
| `must use http or https` | scheme allowlist held | negative result |

`http://127.0.0.1:<port>/` answering `status 404` is the cleanest loopback proof — the server
connected to itself. A short loopback port sweep maps listeners (one fleet: only `80` open, rest
`connection refused`); keep it small.

**Never claim SSRF on a DNS failure.** `no such host` means the lookup died and nothing was reached.
Report it as a negative result carrying an infrastructure leak (the resolver address is genuinely new
information) and put it in the appendix, not the headline.

**Redirects are usually followed** and worth one test: a public redirector
(`https://httpbin.org/redirect-to?url=<target>`) reaching an internal target proves the fetcher does
not re-validate after a redirect. If the internal target stays blocked, the *network policy* is the
control, not the fetcher — say so.

**Blind SSRF is pre-excluded on most programs** — entries like *"Blind SSRF without proven business
impact"* turn a connect-only proof into an auto-reject. Lead with whichever primitive the program's
own rules invite, and cite the rule.

### `UploadURL` / write-side fetch — check whether the body comes back

A param named `UploadURL`, `UploadUrl`, `PresignedURL` or `Destination` means the server performs a
**PUT (or POST) with a body you supply**. It is a separate bug from `file_url`: read-side fetch
proves reachability, write-side fetch also lets you *plant* content on any host the server can reach.

Grade it exactly like a read SSRF, by what the error string carries:

```
UploadURL=http://127.0.0.1/      -> Failed to upload input file: Put "http://127.0.0.1/": <status + body>
UploadURL=https://example.com/x  -> Failed to upload input file: 405 <!doctype html> ... (full page)
UploadURL=http://10.245.0.1/     -> dial tcp 10.245.0.1:80: i/o timeout 30s
```

A vendor client that formats `status + body` into the error (godo, many SDKs) hands you **body-returning
SSRF**, which is the strongest form. Loopback answering `401`/`404` with its own body proves the
server connected to itself and read the reply. Cluster/RFC1918/link-local timeouts are the network
policy holding — report them as a bounded blast radius, never as "internal access".

Discipline that keeps this from becoming a complaint about your own testing:

- **Root path only on internal targets** (`http://<ip>/`), never a path that could create or mutate
  state. A 404/405 from the peer is evidence enough.
- Keep the loopback port sweep small (≤8 ports); refused vs answered separates listeners cheaply.
- **Test the upload tool standalone.** The sibling tool that mints the presigned URL is often
  tier- or payment-gated (`403 ... account tier`) while the upload tool itself accepts any URL and
  needs no resource at all — the gate on one does not close the other.
- Confirm the absence of validation in the source before writing: a plain
  `client.<Svc>.Upload(ctx, uploadURL, strings.NewReader(content))` with no scheme/host check is
  the root cause sentence you need.
- If the egress boundary is public-internet-only plus the pod's own loopback, the finding is **Low**.
  Say so; filing a bounded SSRF as High is the fastest way to lose the triager.

### Before submitting: re-execute every row of the draft

A draft is not evidence. Claims copied forward from an earlier session (paths you "already read",
controls you "already ran", a host that "still fails open") are unverified assertions, and the target
changes between sessions — in one retest the apex had gone from `200 no header` to `401 Unable to
authenticate you` and 13 alternate routes (`/sse`, `/messages`, `/api/mcp`, `/v1/mcp`, `/rpc`,
`/jsonrpc`, `/tools/call`, `/invoke`, `/mcp/v1`, `/.well-known/mcp`) all answered `404`, killing the
headline claim of a four-day-old draft.

Rule: every number, status and quoted error in the report must map to an output file produced **in the
session that submits it**. Re-run the whole claim set as one script that prints one line per claim
(`label, status, body-prefix`), save it next to the report, and point the artifacts table at it. Two
things fall out for free: dead claims get deleted instead of shipped, and the reproduction steps in the
report are literally the commands you just ran.

When a fix lands mid-engagement, check whether it closed **one deployment or the class**: an apex
router can be locked down while the per-service hosts still execute with a junk bearer. That is not a
duplicate (§6c) when the defect you reported lives on a different host — retarget the asset, delete the
dead apex sentences, and say plainly in the report which path was already patched.

## 6c. Retesting a paid report: a partial fix is a duplicate, not a new finding

When the vendor ships a fix for a report you were already paid for, retest the **whole fleet**, not
just the host you filed. Fixes in this class are frequently **presence-only**:

```
before:  no header -> 200  |  Bearer zzz -> 200
after:   no header -> 401  |  Bearer zzz -> 200     <- token still unvalidated
```

That reads like a bypass and is not one. The root cause — "the gateway never validates the
credential" — is unchanged; only the missing-header case got patched. Filing it earns a duplicate.

Decision rule: **does the new behaviour have a different root cause, in a different component, that
survives a complete fix of the original?** If the defect *moved*, it is new. If the same code path
merely got narrower, it is a duplicate. Record the full matrix either way — it proves you retested
rather than resubmitted.

Hosts that appeared **after** the fix are worth probing: a patch applied to the 22 known hosts may
never have reached the two that launched since. Same presence-only behaviour on a new host is still
the same defect — apply the duplicate rule, don't relabel it.

### The fleet-wide retest is cheap and it decides the engagement

One anonymous `initialize` per host, bucketed by **status and exact error string**, is the whole
measurement — no token, no session, ~20 requests for a 21-host fleet:

```
POST https://<service>.mcp.<domain>/mcp
{"jsonrpc":"2.0","id":1,"method":"initialize",
 "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"r","version":"1"}}}
```

Two outcomes, two completely different messages:

- **Mixed** — some `200`, some `401`: the gap is per-host, hunt the outliers (that was the paid
  finding shape).
- **Uniform** — every gated host answers the *same* `401 missing or invalid bearer token`, and only
  the documented-public host (`docs`) answers `200`: the class is **fixed fleet-wide**. Report it as
  `N/M hosts reject anonymous initialize with identical error; 1/M public by design`, and stop
  hunting this root cause — the next hit is a duplicate even on a host you never touched, because
  the defect is the same middleware.

Run it *before* re-reading an old draft and *after* any vendor "we fixed it" message. It also closes
the anonymous lane honestly: a uniformly closed fleet is the sentence a verdict needs, and it saves
the operator from paying for an account the target no longer accepts.

Count tools only after a token. A uniform 401 sweep is not a "0 tools found" result for the
catalog — the catalog lives past the gate, and §2c is how you still map its names.

## 6d. Duplicate assessment — gather every artifact before answering

"Is my finding a duplicate of X?" is the highest-stakes question in this class, because a wrong
"no" burns a submission slot and a wrong "yes" abandons real work. Both errors come from the same
root cause: **judging on the report title instead of the artifact set.**

A peer's *submitted* report and a peer's *working files* are different objects. In one session the
submitted report was a single `verify_link` SSRF (console, HEAD-only), and the "not a duplicate"
verdict was returned on that basis — while a **separate zip of the same researcher's hunting notes**
contained an unsent finding hitting the *identical* tool, parameter, host, auth model and internal
resolver. The first verdict was confidently wrong because the second artifact had never been opened.

Protocol:

1. **Ask for / open every artifact from that author**, not just the one on the dashboard. Dashboards
   show submitted items only; zips, gists and working directories hold the drafts. A `Submission
   limit reached` banner means the visible list is incomplete by definition.
2. **Extract the comparison tuple** for each side and diff it mechanically — title is worthless,
   these fields are not:

   | Field | Why it decides |
   |---|---|
   | tool / endpoint name | different tool on the same host is usually a different root cause |
   | parameter name | same tool, different param = possibly the same handler |
   | HTTP method | GET vs PUT changes capability, not root cause |
   | host / codebase | different service = usually survives a fix of the other |
   | auth requirement | `PR:N` vs `PR:L` is a real difference |
   | readback | blind vs body-returning is the strongest differentiator |
   | submission timestamp | earlier one wins a true duplicate |

3. **Identical tuple on ≥4 fields = duplicate**, regardless of how the write-ups are framed. Same
   tool + same param + same host + same auth is one root cause, one reward, first submitter paid.
4. **Search the class before the target.** If the defect is a known published class ("MCP server
   accepts any non-empty bearer", "hosted MCP executes local-only params"), the triager has seen it and
   a write-up that leads with the class reads as a duplicate. Lead with the **specific primitive** —
   the sibling-parameter gate, the local-only param honoured on a hosted deployment, the parser echo —
   and cite the general class only as context.
5. **Verify the peer's claims against the live target before accepting or dismissing them.** Their
   payload may contain the bypass you are missing (see §6b) — and their claimed limitation may be
   wrong in your favour. Reproduce their key call yourself; do not reason from their prose.
6. **Never ask a model to judge duplication without both artifact sets in the prompt.** A validator
   given one side will answer "NOT DUPLICATE" from absence of evidence and sound certain doing it.
   Paste the comparison tuple for both sides; treat the verdict as an opinion to be checked against
   the table, not a finding.
7. **Read validator output adversarially.** In this session the model both invented facts not present
   in the report ("the researcher didn't try GET — lazy") and asserted the opposite of a verified
   behaviour ("`UploadURL` requires a presigned URL"), which would have *destroyed* the user's own
   report if quoted. Cite only claims you independently reproduced.

If the peer is genuinely ahead on the same root cause, say so plainly and pivot to hosts/tools they
never touched — do not relabel their finding to make it look distinct.

## 6e. When token issuance is gated: mint one through the vendor's OAuth AS

Self-service signup is often open while **API-token creation is gated** — payment method,
phone verification, manual review. Treat that as a *credential-path* problem, not a dead end:
the same vendor runs an OAuth authorization server for its MCP/API integrations, and a browser
session that is already logged in can consent to it. That yields a real bearer without the
gated step.

1. **Settle that the gate is server-side before trying payload shapes.** POST the product's
own token endpoint from inside the logged-in page (`fetch('/api/v1/tokens', {method:'POST',
   credentials:'include'})`). `403 {"id":"Forbidden"}` for JSON, urlencoded and
   `token[name]=…` body shapes alike means the backend enforces it — stop probing shapes and
   go find another credential path. A UI label alone is weaker evidence than this 403.
2. **Read the AS metadata.** `GET https://<as>/.well-known/oauth-authorization-server` gives
   `authorization_endpoint`, `token_endpoint`, `registration_endpoint` and
   `code_challenge_methods_supported`. The MCP host's own `.well-known` may 404 — the AS lives
   on the main product domain, not on `*.mcp.<domain>`.
3. **Register a public client (RFC 7591 DCR)**: `token_endpoint_auth_method: "none"`,
   `grant_types: [authorization_code, refresh_token]`, `redirect_uris: ["http://127.0.0.1:<port>/cb"]`.
   A `429` here is rate limiting, not refusal — wait 60–90 s and retry the same body; it succeeds.
4. **PKCE anyway.** Even with `none` auth: verifier = 48 random bytes, base64url without padding;
   challenge = base64url(SHA-256(verifier)).
5. **Consent in the logged-in browser.** Navigate a tab to the authorize URL (client_id,
   redirect_uri, `response_type=code`, `code_challenge`, `code_challenge_method=S256`, scope).
   Click the **text-labelled** control (`Authorize Application`) — the styled button next to it
   (`Authorize Authorization`) is a different element and may do nothing.
6. **Read the code from the tab URL, not from a listener.** With no server on the loopback port
   the redirect lands on `Error response / 404 File not found` — that is expected and harmless:
   `GET http://127.0.0.1:<cdp-port>/json/list` still shows
   `http://127.0.0.1:8099/cb?code=…`. Do not "fix" the 404, do not re-consent, do not re-register.
7. **Exchange** `grant_type=authorization_code` + code + redirect_uri + client_id + code_verifier,
   then **verify with an authenticated read** (account info, resource list) before building any
   claim on it. Store the token and refresh token in a local file; never print them.

What this unlocks, and what it does not:

- **Unlocks:** authenticated `tools/call` fleet-wide (401s become app-level validation errors),
  real-data responses, and the exfil hops that previously died on a junk token.
- **Does not unlock a scope-bypass proof** when consent grants all-scope `read write`: the
  traversal finding still needs a **narrowly-scoped** token (e.g. `kubernetes:read` only), which
  only the gated custom-scope UI can mint. Say that plainly rather than substituting a
  full-scope token and calling the scope boundary bypassed.

## 6f. When the fleet's defects are already paid: audit the gateway source instead

Once one root cause in the fleet is acknowledged or paid, every further instance of it is
worth zero — including a regression on a host the fix missed. The productive pivot is a
*different root cause inside the same component*, and that comes from reading the gateway
source (usually public). Six censuses, cheapest first; each one either kills a hypothesis
or hands you the sentence a report needs:

1. **Egress census.** List every URL literal and HTTP client construction in the server
   packages: `rg -o 'https?://[A-Za-z0-9._-]+' pkg/ | sort | uniq -c | sort -rn`. If every
   handler calls the vendor API, authorization is delegated downstream and there is no new
   class — say that and stop. The only shapes that can produce a *distinct* bug are a
   handler that hits an internal service, a shared index, or a cache.
2. **Credential census.** `rg 'os.Getenv|LookupEnv'` scoped to the tool packages, not the
   CLI entrypoint. A server-side credential in a tool path = cross-tenant reach; a
   caller-forwarded token = nothing to steal (log that as a negative result).
3. **Route census.** Read the mux registration in `main.go`. `/debug/pprof`, `/metrics`,
   `/healthz` on a process that holds bearer tokens is a memory-disclosure finding on its
   own; a mux with only the MCP route plus two `.well-known` handlers closes that lane.
4. **Cache-key scoping.** Any in-process cache of per-caller clients or credentials must key
   on the caller's credential — look for `sha256(<Authorization header>)[:n]` combined with
   the resource id. Read the *fallback* branch (`if token == "" { key = resourceID }`): it is
   only reachable on a route that also permits unauthenticated calls, so it is not a finding
   when the gateway always requires a header.
5. **Reflected host in metadata.** Send `X-Forwarded-Host: evil.example` to
   `/.well-known/oauth-protected-resource`. A reflected `resource` is only a finding with a
   shared cache — check `cache-control: private` and `cf-cache-status: BYPASS`/`age`/`vary`
   before drafting. A `resource` that stays on the real host is a negative result; record it.
6. **Dashboard-bundle REST endpoints.** The product UI's own bundles name internal services
   the docs never mention (`/api/v1/insights/...`, copilot chat streams). Probe them with the
   session cookie over CDP, and expect some to simply never answer (feature-flagged) — a
   hang is not a finding, record it and move on.

### Discriminate "my tenant's data" from "platform-wide aggregate" before claiming a leak

An internal metrics endpoint that returns plenty of rows looks like a cross-tenant leak and
usually is not. Three cheap discriminators:

- **Timestamps.** Parse the series and compare them to your own activity window and the
  account's age. Rows from before the account existed are *not* yours — the endpoint is
  unscoped, but the payload is aggregate-only (info, not a leak). Rows that line up with your
  own calls mean the scope is correct: negative result.
- **Tenant selectors.** Sweep every selector the frontend sends (`x-context-id`,
  `x-context-urn`, `team=`, `urn=`, `team_id=`, `context_id=`, the short-id query param) and
  compare response length/series count. Identical responses to all of them = the header is
  ignored and scope comes from the session cookie only.
- **Credentials off.** The same request with `credentials:'omit'` must `401`. If it does, the
  auth gate sits above whatever the scope question is.

## 7. Assessing real impact (do this honestly)

### First: find out what this account is allowed to create

On cloud-MCP fleets the highest-value tools (sandboxes, microVMs, registries, functions, databases)
are **write-side**, so a read-mostly account caps the whole engagement. Measure that in one pass,
before investing in a target, and classify the gate by its exact message — the three are different
walls and only one is fixable by the user:

| Message | Meaning | Next move |
|---|---|---|
| `You need to provide a payment method before trying to create resources` | billing gate | user-only; stop probing create tools entirely |
| `... is not available for this account tier` / `not available for your subscription tier` | plan gate on that product or model | enumerate what the tier *does* allow, and say it in the verdict |
| `You are not allowed to perform this operation` | feature flag / entitlement | not a payment issue; no amount of setup changes it |

The residue after a free-tier account is read-only: local file reads, catalog listings, and any
tool that never calls the vendor API. Those are exactly the findings that die on the
"verbose messages/files (no sensitive info)" and "blind SSRF" exclusions. Decide viability from the
account tier **first**, and state the blocked list in the report rather than discovering it mid-draft.

Traversal is only interesting if the API token can be **scoped**. Check the
vendor's docs:

> If the vendor offers granular/custom token scopes where each scope maps to a
> specific API endpoint, then reaching an out-of-scope endpoint from an in-scope
> tool **is** a permission-model bypass → Medium/High.

If the vendor only has all-or-nothing tokens, traversal is mostly a correctness
bug → Low/Informational. **Check the docs before claiming privilege escalation.**

State the prerequisite plainly: this normally needs a valid token of the
attacker's own, so it is *not* unauthenticated data access — it is escalation
within one's own token scope. Say that instead of implying cross-account access.

### The "fail-open gateway, fail-closed downstream" pattern

The most common and most defensible shape of a gateway auth finding is a **split**:

```
[200] account-get-information → api error: GET https://api.<domain>/v2/account: 401
        ↑ gateway ACCEPTS          ↑ handler EXECUTES and builds a real upstream call
                                                        ↑ downstream API REJECTS
```

The gateway returns 200 and the handler runs; only the upstream API refuses. This
is a real control failure (the edge validates nothing) **and** it is not a data
breach (nothing was read). Report it in exactly those terms — the honesty is what
keeps it out of the invalid bin. Two supporting arguments make it land:

- **Defense-in-depth removed.** Security now rests entirely on the last hop. Any
  handler that does *not* round-trip to the upstream API — a local cache, a docs or
  catalog lookup, a search index, a retry queue — is reachable with no credentials
  at all. The apex case proves the handler does execute unauthenticated.
- **Vendor docs usually require the token.** Quote the docs page that says the
  server *"requires an active and properly-scoped access token"* and note the single
  documented exemption (often a `docs` server). A defect that contradicts the
  vendor's own stated contract is far harder to close as "by design".

### Report the controls that HELD — they are evidence, not failures

When a probe fails because the target defended correctly, that is a **negative
result worth writing down**, and it raises the credibility of everything else you
report. Example: a URL-fetching tool (`docs-get-page`) with a `URL` parameter looks
like textbook SSRF, but an allowlist refused every bypass — `@`-trick,
`docs.<domain>.<attacker>`, query smuggling, uppercase, port, `:443@`:

```
refusing to fetch https://<domain>@ssrf-sheriff...: only https://docs.<domain> pages are supported
```

Put that in a "negative results" appendix. It shows you tested the obvious
escalation and it was blocked, which is exactly what a triager wants to see — and it
stops them from closing your finding on the assumption you never tried it.

## 8. False-positive gates — run these BEFORE writing

Hosted MCP is **new and partly public by design**. Run all six gates — the first
four kill overclaims, the last two stop the report being auto-rejected by program
rules:

1. **Is the tool catalog public?** Vendor docs often publish it, generated from the
   repo READMEs. If so, catalog/permission/description disclosure is **not** a
   finding. Withdrawn claim, do not report.
2. **Is the source open source?** If the gateway is on GitHub, **read it**. Look for
   the auth middleware and the URL-building code. This both confirms root cause
   (strong report) and reveals what is *not* secret.
3. **Are derived values mechanical?** If a "leaked internal permission string" is
   built as `"tools.vendor." + strings.ReplaceAll(name, "-", "_")`, it encodes zero
   confidential information. Not a finding.
4. **Is the "internal document" in the public repo?** Compare byte length against
   the repo file. An identical length is proof it is public. Not a finding.

Gate 2 also cuts the other way: a genuinely sensitive doc that is *not* in the repo
is worth reporting. Verify, don't assume.

### Gate 5 — read the program's exclusion list, and its severity model

Two program-level facts change the report before you write a word:

**The exclusion list is a hard filter.** Read every exclusion and match your finding
against it. Recurring entries that kill the easy drafts in this class:

- *"CORS on non-sensitive endpoints"* → a mass `ACAO: *` scan is an auto-reject.
- *"Bypassing rate limits"* → your no-rate-limit observation is not reportable on
  its own.
- *"Missing security headers"*, *"version/banner disclosure"*, *"blind SSRF without
  demonstrated impact"* → all auto-rejects.
- *"Findings that are theoretical / lack a realistic attack scenario"* → **the
  biggest risk for a traversal finding.** Frame it as *broken authorization /
  permission bypass* with a concrete scenario, never as "in theory an attacker
  could…". An abstract path-traversal writeup gets closed here.

**Not every program uses CVSS.** Some state plainly that they assess
contextual impact and likelihood instead. If so, **delete every CVSS vector and
score** from the report and argue business impact in prose — a CVSS block signals
you did not read the program rules. Confirm the program's own model before
formatting severity.

### Gate 6 — check the vendor's threat-model language

The program page and docs often tell you what they consider high-value and what
they *invite* you to test. A page that says *"granularly scope your API tokens and
check access control"* is explicitly inviting exactly the traversal/scope finding —
cite that sentence. Conversely, a program that says *"we only reward reports
demonstrating meaningful impact"* raises the bar; make the impact section earn it.

### Withdrawn-claim hygiene

If you already drafted an overclaim, **archive it explicitly** rather than deleting
it — move it to `REPORT-v1-SUPERSEDED.md` / `EVIDENCE/ARCHIVE-withdrawn/` with a
header saying do not submit. Keep a "Negative results / withdrawn" appendix in the
final report listing what you checked and dropped. Triagers read that as rigour.

## 9. Report structure

One root cause per report. Title: `[Class] in [component] allows [who] to [impact]`.

Include: scope mapping (host table with no-auth vs bogus status), baseline 401
capture, bypass capture, the execution proof from §4, root cause **with the source
code snippet and file path**, impact, remediation, and a negative-results appendix.

Split auth bypass and traversal into separate reports — different root causes, and
mixing them lets a triager close both on one technicality.

### Write an explicit independence paragraph, or the two reports get merged

Splitting them is not enough. A triager's default move on two findings against one
target is to merge them into a single reward, so the traversal report needs a short
section stating, in these terms, that it **survives a complete fix of the auth
defect**:

1. Compare root cause, component, and the fix for each (a small table works well —
   `middleware.go`/header-validation vs `registry/*.go`/URL-escaping).
2. Walk the post-fix world: the gateway now accepts only validated tokens; the
   attacker holds a **genuine but narrowly-scoped** token (CI/CD, third-party
   integration, read-only) — the very scenario the program invites you to test. The
   gateway accepts it correctly. The tool still builds the out-of-scope URL. The
   scope boundary is bypassed anyway.
3. Note the converse: escaping identifiers does not repair fail-open. The defects are
   **orthogonal → two reports, two rewards**; merging leaves half of each unfixed.
4. Add that the traversal PoC uses a **syntactically valid** header and the tool's own
   declared input, so it does not depend on the bogus-`Bearer` behaviour at all. That
   removes the "you only got there because auth was broken" rebuttal.

### Preserve raw captures, not just the formatted report

Keep the pretty-printed report and the **unfiltered** evidence as separate artifacts.
When the vendor asks "send the raw request/response so we can reproduce", reformatted
excerpts are not evidence. Save a `RAW/` directory — one JSON per key request holding
status, full response headers, and full body (including any upstream `request_id`,
which lets the vendor locate the call), plus the complete fleet matrix with the dead
hosts recorded so the denominators are auditable — and point the report's artifacts
table at it.

## 9a. Deliverable set — three `.txt` files, disclosed attribution

This user wants **txt, not md**, and wants artifacts they can paste without rewriting prose.
Produce three files per finding, all `.txt`:

1. `REPORT-<slug>-vN.txt` — the full evidence report: scope, status, every raw output, the
explicit non-claims, severity under the program's own model, artifacts table.
2. `TEMUAN-<slug>.txt` — standalone and submission-form-shaped:
`JUDUL / SEVERITY / RINGKASAN / LANGKAH REPRODUKSI / DAMPAK / AKAR MASALAH / SARAN PERBAIKAN /
BUKTI`. Each section must be pasteable into its form field unchanged — no cross-references to the
report, no "see above".
3. `VALIDASI-<slug>.txt` — the pack for an external model review. Contents, in this order:
   - numbered asks to the validator: verdict, whether the finding matches the program's
     exclusion list (quote the exclusion that could kill it), severity under the program's own
     model, duplicate risk, proposed title, weakest piece of evidence, plus "if you were the
     triager, what are your first three questions?";
   - program context: asset + tier + payout band + exclusion quotes + the severity-model quote;
   - the raw evidence verbatim;
   - the explicit non-claims;
   - the specific open questions.
   Never send a validator a partial artifact set — an incomplete prompt returns a confidently
   wrong verdict (§6d).

Cache program context at `~/sectools/program_context/<slug>.txt` (asset list, tiers, payout
bands, exclusions, severity policy) before hunting, and reuse it for the validation pack so the
next session does not re-fetch the program page.

**Attribution header.** When the user names a researcher handle, send
`X-BBP-Researcher: <handle>` on **every** request — including the no-auth 401 baseline — and
re-run the entire claim set with it, so the raw captures and the report's reproduction block
carry the same header. Reproduction steps that omit the header the captures were taken with are
not reproducible as written. State it once in the request block, not per line. If the handle the
user gives is not obviously theirs (it matches a peer's handle seen in a duplicate report, say),
say so in one line — attribution follows the header, not intent.

Quote the payout band for the severity you propose, straight from the program's bounty table, so
the triager is not reconciling two numbers on their own.

## 9b. Platform submission forms (Intigriti)

Once the reports are written, the platform form has its own traps. Intigriti splits a
submission across two pages: page 1 = IP + account email + "submission questions",
page 2 = Title / Description / Impact / Steps. Every text answer has a
**1500-character counter** — write it, measure `len()`, trim, then paste; an
over-length paste truncates mid-sentence.

| Field | What to put |
|---|---|
| **IP address used for testing** | Do NOT leave the pre-filled `127.0.0.1` — that is localhost, and wrong. Click **"Automatically fill in my current IP address"**. Its purpose is letting the vendor match your IP against their logs. |
| **What DO account email did you use?** | The `@intigriti.me` alias. Programs state accounts not on `@intigriti.me` *"may be locked or banned"* for perceived malicious activity. If the finding needed **no** account at all (common here — most MCP probes need no credential), still put the alias and add one honest line saying no authenticated account was used. Never claim an account that does not exist. |
| **Did you insert screenshots in the PoC steps?** | Answer **Yes** only if images are genuinely inline at the step each illustrates; then name which image sits at which step. |
| **Did you use AI tools?** | Answer **Yes** and disclose (below). |
| **Unique conditions** / **Severity justification** | Per report. Two reports = **four** answers, and they must differ. |

### Answer "Yes" to the AI question, and disclose properly

Never answer "No" if AI was used — misrepresentation is a far bigger credibility risk
than using AI, and the question is mandatory. Disclose: the **tool/framework** and how
it was driven; the **model + version** as reported by the provider, with an explicit
instruction to the user to verify the exact model string before submitting (never
invent a version); **what the AI did** (sent the requests, parsed responses, built the
matrix, rendered the evidence images, drafted text); **what the human did** (chose the
target, verified scope, chose payloads, decided what to submit, can reproduce every
request); and a closing line inviting correction — *"treat the raw evidence as
authoritative and ask me to correct the text."*

### Render the evidence images from the stored raw JSON

When evidence is raw JSON from automated requests, no terminal screenshots exist — do
not skip the screenshot field. Render faithful images **from the saved raw captures**:

- Use PIL over the stored `RAW/` JSON: deterministic, dependency-light, no browser.
  (Headless Chrome may be unable to write into the project directory; PIL to a
  writable path is the reliable route.)
- One card per request: request line, the `Authorization` value, colour-coded HTTP
  status, and the raw body. Add the researcher header and capture date.
- **Label them honestly** — in the image footer *and* the report — as *rendered from
  the raw captured data*, with the raw JSON available on request. Never present a
  rendered image as a terminal transcript.
- Reference each inline at the step it proves:
  `![Screenshot — SHOT-1.png, card 1b: ...](SHOTS/SHOT-1.png)`.
- Truncate long bodies with a visible `[...]` marker so a cut payload is not mistaken
  for the complete response.

## 10. Scope discipline

Wildcard depth matters and varies by platform. `*.example.com` is usually read as
**one level**; a host like `accounts.mcp.example.com` is **two** levels and may be
argued out of scope. Therefore:

- **Test and report the apex first** (`mcp.example.com`) — one level, unambiguous.
- Note the multi-level hosts, but flag the depth caveat in the report rather than
  assuming coverage.
- Check the program's asset list for an explicit MCP/API entry before relying on
  the wildcard.

Never access another customer's account or data. Use only the user's own token and
their own resources.

### Reading the program page without a session

Do not assume you need a logged-in session to read a program's scope. Bug-bounty
program detail pages are frequently **server-rendered and fully public** — a plain
unauthenticated GET returns the complete scope table, exclusion list, rules, and
reward grid as HTML. Try it before asking the user for a fresh cookie:

```python
# stdlib only; the page is often 500KB-1MB of SSR HTML
urllib.request.urlopen("https://app.intigriti.com/programs/<org>/<prog>/detail")
# then strip <script>/<style>, tags → text, unescape entities, and slice sections
# by their headings: "Out of Scope", "Application-Specific Exclusions",
# "Severity assessment", "High Impact Findings"
```

Three high-value things to extract:

- **The FAQ block — it carries the account rules.** The same public JSON that returns the
  asset list also carries `faqs[].content` (the detail page rarely shows it). Regex the
  raw blob for `intigriti.me`, `testing account`, `sign up`, `register`, `credential`.
  Vendor-mandated instructions live there and nowhere else — e.g. "register a <vendor>
  account using your Intigriti `@intigriti.me` email", plus a trial link with credits.
  Read it **before** the user creates the account: the alias cannot be swapped cheaply
  afterwards, and a non-alias account risks being locked as a suspected bad actor.
- **The explicit out-of-scope subdomain list.** Programs usually enumerate
  exclusions **name by name** rather than as wildcards. Match every host in your
  fleet against that list one by one; a fleet host absent from it is in scope, and
  an enumerated list (vs a wildcard exclusion) means nothing outside those names is
  excluded. Save the raw HTML as evidence and archive the user's own paste of the
  scope verbatim for a cross-check.
- **The wildcard-depth question.** Resolve it structurally: `mcp.<domain>` is **one
  label** under the wildcard (unambiguous under any reading); a host like
  `accounts.mcp.<domain>` is **two labels** and can be argued out. Lead with the
  apex — it is both scope-safe and, in this class, usually the weakest-auth host.

Also check whether the program page itself links the vendor's docs for the surface
you are testing (e.g. a reference to an MCP docs URL). If the program page points at
it, the surface is explicitly acknowledged and the "is this even in scope" argument
disappears.

## Pitfalls

- `tools/list` 200 ≠ auth bypass. Prove handler execution (§4).
- **A `tools/list` that returns one credential-minting tool is the documented bootstrap** — not a
  finding, not a dead end. Re-list after minting; the auth-scoped delta is the surface (§2b).
- **Don't read a 401 on a guessed tool name as "tool missing".** 401 = the handler exists and is
  gated; `-32601`/"Unknown tool" = it does not. That split is the pre-credential catalog map
  (§2c), not a bypass.
- **A 429 wrapped in a JSON-RPC `isError: true` body is still rate limiting.** Retry-looping a
  key-creation endpoint burns the IP for the whole engagement — the window is **sliding and
  re-arms on every probe**, so poll it and you never get the key. Read the retry hint, then make
  one attempt after it elapses, and nothing before (§2b).
- **Never report a bare aggregate ratio.** Name the outlier host per condition and
  explain it structurally — and DNS-filter for liveness first, or CT-log names that
  never resolved will silently poison your denominator (see §3).
- Don't assume the documented "no token needed" exemption is true. Test it on the
  named host; it may be the exact opposite (header mandatory, value ignored).
- Don't conflate "siblings fail open on any `Bearer`" with "the apex has no auth
  check at all" — run the full scheme matrix (absent/empty/`Basic`/`X-Api-Key`) on
  the apex separately, and report them as the two distinct defects they are.
- Don't spam catalog search endpoints with junk queries — DoS optics. But
  distinguish the two cases of leaked error text:
  - **Weak (do not report):** the backend errors *because of your own malformed
    input* (fuzzy/junk query). Self-inflicted, and the probe spam is DoS-adjacent.
  - **Reportable:** the same internal error surfaces from an **unauthenticated,
    well-formed** request. That is proof the handler executed with no credentials —
    it is evidence for the auth finding, not a separate disclosure claim. Frame it
    that way (handler reached → internal DB refused), not as "we leaked a DB user".
  A single internal error observed across **multiple source IPs in different /24s**
  also corroborates a multi-instance fleet; note the rotation, it makes the
  execution claim harder to wave away.
- Don't report catalog/permission/description disclosure when docs publish it.
- Don't claim privilege escalation without first confirming scoped tokens exist.
- **Don't file an endpoint-selection traversal without a cross-scope read.** The bug is
  real at the URL-construction layer, but its only impact is "my narrow token reached an
  endpoint outside its scope". Without a token that returns *data the scope forbids*, it
  is a correctness bug and dies on the "theoretical / lacks a realistic attack scenario"
  exclusion. Prove the token prerequisite (and that you can obtain one) before writing.
- Don't claim SSRF without a successful host change; report the failure instead.
- **Don't stop at `file_url`.** `UploadURL`/`PresignedURL` params do a server-side PUT with your body
  and the SDK error often echoes the peer's response body — test it even when the sibling
  create-resource tool is tier-gated (§6b).
- **A `no such host` DNS error is not SSRF.** It proves a lookup was attempted, not that anything was
  reached. Report it as a negative result with the resolver IP as an infra note (§6b).
- **A partial fix on a report you already got paid for is a duplicate.** Presence-only patching
  (`no header` now 401, `Bearer zzz` still 200) is the same root cause. Check whether the defect
  *moved* to a different component before calling it new (§6c).
- **Don't test one tool and report the family.** In a single fleet, one `file_path` tool had no
  extension check while four siblings did. Per-tool evidence, per-tool verdict.
- **Don't conclude "sink closed" from one parameter.** The `.csv` extension gate may read a sibling
  field (`file_name`) while the path itself is unvalidated. Vary every property in `inputSchema`
  before declaring a primitive dead (§6b).
- **Audit your harness before trusting any negative control.** A request builder with a hardcoded
  `Authorization: Bearer` header silently authenticated every "no header" row, producing an
  auth-matrix conclusion that was fabricated by the tool rather than observed. Read the source, add an
  explicit omit path, re-run.
- **Don't answer a duplicate question on partial artifacts.** A submitted report and a researcher's
  working zip are different objects; the draft often contains the finding that matters (§6d).
- **Check CVSS arithmetic against the number you claim.** `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` is
  **8.5**, not "Medium 6.5". `C:L` with the same vector is **5.8**. Pick one pair and keep severity,
  vector and narrative consistent — a vector that contradicts the stated severity is the fastest way
  to look like you did not compute it.
- **Don't let a validator's invented facts into the report.** Model reviews fabricate behaviour that
  is not in the artifact ("didn't try GET", "requires a presigned URL"). Reproduce before quoting.
- **Never ship a draft row you did not execute this session.** Re-run every claimed status, path and
  error string in one script before submitting; a four-day-old draft's headline can already be patched
  (apex `200` → `401`, alternate routes `404`). Re-execution also regenerates the reproduction commands
  and the artifacts table, so nothing in the report is remembered rather than measured.
- **Don't imply file-content disclosure from an existence oracle.** "The handler opened the file and
  handed it to the parser" is the honest claim; anything stronger needs an echo you actually captured.
- **Don't score a sink from a schema error or an upstream `401`.** Required-property validation and the
  vendor API call can precede the file read; a failure there means *not reached*, not *closed* (§6b).
- Don't test write/delete against real resources. Confirm the constructed URL from
  the error oracle with an invalid token, and say that in the report.
- Don't write a CVSS block if the program states it does not use CVSS — argue
  contextual impact instead.
- **Don't ship a reproduction block that omits the attribution header your captures were taken
  with.** Re-run the whole claim set with `X-BBP-Researcher: <handle>` when the user names one;
  provenance has to match the evidence (§9a).
- **Don't deliver `.md` to this user.** Telegram deliverables are `.txt` (§9a); markdown files
  are working notes, not the artifact.
- Don't submit anything before matching it against the program's exclusion list;
  CORS, rate-limit, missing-header, and "theoretical" findings are common
  auto-rejects.
- **Distinguish "auth failed" from "handler ran".** After a real token, a `200` with
  `isError: true` and an app-level message (missing column, required property) means the handler
  executed; an upstream `401` is the only signal that the credential was rejected. Re-baseline the
  whole fleet after minting a token — the 401/200 split changes completely and old negative tables
  no longer describe the auth model.
- **Driving consent/OAuth via CDP `Runtime.evaluate`: keep the JS in a raw Python string.** A
  non-raw string turns `'\n'` inside the JS into a real newline → `SyntaxError: Invalid or
  unexpected token`; and read `exceptionDetails`, because a failed eval returns no value and is
  easy to misread as "the page is empty".
- **Never `await` a fetch that may never settle inside an eval.** A streaming endpoint that
  sends no headers, or a cross-origin call the page blocks, leaves the promise pending and
  `Runtime.evaluate(awaitPromise)` burns the whole timeout. Fire and store instead:
  `window.__r='pending'; fetch(...).then(async r=>{window.__r=r.status+' '+(await r.text()).slice(0,300)}).catch(e=>{window.__r='ERR '+e.message}); 'fired'`
  then poll `window.__r` in a later call. Also: a page on the dashboard origin cannot fetch a
  sibling MCP host (CORS) — that probe has to go back through a raw TLS socket.
- **Don't shadow helper names in a long-lived Python kernel.** Re-binding `raw`, `http`, or
  `Counter` while scanning bundles silently replaces the probe helper and every later call
  fails with `'Counter' object is not callable`. Define probes with distinct names (`mcp_call`,
  `http_get`) or re-declare them before a run.
- **A schema description or code comment that makes a defect look intended does not make it
  unpaid.** Staff changing a JSON-schema string ("for local MCP only") or a doc line is not a
  fix; and an accepted bounty on that exact code path outranks your reading of the source.
  Re-judge from the payout, then hunt a *different* root cause (§6f).
- Never persist the user's API token or session cookie in memory, files, or reports.

## Support files

- `scripts/mcp-fleet-probe.py` — no-dependency probe: fleet discovery, auth matrix,
  tool catalog dump, string-ID candidate extraction, traversal oracle sweep.
- `scripts/mcp-source-census.sh <repo>` — the §6f censuses in one run: routes
  (pprof/metrics), egress host histogram, `os.Getenv` in handlers, cache keys, auth
  middleware, file/URL primitives, unescaped URL interpolation.
- `references/digitalocean-mcp-case.md` — worked example: 25-host fleet, 23
  fail-open, 486 traversal points in 138 tools, the three claims that were withdrawn
  after reading the public repo, and the post-payout source audit (egress/route/
  cache-key censuses) with the dead-end table a future session should not re-run.
- `references/intigriti-submission-form.md` — field-by-field submission-form guide:
  the `127.0.0.1` IP trap, the `@intigriti.me` account-email rule (and the honest
  "no account was used" variant), the AI-disclosure template, per-report unique
  conditions / severity justification shapes, and the 1500-char counter discipline.
- `references/parameter-sibling-traps.md` — why `file_path` looked safe when it was not:
  the sibling-parameter gate (`file_name`), the positive/negative control pair, the
  mutual-exclusivity masking rule, and the harness-audit corollary.
- `scripts/mcp-claim-rerun.py` — one-line-per-claim rerun harness: label + status + body prefix,
  `X-BBP-Researcher` header, optional no-auth baseline row; redirect stdout to `rN.out` and point
  the report's artifacts table at it.
