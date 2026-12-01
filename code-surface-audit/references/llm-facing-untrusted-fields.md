# Untrusted text rendered into LLM-facing output (MCP / agent tools)

Companion to finding class 5 in `SKILL.md`. The class: an agent tool or MCP server
prints a string that **a third party set**, into text an LLM will read. The usual
mitigation is a *fence* (wrap the value so it cannot read as the server's own lines)
plus one-line cleaning (strip `\n`, `\r`, no-break spaces, zero-width and bidi
controls). A tool that fences one field but not a sibling field is an **incomplete
fix** — and the program's own known-findings doc usually shows it already paid the
class once, which is what makes the variant reportable.

## Zero-cost evidence ladder (reach CONFIRMED passthrough without spending anything)

Never ask for funds before running this ladder. It settles the finding for free.

1. **Find the public snapshot / read-model endpoint.** Protocols that feed an MCP
   server usually expose the same data as JSON for their own site. Grep the SDK for
   where the snapshot comes from and fetch it:
   `grep -rn "snapshot" sdk/*.mjs packages/mcp/src/*.mjs` → e.g.
   `https://<site>/api/snapshot` (a ~20 MB dump of `{meta, pool, params, agents,
   loans, events}`). It typically mirrors **both** the source field (`uri`) and the
   rendered field (`name`) per record — which is exactly what proves provenance.
2. **Compare input vs displayed field across ALL records.** Do it in code, not by eye:
   ```python
   import json; s=json.load(open("snapshot.json",encoding="utf-8"))
   for a in s["agents"]:
       print(a["id"], repr(a.get("name")), repr((a.get("uri") or "")[:60]))
   ```
   Verdicts:
   - `name` == `uri` verbatim → **identity transform**: the platform passes the
     third-party value through unnormalised. Finding alive.
   - `name` == basename/wordlist-derived from `uri` → the platform owns the field;
     the finding collapses. Say so and drop it.
   - `name` empty / `agent #<id>` while `uri` non-empty → a fallback path; note it.
3. **Hunt for a free-text sample.** A live record where a *plain string* (not a URL)
   is the source field is the strongest short proof: `uri:"Agent Smith"` →
   `name:"Agent Smith"` shows nothing trims, escapes or normalises (the space
   survives). Also note `data:application/json;base64,...` records whose decoded
   JSON supplies `name` — that proves the pipeline parses a registrant-supplied blob.
4. **Probe the intake boundary** (free, off-chain POST) to separate intake validation
   from render-time sanitisation:
   ```bash
   curl -s -X POST -H 'Content-Type: application/json' \
     -d '{"name":"x\n<<INJECTED>>","url":"https://example.invalid/","payTo":"0x..."}' \
     https://<facilitator>/merchants/register
   # -> {"error":"invalid_name"}  == intake IS guarded for this field
   ```
   A guarded sibling field next to an unguarded rendered field is the asymmetry that
   makes the report land.
5. **Grep the setter and the CLI flag** so the report states *how* an attacker sets
   the field: `register(string agentURI)` in the registry, `join [--uri <agentURI>]`
   in the CLI, `sdk.register(uri)` in the SDK. Note whether a body must be enrolled/
   approved first (that is the cost bound to state in the report).

## Probing a hosted MCP server (JSON-RPC over HTTP)

Use `scripts/mcp-jsonrpc-probe.py`. Sequence: `initialize` → `tools/list` →
`tools/call`. `resources/list` is often implemented and is the cheapest enumeration
path; a tool range loop (`names {"from":1,"to":700}`) is the fallback and will hit
rate limits, so run it in the background.

Headers that matter:
- `Content-Type: application/json`
- `Accept: application/json, text/event-stream` (streamable-HTTP MCP requires both)
- **a browser `User-Agent`** — a Cloudflare-fronted endpoint answers **403** with a
  default/absent UA and works once you send one. Add the UA *first*, before assuming
  the endpoint is down or auth-walled.

Quote **both** `result.content[].text` and `result.structuredContent` — the injected
value usually appears in both, which doubles the evidence for free.

## Pitfalls specific to this class

- **Hosted ≠ repo package.** The repo's MCP package (stdio/npm) and the hosted server
  are different builds; the hosted one may add a field the package never prints (here:
  the npm server rendered `Agent #<id> (owner ...)` with no name at all). Diff the live
  output against the package and cite the live output.
- **Don't infer provenance from naming flair.** Auto-generated-looking values
  (`crocus`, `daisy`, `foxglove`) made it look like the platform assigned the field;
  the snapshot proved the opposite for the third-party records. Check, don't assume.
- **Establish who can set the field at all.** A permissionless on-chain setter plus
  live records from unrelated domains (`tasklane.org`, `odyssey.dev`, `ipfs://`) is
  the proof that outsiders — not just the operator — can plant a value.
- **State the residual gap honestly.** Without a funded registration you have
  CONFIRMED passthrough but no live crafted payload. Say exactly that, and name the
  single transaction a funded PoC would need. Never upgrade the claim to "exploited".
- **Bound the severity by the enrollment cost.** If the injector must first be an
  enrolled/approved participant (a cheap stake or invite), the finding is Low/dust-
  bounded LLM-manipulation, not a fund-loss bug. Do not inflate it.

## Case study (Priors, Robinhood Chain 4663, hosted MCP, 2026-10)

- Sink: `mcp.priors.trade/mcp` rendered the agent's `name` raw inside the server's own
  sentences — `Agent #6574 "Agent Smith" (owner 0x6F08…)` in `agent_record`,
  `score_of` and `recent_activity` rows, in `text` **and** `structuredContent`.
- Provenance (free): `https://priors.trade/api/snapshot` → `name` == `uri` verbatim
  for third-party agents (`uri:"Agent Smith"`, `"n00b"`, `"Populus"`, `"6575"`), and
  `data:` records where `name` came from the decoded JSON. Setter is permissionless:
  `register(string agentURI)`; the CLI exposes `join --uri <agentURI>`.
- Asymmetry that made it reportable: merchant listings ARE fenced + one-lined
  (fix P-20), and merchant intake rejects bad names with `{"error":"invalid_name"}` —
  the agent-name path has neither.
- Residual gap stated in the report: no live newline/bidi sample (registration needs
  gas the engagement lacked), so passthrough = CONFIRMED, payload = not demonstrated.
