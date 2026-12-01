---
name: code-surface-audit
description: "Audit SDK/CLI/MCP code against its documented rules."
version: 1.1.0
author: Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [security, audit, sdk, cli, mcp, x402, payments, static-analysis, prompt-injection, llm]
    related_skills: [authorized-bug-bounty, web3-bounty-verification, dogfood, codebase-inspection]
---

# Code-Surface Audit (SDK / CLI / MCP / payment client)

## When to Use

Use when a bounty program or a review task puts a **code surface** in scope — "the
SDK", "the CLIs", "the npm packages", an MCP server, an x402 / payment / signing
client — and you must produce findings with **verbatim evidence** (`file:line`) plus
a dedup verdict against the repository's own known-findings doc. Also use it when
asked to hunt a specific class: a documented rule the code does not implement,
decimal/unit money-conversion errors, a payment path that can be credited without a
valid payment or paid twice, or tooling that trusts server-supplied data. It also
covers **LLM-facing surfaces**: a hosted MCP server, an agent tool, or any endpoint
that renders third-party text into output an LLM will read (the untrusted-field /
prompt-injection class).

Pair it with `authorized-bug-bounty` for scope/ethics and report formatting, and with
`web3-*` skills when the money is on-chain.

**Hard rules for this class of task**
- Do NOT modify the repo under audit. Write probes/scripts to a temp dir.
- Public **read-only GET** probes are fine; never send a transaction, never write state.
- If nothing beats the dedup table, say so plainly. An honest zero beats a padded
  finding count — overstated findings are worse than none.

## Step 0 — Fresh-surface check (before reading any code)

An actively developed target usually has **newer code than the clone you were handed**.
In one session the clone was a day stale: `git fetch` revealed a whole new contract
family (deployed the day before, never third-party audited) plus a new client release
whose features were absent from the known-findings register. Reading first would have
audited dead code — and the newest commit is both the least-audited surface and the most
likely to hold a defect the target itself has not fixed yet.

```bash
git -C <clone> fetch --all --prune
git -C <clone> log --oneline -1 HEAD ; git -C <clone> log --oneline -1 origin/main
git -C <clone> log --oneline --pretty='%h %ad %s' HEAD..origin/main
git -C <clone> diff --stat HEAD origin/main | tail -30
```

Then compare each clone manifest's `"version"` against the published `dist-tags.latest`
(npm registry) — and run the **register-coverage dedup test**: grep the known-findings
doc for the new version string and the new config keys. Empty output means that code is
not in the dedup table, so any defect there is `why_new` by construction.

Recipes, the new-mitigation audit checklist (restart-proof caps, host allowlists,
secret-file loaders), the cron watcher that pings only when the surface moves, and the
lane-notes file shape: `references/fresh-surface-and-live-target-watch.md`.

## Step 1 — Build the dedup table before hunting anything

Read the known-findings doc (`SECURITY*.md`, `BOUNTY.md`, audit reports) and copy out
**every row id with what its fix claims**:

| id | claim in the doc | what the code actually does | verdict |
|---|---|---|---|
| P-2 | "Fixed: session spend cap, counted when signed" | cap exists, but amount taken from an unvalidated remote field | new path around it |
| P-3 | "Fixed: redirects are never followed (`@priors/x402` sends `redirect: \"manual\"`)" | true in the package, false in the sibling SDK module | new (other component) |

Also capture the bounty page's own wording — phrases like *"A new path around one of
them, or a larger bound than the one stated there, is a finding"* are what makes a
"variant" reportable instead of a duplicate. Every finding must state **why_new**.

## Step 2 — Inventory the documented rules, then grep for the guards

Every README bullet, doc paragraph and header comment is a candidate rule:
"never follows a redirect", "bodies are read up to 256 KB", "counted when signed",
"refuses a price finer than 6 decimals", "the key is never read from argv",
"refuses private and local addresses", "one signature per purchase".

Then grep for the exact option/limit and read the code path:

```bash
grep -rn "redirect" packages/ sdk/            # is redirect:"manual" really set?
grep -rn "256\|readCapped\|MAX_BODY" packages/ sdk/
grep -rn "toFixed(6)\|parseUnits\|1e6\|_000000" sdk/ packages/
grep -rn "approved\|status\|moderation" packages/mcp/src/   # remote fields filtered?
grep -rn "fetchImpl(\|payFetch\|guardedFetch\|dispatcher" packages/ sdk/  # who bypasses the wrapper?
grep -rn "outstanding\|seen\|dedupe\|purchase\b" packages/ sdk/          # what keys the dedupe map?
```

**Wrapper-bypass grep.** Hardened modules usually build a safe transport once
(`const payFetch = fetchImpl === globalThis.fetch ? guardedFetch() : fetchImpl`) and
then route *most* calls through it. Grep every raw call site and compare it with the
wrapper variable: the single tool that still calls `fetchImpl(...)` directly — and so
skips the SSRF/rebinding dispatcher, `redirect:"manual"` and the capped body reader
(`X.readCapped`) that the money path uses — is a documented-rule-not-implemented
finding. Read the code and the doc comment *both*: the comment above the wrapper
("the real network goes through the rebinding-proof dispatcher") is the promise the
stray call site breaks.

A rule implemented in package A but **missing in the sibling module the docs say
shares those rules** is a legitimate finding ("a documented rule the code does not
implement", typically Low/Info). Quote the doc line and the code line together.

## Step 3 — The six high-yield finding classes

1. **Documented rule not implemented** — doc/README bullet vs the code guard.
   Compare copies of the same client: the repo often fixed one and forgot the other.
2. **Decimal / unit money conversion** — list every `dollars → 6-decimal units`
   path and compare them. `toFixed(6)` silently ROUNDS (and yields `0` for
   sub-unit inputs); a regex + `parseUnits(string)` refuses; `Math.round(x*1e6)`
   agrees under ~10^10 but diverges at boundaries. Divergent copies of one
   conversion are the finding; the repo's own test usually covers only the string
   path, so a test whose *name* claims "refuses rather than rounds" may be proving
   nothing about numbers.
3. **Payment path: cap bypass / double pay.** For every promised cap ("most this
   session may sign", "we never sign twice for one purchase") find **the variable
   that moves money** and **the variable that feeds the accounting**. If the
   accounting reads a field the REMOTE side writes (e.g.
   `requirement.amount ?? requirement.maxAmountRequired`, where only
   `maxAmountRequired` is validated and only it is signed), the cap is bypassable
   while the signed amount is not. Same for bearer material in transit (a signed
   `X-PAYMENT`-style header surviving a followed redirect) and for treating a
   remote `200` as proof of settlement.
   **Also check the dedupe key itself.** "never signs twice for one purchase" is
   implemented with a map keyed on something (`outstanding`, `seen`, a Set). Find
   that key and ask what it is *not* normalising: the raw `url.href` keeps the
   **fragment** (never sent on the wire, so `https://api.x/pay#a` and `…#b` are
   byte-identical HTTP requests) and keeps query order and trailing slashes, while
   case/percent-encoding are normalised by WHATWG `new URL()`. Two variants → two
   keys → two authorizations with two random nonces → the merchant settles both:
   exactly the "paid twice" class the doc claims is closed. Verify the nonce is
   random per signature (`ethers.hexlify(ethers.randomBytes(32))`) before claiming
   both settle. See the worked example and how to present it in
   `references/code-surface-audit-recipe.md`.
4. **Tooling trusting server data.** MCP servers / CLIs that render or act on a
   remote listing: check which remote fields are filtered (`approved`, `status`,
   `moderation`) and which pass through. Ignoring a moderation flag the server
   itself supplies — while the tool description promises only vetted entries — is
   a trust-boundary finding.
5. **Untrusted text rendered into LLM-facing output.** An agent tool / MCP server
   printing a third-party-set string into text an LLM reads. Check every rendered
   field — a *sibling* field that is fenced+one-lined while this one is raw is an
   incomplete-fix finding against the program's own known-findings class. Prove
   the value is registrant-owned and reach CONFIRMED passthrough WITHOUT spending
   funds (public snapshot input-vs-display comparison, staged POST probes, the
   permissionless setter) — see `references/llm-facing-untrusted-fields.md` and the
 reusable `scripts/mcp-jsonrpc-probe.py` for hosted-streamable-HTTP MCP servers.
 6. **A newly shipped mitigation is a fresh rule surface.** When a release's headline is
 a new cap / allowlist / secret loader ("daily limits that survive a restart", "the
 hosts pay_url may pay", "the key from a file only the user can read"), audit the
 mitigation itself: does the reservation land before the check can pass, does *every*
 path that signs/spends/borrows count it (failure paths included), can a later
 `settle`/trim drop it below something that can still settle, what exactly is "a day",
 is the allowlist normalised with the same parser the HTTP client uses and enforced
 before **and** on every request, is a key file read from the same fd that was checked
 and refused on bad sharing/ownership? These features are usually **not** in the
 known-findings register (Step 0), so a real gap is new by construction. Checklist in
 `references/fresh-surface-and-live-target-watch.md`.

## Step 4 — Verify behaviour empirically; never assume the library

- If the finding depends on whether a dependency validates/strips/normalises a
  field, read the dependency's real source:
  `npm pack <pkg>@<version>` into a temp dir and grep its `dist/` (no install, no
  repo changes). In this class of work the parser often returns the remote body
  **verbatim** for legacy protocol versions, which is what makes a remote-controlled
  field survive into the caller.
- Probe a **hosted** MCP server over HTTP with `scripts/mcp-jsonrpc-probe.py`:
  `initialize` then `tools/call`, header `Accept: application/json, text/event-stream`
  and a browser `User-Agent` (a Cloudflare-fronted endpoint answers 403 without one —
  add the UA before concluding the endpoint is down). Quote `content[].text` **and**
  `structuredContent`; the untrusted value usually appears in both.
- Run tiny local `node` experiments for runtime semantics instead of reasoning about
  them: `scripts/forwarded-header-redirect-probe.mjs` proves whether a custom header
  is re-sent on a cross-origin 302 (it is: `Authorization`/`Cookie` are stripped,
  custom headers are **not**; `redirect:"manual"` sends no second request).

**Prove provenance before claiming a rendered-field finding.** Two questions decide
it: (a) does the *third party* set the field, or does the platform assign it? (b) is
the value normalised on the way in? Answer both from public data — a site's own
snapshot/read-model endpoint (`https://<site>/api/snapshot`) mirrors a field next to
its source, so comparing them across ALL records shows the transform. A live record
whose free-text input equals the displayed value (`uri:"Agent Smith"` →
`name:"Agent Smith"`) is identity-transform proof; values that differ mean the
platform owns the field and the finding collapses. Also probe the intake boundary
(self-register with a newline/bidi value: an `invalid_name`-style rejection proves
intake is guarded while the render path is not). Never ask for funds before this
ladder — it settles passthrough for free. Full recipes, plus the case study, in
`references/llm-facing-untrusted-fields.md`.

## Step 5 — Evidence and report shape

Per finding, in this order:
1. `title` — the bug plus the bound ("1 USDG signed counted as 0.000001").
2. `file_line_or_url` — exact `path:line` for every quote (and the doc line).
3. `quoted_evidence` — **verbatim** code with line numbers, plus the doc/README line
   that promises the rule. Verify each line number with `grep -n` at quote time; a
   paraphrased "quote" destroys the report.
4. `touches_money` — yes/no, and the **bound** (per-call cap, per-process cap,
   one authorization, dust-level, or "no path to loss").
5. `why_new` — explicit dedup verdict against the known-findings ids.
6. `confidence_0_100` — honest; separate "the code fact is certain" from "the
   reviewer will accept it as new".

Cap the finding count at whatever the task asked (often 4) and rank by impact.
Worked examples and the exact report skeleton: `references/code-surface-audit-recipe.md`.

## Step 6 — Emit the JSON deliverable so the validator cannot reject it

Tasks in this class usually end in a **machine-validated JSON contract** (schema with
`title / file_line_or_url / quoted_evidence / touches_money / why_new /
confidence_0_100`). The quotes are multi-line code, which is precisely where a raw
newline or tab inside a string literal gets emitted and the whole answer is thrown
away with `Response is not valid JSON: Invalid control character at: line N column N`.

Never hand-type the payload's escapes. Write it, parse it, re-emit it:
`references/machine-validated-json-output.md` has the exact recipe (validate with
`json.loads`, emit `json.dumps(obj, ensure_ascii=True, separators=(",", ":"))` as one
line, then copy that line verbatim as the final answer). Budget one extra call for it;
a rejected final answer costs far more.

## Pitfalls

- **Hosted MCP ≠ repo MCP package.** A hosted server (`mcp.<site>`) is a different
  build from the repo's npm/stdio package and may add fields the package never
  prints. Diff live output against the package and cite the *live* output.

- Don't re-report a row that is already in the known-findings doc, even re-worded.
  Either show it is a new root cause/path or drop it.
- Don't report a guard the docs themselves concede ("exact for strings" implies the
  number path is not) as a high-severity bug — it is Low/Info and dust-bounded; say
  so instead of inflating it.
- Don't claim a money loss you cannot bound. State the cap chain.
- Don't trust your read of a large file: parallel/large `read_file` batches can come
  back elided or as a bare summary stub. Read the must-read files singly and confirm
  you received the body before analysing. If a content search returns nothing for a
  path that clearly exists (e.g. a `C:/...` path on Windows), re-issue it as a file
  search (`search_files`, target `content`, native path) or fall back to terminal
  `grep -n` and `ls -R` with MSYS paths (`/c/Users/...`).
- When a re-read comes back as a dedup/summary stub and you still need the body,
  print exact line ranges yourself — this is the reliable verbatim source and it
  gives you the line numbers the contract wants in one shot:
  `python -c "L=open('pkg/src/server.mjs',encoding='utf-8').read().split(chr(10)); [print(i,'|',l) for i,l in enumerate(L[129:180],130)]"`.
  `grep -n "<pattern>" file` also returns whole verbatim lines and is the fastest way
  to prove two files encode contradictory expectations for the same function name
  (e.g. `grep -n "toUnits(" bin/*.mjs scripts/*.mjs`). Only ever quote a line you
  have seen printed in this session — never from memory of a suppressed read.
- Don't leave the audit's own artifacts in the repo: temp dir or `/tmp` only.
- Don't audit a stale clone. Run Step 0 first: a target shipping daily can add a whole
  contract family and a new package release between sessions, and the newest code is the
  least-audited (usually not yet in the known-findings register).

## Verification checklist

- [ ] Dedup table built from the known-findings doc; each finding has `why_new`.
- [ ] Every quote line-verified with `grep -n`; nothing paraphrased.
- [ ] Money impact AND its bound stated per finding.
- [ ] Library/runtime assumptions probed locally (npm pack / node), not assumed.
- [ ] Repo untouched; only read-only GETs against public endpoints.
- [ ] Zero-findings stated honestly when the dedup table is not beaten.
- [ ] Rendered-field finding: the setter, its provenance (third party vs platform)
      and its transform (identity vs normalised) are all proven from public data;
      the residual gap (no live crafted payload) is stated, not glossed.
- [ ] Dedupe/anti-double-pay keys inspected for un-normalised input (fragment, query
      order, trailing slash) before calling that path clean.
- [ ] Final JSON parsed locally (`json.loads`) and re-emitted as a single ASCII line
      with `json.dumps`; no hand-written escapes, no raw newlines inside strings.
- [ ] Step 0 done: clone fetched and diffed against `origin/main`, published package
      versions compared, and the register-coverage grep run so every finding's `why_new`
      is grounded in what the register does *not* yet cover.
