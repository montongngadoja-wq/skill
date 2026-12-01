# Code-surface audit recipe and worked examples

Session-derived detail for `code-surface-audit`. All examples are from a 2026-09 static
audit of a USDG/x402 agent-payments repo (SDK + npm packages + MCP server + CLIs) whose
`docs/SECURITY-v2.md` listed P-1..P-9 / F1..F3 as known findings.

## How the four classes actually showed up (finding templates)

**1. Cap accounted from a remote-controlled field (money; defeats a documented cap).**
- Shape: the tool promises a per-process cap ("most `pay_url` may sign in this session,
  counted when signed"), but the counted amount is read from a field the *merchant*
  writes in the 402 body, while the *signed* amount comes from a different field.
- Code pattern to grep for: `?? r.requirement.maxAmountRequired` / `accepts[...].amount`
  next to a per-version branch elsewhere (`version === 2 ? req.amount :
  req.maxAmountRequired`). The divergence between the two sites IS the bug.
- Why it survived review: the library returns the legacy v1 body **verbatim**
  (`getPaymentRequiredResponse`: `if (body…x402Version === 1) return body;`), so the
  extra merchant field is never stripped; only `maxAmountRequired` is regex-validated.
- Report as: money, bound = per-call cap (stays enforced) but the process cap is
  bypassed down to the wallet balance; plus the tool's own answer prints the wrong
  signed amount. Usually Medium under a "beats the stated bound" clause.

**2. Documented rule implemented in one client, missing in its sibling.**
- Doc line: README section "*What `pay()` promises (the rules of `sdk/float.mjs`,
  unchanged)* … **No redirects.** Requests go out with `redirect: "manual"` …".
- Package code: `new Request(input, { redirect: "manual", ...(init || {}) })` → correct.
- Sibling SDK code: `await fetchImpl(url, { ...init, headers })` → no option at all,
  so `fetch` follows the 302 **with the signed payment header attached**.
- Verified locally: node/undici strips `Authorization`/`Cookie` on a cross-origin
  redirect but re-sends custom headers (`X-PAYMENT` arrived at a different origin).
  Probe: `scripts/forwarded-header-redirect-probe.mjs`.
- Report as: Low/Info rule-not-implemented with a money edge (one authorization;
  the leaked authorization is only settleable to the merchant's own `payTo`).

**3. Two copies of one money conversion; one refuses, one rounds.**
- Strict copy: regex `^\d+(\.\d{1,6})?$` then `parseUnits(s, 6)`; another package
  refuses with `if (frac.length > decimals) throw`.
- Loose copy: `if (typeof amount === "number") return ethers.parseUnits(amount.toFixed(6), 6)`
  → `toUnits(1.0000001) === 1000000n`, `toUnits(4e-7) === 0n` (checked with `node -e`).
- The repo's own test said *"toUnits refuses what is not an amount rather than
  rounding it"* but only fed it the string `"1.0000001"` — the number path was untested.
- Report as: Low/Info, money but dust-bounded (≤ 0.5 atomic unit = 0.0000005 USDG).

**4. Tool renders a remote listing without its moderation flag.**
- MCP `find_services` filtered only on name/description/url; `grep -n approved` →
  no hit. Live `GET /merchants` returned entries with `"approved": false` (one with
  `url: https://example.com/`), while the tool description promised "services …
  that accept x402 payments". Paying one is still possible because the payer never
  consults the facilitator.
- Report as: trust-boundary, no direct money movement, bound = the payer's per-call
  and per-session caps.

**5. Anti-double-pay dedupe keyed on the raw URL string (money; one call paid twice).**
- Promise in the doc: "*a payment signed and not counted as paid is resent, never signed
  again, until its `validBefore`*" (P-1). Code: `const purchase = `${method} ${u.href}`;`
  and `const prior = outstanding.get(purchase);` — the map key is the raw href.
- What the key fails to normalise: the **fragment**, query order, trailing slash
  (host case and percent-encoding *are* normalised by WHATWG `new URL()`, and
  `checkTarget` ends with `return u;`, adding nothing). A fragment is never sent on the
  wire, so `https://api.x/pay#a` and `https://api.x/pay#b` are byte-identical HTTP
  requests that produce two keys → two authorizations → both settleable, because the
  nonce is per-signature random: `nonce: ethers.hexlify(ethers.randomBytes(32))`.
- Report as: money, bound = one extra call price per duplicate (per-call cap, default
  0.10 / ceiling 1.00) inside the session cap (5.00) — i.e. the documented
  "never signs again" promise defeated for a byte-identical request.

**6. A hardened transport the module builds but one tool does not use.**
- The module assembles the safe transport once — `const payFetch = fetchImpl ===
  globalThis.fetch && !allowLocal ? guardedFetch() : fetchImpl;` under the comment "*The
  real network goes through the rebinding-proof dispatcher*" — and the money tool also
  reads its body through `await X.readCapped(r.response)`.
- The listing tool still calls the raw one:
  `await fetchImpl(`${facilitator}/merchants`, { headers: {...}, signal: ... })` followed
  by `const data = await res.json();` → no rebinding-proof dispatcher, no
  `redirect:"manual"` (default is follow), no 256 KB cap, on the one path that ingests
  merchant-written text.
- Report as: Low/Info rule-not-implemented, no direct money (no signed header is sent);
  bound = unbounded body from a merchant-influenced listing. Ground it with the live
  response shape (see the probe commands below).

**7. "Single source of truth" comments that the repo itself contradicts.**
- Comment: "*USDG has 6 decimals on chain and the SDK speaks whole dollars … It lives
  here once: a second implementation that rounds differently is how $0.011666 becomes
  $0.012*" — one file later exports `toUnits` whose bigint/number meaning is the exact
  opposite of the other SDK module's `toUnits` and of the package's `toAtomicUsdg`
  (bigint = dollars × 1e6 there, bigint = raw units here, number = atomic units in the
  package). Same function name, three conventions, 1e6 apart.
- Proof that both are intended: two suites assert opposite results —
  `assert.equal(toUnits(7n), 7n);` vs `const dollars = (n) => toUnits(BigInt(n));`.
- Report as: Low/Info (unit/6-decimal risk), stating honestly that no single internal
  call path mixes the conventions — the loss needs an integrator to pass one file's
  number to the other's API. Do not inflate it to a live money bug.

## Dedup table format that kept the report honest

| id | doc claim | code reality | verdict |
|---|---|---|---|
| P-2 | session spend cap "counted when signed" | the counted field is merchant-written | new path around it (BOUNTY: "a larger bound … is a finding") |
| P-3 | "redirects are never followed (`@priors/x402`…)" | true in the package, false in `sdk/float.mjs` | new (other in-scope component) |
| P-8 | bodies capped at 256 KB | true in the package, not in `sdk/float.mjs` | same class as #2 — group, don't double-count |
| F2 | "never signs twice for one call" | held; only a URL-string-key alias remains | not reported (variation, not new root cause) |
| P-1 | "resent, never signed again, until its `validBefore`" | true for the same href; a fragment/query-order variant is a new key | reported as new, confidence ~65 |

Judgment call, recorded because two sessions disagreed: the URL-string key was first
logged as "a variation, not a new root cause", then reported as a finding once the
fragment case was spelled out (byte-identical request, two authorizations, both
settleable). Rule of thumb: report it when you can show the two requests are
**byte-identical on the wire** (fragment) — then the merchant genuinely gets the same
call twice and the doc's promise is broken. If the URLs differ in something the server
sees (path, query values), the reviewer will call it a different purchase: group it
under the same dedupe root cause and mark confidence lower rather than re-reporting.

Grouping matters: two instances of one root cause = one finding, and the report should
say so.

## Report skeleton per finding (the shape the user asked for)

```
title:            <bug> — <the money number it distorts>
file_line_or_url: path/to/file.mjs:308,318-319 (+ comparable/payer site)
quoted_evidence:  packages/...:318
                      const price = BigInt(r.requirement.amount ?? r.requirement.maxAmountRequired);
                  packages/...:256            <- the value actually signed
                      const price = BigInt(version === 2 ? req.amount : req.maxAmountRequired);
touches_money:    yes — per-call cap still holds (0.10 USDG default); documented
                  process cap (5 USDG) bypassed down to the wallet balance.
why_new:          not in SECURITY-v2 rows …; P-2 fixed the per-call case only …
confidence:       76
```

Then `notes` (method, what was checked and found CLEAN, dedup summary) and `probes_run`
(every command/URL actually executed, read-only).

## Commands that paid off

```bash
# verify line numbers at quote time (never quote from memory)
grep -n "requirement.amount ?? r.requirement.maxAmountRequired" packages/mcp/src/server.mjs

# read a dependency's real behaviour without installing anything
mkdir -p "$TMPDIR/x402vend" && cd "$TMPDIR/x402vend"
npm pack @x402/core@2.27.0 && tar xzf x402-core-2.27.0.tgz
grep -rn "getPaymentRequiredResponse" package/dist/esm | head

# runtime semantics
node -e 'for (const v of [1.0000001, 4e-7]) console.log(v, v.toFixed(6))'

# public read-only probes (no auth, no writes)
curl -s -m 20 -w "%{http_code}\n" https://facilitator.priors.trade/health
curl -s -m 20 https://facilitator.priors.trade/merchants | head -c 1200

# content search when a glob search returns 0 for an obviously present path
ls -R sdk bin scripts packages | head -60     # MSYS paths: /c/Users/<user>/...

# verbatim, line-numbered body when a read comes back as a dedup/summary stub
python -c "L=open('packages/mcp/src/server.mjs',encoding='utf-8').read().split(chr(10)); [print(i,'|',l) for i,l in enumerate(L[129:180],130)]"

# whole verbatim lines for a pattern (also proves two files disagree)
grep -n "toUnits(\|fromUnits(" bin/*.mjs scripts/*.mjs sdk/env.mjs
grep -rn "MAX_SPEND\|MAX_BORROW\|fetchImpl(\|guardedFetch" --include=*.mjs . | grep -v node_modules

# facilitator surface (read-only; shows what the MCP tool actually consumes)
curl -sS -m 20 "https://facilitator.priors.trade/supported"
curl -sS -m 20 "https://facilitator.priors.trade/merchants" | head -c 1500
```

Note for Windows/MSYS: `curl -o /tmp/x` silently fails to write (no such directory for
the native binary) — print bodies to stdout instead of writing files, and use
`C:/Users/<user>/...` paths when you must write.

## What was checked and found CLEAN (report these too, so they are not re-hunted)

- `dollarsToUnits` / `numberToPlain` merchant-side price parsing (trailing-zero strip is
  lossless; the `> 6 decimals` guard still holds).
- `toAtomicUsdg` / `formatUsdg` for 0, 1 unit, 1234500, negatives, 2-6 decimal padding.
- MCP `dollars()` refusing > 6 decimals; MCP private-address guard (loopback, private,
  link-local, CGNAT, IPv4-mapped, decimal/hex IP forms normalised by WHATWG URL).
- `borrowGap` / `settleLoans` / `repayLoan` bounds: `maxBorrow` checked against price
  before any tx, `max(shortfall, minLoan)`, 7-day term clamp, `NOT_CONTROLLER` guard.
- CLI refusing a private key on argv and scrubbing RPC URLs/keys from error output.

Re-confirmed in the follow-up session (do not re-hunt):

- The session caps hold end to end: `PRIORS_MAX_SPEND_USD` / `PRIORS_MAX_BORROW_TOTAL_USD`
  are enforced in `pay_url`, `borrow` and `repay`; the borrow inside `pay_url` is added
  to `session.borrowed`; the per-call cap cannot be exceeded because
  `amount = max(shortfall, minLoan)` is always tested against it before the tx.
- The dedupe/resend path does not double-count the session total (the increment sits in
  the sign branch only, `// counted when signed`), and a resend that succeeds deletes the
  outstanding entry.
- `readCapped` on the money path, `redirect:"manual"` in the payer, the unknown-fields
  filters in `pickV1Requirement` / `pickV2Requirement` (asset, payTo isAddress, exact
  scheme, network), and `settleLoans`' `NOT_CONTROLLER` guard are all present and correct.
- `find_services` renders listing fields one-line, https-only, inside a per-call random
  fence with `FENCE_RE` stripping forged fences; `payTo` there is validated with
  `ethers.isAddress`. The only gap on that tool is the transport/body cap (template 6).

Naming these explicitly in `notes` is what stops the next session (or the parent agent)
from re-deriving the same negatives.
