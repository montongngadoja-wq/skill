---
name: bb-playbook
description: "Complete bug bounty hunting playbook: Recon → Analyze → Exploit → Report pipeline with target lists, severity scales, and operational checklists. Includes self-hosted crypto bounty master lists."
version: "1.0"
tags: [bug-bounty, security, recon, exploit, report, web3, smart-contract, hackerone]
triggers:
  - bug bounty
  - hunting
  - recon target
  - vulnerability report
  - pentest
  - bounty program
  - security audit
  - exploit PoC
linked_files:
  - references/all-self-hosted-crypto-bounties.md
  - references/cmc-20-200-bounties.md
  - references/master-defi-bounties.md
  - references/ripio-trade-recon.md
  - references/gnoland-gnolang-audit.md
---

# BUG BOUNTY PLAYBOOK — Recon → Report (Complete Workflow)

A self-contained operational guide for hunting, validating, and reporting
security vulnerabilities across web/API, Web3 (smart contracts/dApps), and
infrastructure targets. Written for an agent that needs to run the full
pipeline end-to-end without external context.

---

## 0. Mindset & Non-Negotiables

1. **Working PoC > theory.** A runnable exploit beats a description every time.
2. **Never fabricate results.** Real tool output or an honest blocker.
3. **Recon is not a finding.** Discovering an endpoint, config file, or API path
   is reconnaissance — not a vulnerability. Don't let discovery adrenaline
   skip validation.
4. **Validate before you claim.** Never call something "critical" until a full
   checklist passes (see §6).
5. **Read the program policy BEFORE hunting.** A technically-valid bug can still
   be non-rewardable (see §9 pitfalls).
6. **Impact bar first.** If you can't demonstrate real exploitation (data leak,
   auth bypass, ATO, RCE, financial loss) within ~15 minutes, drop it and pivot.

---

## 1. The 6-Phase Pipeline

```
SCOPE → RECON → ANALYZE → VERIFY/EXPLOIT → REPORT → TRIAGE
```

| Phase | Goal | Output |
|-------|------|--------|
| 1. Scope | Lock target + rules | target map + initial hypotheses |
| 2. Recon | Map full attack surface | asset inventory + prioritized candidates |
| 3. Analyze | Form attack hypotheses | ordered hypothesis list |
| 4. Verify/Exploit | Prove with PoC | verified exploit + evidence |
| 5. Report | Write pass-triage submission | submission-ready report |
| 6. Triage | Handle responses | accepted / disputed / deduped outcome |

---

## 2. SCOPE — Lock the Target & Rules

- Confirm the asset is **in-scope** for the program policy (in-scope / out-of-scope list).
- **READ THE FULL OOS/EXCLUSION LIST** before ANY research begins. Check for:
  - Explicitly excluded vuln classes (CORS, rate-limit, brute-force, host header, etc.)
  - "Not considered vulnerabilities" sections
  - Technology-specific exclusions (e.g. "TLS configuration", "cookie flags")
- If your intended angle appears ANYWHERE in the exclusion list → abandon immediately.
- Verify the program actually offers rewards (not just a VDP/disclosure policy).
  A SECURITY.md with only "report to email" and no reward mention = NOT a bounty.
  Check: X/Twitter announcements, blog posts, and community channels for bounty
  announcements that may not be reflected in the repo's SECURITY.md.
- Map the target: what it does, data flows, trust boundaries.
- Quick threat model: what's valuable, who are the actors.
- **Read the OOS (out-of-scope) list before any recon.** A well-written OOS tells
  you which finding classes are dead-on-arrival (e.g. "information disclosure
  without exploit" kills all source-map / version / error-message angles).

**Finding fresh programs (H1 directory enumeration via GraphQL):**
Use this to surface newly-launched paid programs (fewer hunters = lower dupe risk).
The schema is picky — this exact shape works (variables form + cursor pagination):

```python
# POST https://hackerone.com/graphql  (no auth needed for public directory)
query = ("query D($where:FiltersTeamFilterInput,$first:Int,$after:String){"
         "teams(first:$first,after:$after,where:$where){"
         "pageInfo{hasNextPage endCursor} "
         "edges{node{handle name launched_at started_accepting_at}}}}")
variables = {"where":{"_and":[{"submission_state":{"_eq":"open"}},
             {"offers_bounties":{"_eq":True}}]},"first":100,"after":cursor}
# headers: Content-Type: application/json, a real browser User-Agent
# paginate on pageInfo.endCursor; sort results by launched_at DESC client-side.
```

Schema gotchas (all cost a round-trip if you guess): there is NO `second_order_by`
arg; `orderBy` only accepts `last_invitation_accepted_at | reports_submitted_by_user
| valid_reports_submitted_by_user | bounty_earned_by_user` (NOT `launched_at`/
`started_accepting_at` — sort those client-side); `submission_state._eq` takes the
enum value `"open"` only inside the `variables` object, not inlined in the query
string. ~225 open+paid programs return across ~3 pages.

**Enumerating fresh programs (HackerOne directory via GraphQL):**
To find newly-launched bounty programs, hit `POST https://hackerone.com/graphql`
(unauthenticated works). Use the **variables** form — inline enum literals fail:
```graphql
query D($where: FiltersTeamFilterInput,$first:Int,$after:String){
  teams(first:$first,after:$after,where:$where){
    pageInfo{hasNextPage endCursor}
    edges{node{handle name launched_at started_accepting_at offers_bounties submission_state}}}}
```
Variables: `{"where":{"_and":[{"submission_state":{"_eq":"open"}},{"offers_bounties":{"_eq":true}}]},"first":100,"after":null}`
Gotchas (all learned the hard way):
- `order_by` does NOT accept `launched_at`/`started_accepting_at` — only
  `last_invitation_accepted_at`, `reports_submitted_by_user`, etc. **Sort by
  `launched_at` client-side after fetching** (DESC = freshest first).
- `teams` has no `second_order_by` (it's `secure_order_by`), and no top-level
  `filter` arg — scoping goes in `where`.
- Enum values (`submission_state`, `offers_bounties`) MUST come via `$variables`,
  not inline in the query string, or you get `invalid value`/`expected type` errors.
- Paginate with `pageInfo.endCursor` → `after`; dedupe by `handle`. ~225 open
  bounty programs total as of 2026-08.
- `structured_scopes_search` returns a `DocumentUnion` — you can't select fields
  directly on it without an inline fragment; simplest path for scope is the
  per-program JSON endpoint below, not this GraphQL field.

**Fetching the policy programmatically:**
- HackerOne per-program: `curl -sk "https://hackerone.com/<handle>?type=team" -H "Accept: application/json"`
  → JSON with full `policy` markdown + flags (`only_cleared_hackers`, `rejecting_submissions`, `offers_bounties`).
- YesWeHack: `curl -sk "https://api.yeswehack.com/programs" -H "Authorization: Bearer ***
  → `{pagination, items}`; per-program scope at `/programs/<slug>` (no `/api/v1/` prefix).
- Parse the policy for: "bypasses" sections, explicit OOS lists, reward ranges,
  and gates that block submission entirely.

---

## 3. RECON — Map the Full Attack Surface

Order: **passive → active → targeted.** Passive doesn't touch the target directly.

### 3.1 Passive Recon (no direct contact)
- **Certificate Transparency** — crt.sh, Censys → subdomains from certs.
- **DNS & WHOIS history** — passive DNS, old/forgotten assets.
- **Search dorking** — `site:`, `inurl:`, `filetype:` for exposed files.
- **Wayback/archives** — historical endpoints & parameters still alive.
- **Public repos** — GitHub/GitLab for leaked secrets, TODO comments, configs.
- **ASN & IP ranges** — map org IP blocks from public data.

### 3.2 Active Enumeration
- **Subdomain enumeration** — brute-force + resolve; verify liveness.
- **Port/service discovery** — open ports + version banners.
- **Content discovery** — hidden dirs/endpoints via wordlists (start small, scale).
- **Parameter discovery** — hidden params (arjun, param-miner).
- **Crawling/spidering** — map app flow, forms, JS endpoints, frontend API calls.
- **JS analysis** — parse JS for endpoints, API keys, feature flags, logic.
- **Source map extraction** — unpack `.js.map` to recover original source.
- **Swagger/GraphQL** — `/swagger.json`, `/api-docs`, GraphQL introspection.
- **`.git` / `.env` hunting** — exposed repos, env files, backups.

### 3.3 Attack Surface Mapping

| Aspect | What to record |
|--------|----------------|
| Entry points | all endpoints/params accepting user input |
| Auth surface | login, password reset, SSO, tokens, session mgmt |
| Roles & tenancy | access levels, multi-tenant boundaries |
| Sensitive data | where money/PII/secrets flow |
| Tech stack | frameworks, versions, deps (for known CVEs) |
| Trust boundaries | where data crosses trust zones |

### 3.4 Prioritization (rank by)
1. **High-value functions** — payments, auth, uploads, admin panels, internal APIs.
2. **Complexity** — new/complex features are more fragile.
3. **Trust boundaries** — role/tenant/user transitions = IDOR/authz goldmine.
4. **Forgotten assets** — old subdomains, leaked staging, deprecated API versions.

### 3.5 Quick Viability Gate (before deep recon — 5 min max)

1. **CDN/WAF check** — curl the main domain + API:
   - 403 "Just a moment..." / "Access Denied" → Cloudflare/Akamai block.
   - Empty body / redirect / HTML shell → SPA or framework.
   - Both main + API blocked → skip unless a browser bypass works.
2. **API pulse** — probe `/api/v1/ /api/ /graphql /rest/v2/ /occ/v2/`:
   - All 404 → API on different host/path.
   - All 403 → auth-gated, need credentials.
   - All 401 → need API key.
   - All 200/404 with real data → full recon.

**Decision matrix:** CF/Akamai on all + browser blocked → DROP. Geo-blocked → DROP.
API accessible → focus there. All 401 → need key. Full data → recon deep.

---

## 4. ANALYZE — Vulnerability Classes

Match each candidate to a class; trace input → processing → sink.

### 4.1 Web / API (priority order by payout)
- **IDOR / BOLA** — broken object-level auth: swap an ID/param to read/modify
  another user/tenant's resource. The single highest-payout web class.
- **Authentication bypass** — JWT manipulation (`alg:none`, weak secret, `kid`),
  OAuth flow abuse, session forging, password-reset logic flaws.
- **Privilege escalation** — vertical (user→admin) and horizontal (user→user).
- **Business logic** — flawed state machines: skip a payment step, negative
  quantity, race conditions (TOCTOU), free-tier abuse, coupon/points logic.
- **Injection** — SQLi, NoSQLi, SSTI, command injection, LDAP, XPath.
- **API query-DSL / JSON-body injection** — endpoints that translate a JSON query object into a search-engine DSL (Elasticsearch/OpenSearch) can be mapped without source via the error-oracle method: naive-concat detection (`"` in string fields → MalformedJsonException carrying a JSON path), column oracle for the concat template, type-confusion ClassCastException class-path leaks, and operator/field whitelist enumeration. See `references/api-query-dsl-testing.md`.
- **SSRF** — server-side request forgery to reach internal services / cloud metadata.
- **File access** — LFI/RFI, path traversal, arbitrary file read/write, XXE.
- **XSS** — stored/reflected/DOM; only valuable if chained to session theft/CSRF.
- **Open redirect** — only rewardable when chained (OAuth token theft).
- **CORS misconfig** — only with real impact (reflected Origin + credentials + sensitive data).
- **Upload** — arbitrary file upload → RCE via shell/extension bypass.
- **CSRF** — only on state-changing endpoints with real impact.

**Detection rule for authz bugs:** every place a request carries a user-scoped
identifier (id, uuid, account_id, tenant_id) is an IDOR candidate. Test it with
a second account's identifier.

### 4.2 Smart Contract / Web3
- **Reentrancy** — external call before state update (CEI violation).
- **Access control** — missing `onlyOwner`/role check, signature replay, merkle bypass.
- **Arithmetic** — overflow/underflow, rounding (div-before-mul), precision loss.
- **Oracle manipulation** — spot-price / TWAP manipulation, stale feeds.
- **Flash-loan attack surface** — any price derived from AMM balances.
- **Upgrade/proxy bugs** — storage collision, uninitialized proxy, bricking.
- **Cross-chain** — message replay, validation gaps, finality races.
- **Token edge cases** — fee-on-transfer, rebase, weird decimals, hook reentrancy.
- **Governance** — flash-loan voting, timelock bypass, multisig edge cases.
- **MEV** — sandwichable swaps, liquidation without incentive checks.

**Web3 exploit must be proven with a Foundry/hardhat fork test — never blind mainnet.**

**Gnolang / gno.land realms (GnoSwap etc.):** these are NOT Solidity — realm model,
`cross(rlm)` frames, versioned `v1/` impl dirs behind proxies, int64 + u256 Q128
math instead of uint256. The port re-implements Uniswap-V3 invariants by hand, so
bugs live in the X128 accumulator math and snapshot-history lookups, not the design.
See `references/gnoland-gnolang-audit.md` for defensive patterns to skip and the
specific hot spots to attack.

---

## 5. VERIFY & EXPLOIT — Prove with PoC

- Confirm hypotheses with **minimal but complete** reproduction steps.
- Every step reproducible without guessing.
- Document each step precisely (curl commands, not prose).
- For on-chain: simulate on a fork before any real execution.
- **Run the PoC script end-to-end before delivering it** — an unexecuted script is theory; execute it and paste its real output into the report as evidence.

### Smart-contract evidence ladder (weakest → strongest)
1. **Source re-fetch + hash-compare** — prove live code = analyzed code.
2. **Dispatch check** — confirm the vulnerable function is reachable.
3. **Fork simulate** — execute in a no-state-change harness.
4. **Control-variant test (killer)** — same exploit on the FIXED variant must revert.
5. **Math/accounting proof** — compute invariants (k_new vs k_old, balance deltas).
6. **Severity honesty** — if exploitability depends on preconditions, grade down.

---

## 6. VALIDATE — God-Eye Judgment (before claiming ANY finding)

**Never say "finding" / "critical" until all checks pass. Frame results as
"God-Eye Verdict": clear pass/fail with reasoning.**

### Checklist (every time)
```
□ Exposed WITHOUT auth? (if auth required → state it upfront)
□ Internal/private data, or public-by-design? (client-side config = PUBLIC)
□ Exploitable by an external attacker without privileged access?
□ Documented/acknowledged behavior? (= accepted risk, not vuln)
□ Compensating control exists? (rate limit, server-side validation, upstream guard)
□ Does IMPACT match SEVERITY? (match exactly, don't inflate)
```

### Common False Positives
| Found | Reality | Verdict |
|-------|---------|---------|
| Remote config w/ server URLs | client-side config fetch | NOT A VULN |
| API docs requiring auth | working access control | NOT A VULN |
| `__NEXT_DATA__` page props | SSG/SSR public data | check for real secrets |
| JS bundle w/ API routes | client code, always public | NOT A VULN |
| GraphQL "not authenticated" | working auth gate | need credential |
| Verbose error w/ internal codes | fingerprinting | INFO (excluded) |
| WAF bypass reaching public pages | no protected data behind | NOT A VULN |
| Source maps / version banners | info disclosure only | Category 7 (rejected) |

### Severity Scale
| Severity | Definition | Requires |
|----------|-----------|----------|
| Critical | fund loss, consensus failure, RCE (no preconditions) | external attacker, no auth, direct impact |
| High | significant breach, auth bypass w/ material harm | clear attack path |
| Medium | specific conditions, limited scope | may need auth/chaining |
| Low | minor bugs, non-sensitive info | low real-world impact |

---

## 7. REPORT — Structure That Passes Triage

### Structure
1. **Title** — `[Class] in [component] allowing [impact]`.
   Example: "IDOR in /api/v2/invoices allows cross-tenant invoice access".
2. **Summary** — 2–3 sentences: what, where, why it matters.
3. **Severity** — rating + CVSS vector + impact argument.
4. **Steps to Reproduce** — numbered, precise, no guessing.
5. **Proof of Concept** — request/response, screenshots, or script.
6. **Impact** — real business/user impact + realistic attack scenario.
7. **Remediation** — actionable fix for the dev team.
8. **Supporting material** — references, environment, timestamp.

### CVSS v3.1 quick reference
- **AV** N/A/L/P · **AC** L/H · **PR** N/L/H · **UI** N/R · **S** U/C · **C/I/A** N/L/H
- Ranges: 0.0 None · 0.1–3.9 Low · 4.0–6.9 Medium · 7.0–8.9 High · 9.0–10.0 Critical

**Example impact argument:**
> "High (CVSS 8.1 / AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N). An attacker with a basic
> account can read and modify other tenants' invoices without victim interaction."

### Template
```
# [Class] in [component] — [impact summary]

## Summary
[2–3 sentences]

## Severity
[Rating] — CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_ (score _)
[1–2 sentence impact argument]

## Steps to Reproduce
Prerequisites: [setup]
1. ...
2. ...

## Proof of Concept
[request/response/screenshot/script]

## Impact
[realistic attack scenario + business impact]

## Remediation
[actionable fix]

## Notes
[environment, timestamp]
```

### Screenshot standards
- Include the **URL bar** in every screenshot.
- Annotate the **vulnerability point** — don't bury it in raw JSON.
- **MUST be from the live website** — never `localhost`/`file://`/locally-generated HTML.
  Triagers reject local replicas even if the data is identical.
- If the browser can't load the live page (WAF), use `curl` terminal output as
  evidence and say so upfront.

### Traits of accepted reports
- 100% reproducible from written steps.
- Impact explained from business perspective.
- Neutral & professional — no hype, no threats.
- One bug per report (unless interdependent chain).
- Sensitive data redacted.

---

## 8. TRIAGE & FOLLOW-UP

- **Dedup before submitting** — check changelogs/advisories/known patterns.
- **More info requested** → provide clearer steps/artifacts.
- **Severity dispute** → argue with concrete scenarios + CVSS vector; accept when wrong.
- **Duplicate** → ask for clarification; surface new impact angles.
- **Timeline** — coordinated disclosure; don't publish before authorized/patched.

---

## 9. PITFALLS — What Gets Rejected (learned from real submissions)

### The No-Chase Rule
Info disclosure alone (source maps, version banners, internal URLs, cookie names,
swagger docs) is **NOT a valid finding** on most programs → "Category 7:
information disclosure without demonstrated exploitation."

**Exploitation checklist (all must fail → drop & pivot):**
- [ ] Access another user's data? (IDOR)
- [ ] Execute code/commands? (RCE/SSTI/SQLi)
- [ ] Take over an account? (ATO/session)
- [ ] Read server files? (LFI/traversal)
- [ ] Reach internal services? (SSRF confirmed)
- [ ] Manipulate financial flows? (price/quantity)

### WAF / security-product bypass ≠ finding
A WAF/CDN/method bypass that merely reaches pages is NOT a finding until chained
to real impact (data/RCE/ATO). Security-product programs often explicitly mark
"bypasses" as Informative in their policy. **Read the bypass section before hunting.**

### CORS misconfiguration (frequently excluded)
Many programs explicitly exclude CORS from scope even when the misconfiguration is
technically severe (reflected Origin + credentials + all methods). Common phrasing:
- "CORS configuration"
- "Cross-origin resource sharing misconfiguration"

**Before investing ANY time on CORS angles**, ctrl-F the OOS list for "CORS". If
present, kill the angle immediately — even a textbook reflect-any-origin +
credentials:true + full-method preflight will be rejected as OOS.

If CORS IS in-scope, the bar for acceptance is high:
- Must demonstrate exfiltration of SENSITIVE data (not just public market data)
- Must prove impact beyond "policy is wrong" — show real ATO/data theft chain
- Preflight allowing Authorization header + write methods (POST/PUT/DELETE) upgrades
  severity to High/Critical only if an auth'd endpoint actually mutates user state

### Rate-limit / brute-force (near-universal OOS)
>80% of programs exclude rate-limit findings. Common exclusion phrasings:
- "finding alternatives rate-limits or the non-existence of rate-limits"
- "systematic testing attacks"
- "brute force attacks"

A finding like "rotating IP bypasses per-IP rate-limit on login" is THEORETICAL —
every endpoint is brutable with unlimited IPs. Programs know this and exclude it.
**The ONLY way rate-limit adjacent work gets paid:**
- Chain to real ATO: brute 4-digit OTP → prove account takeover with victim email
- Chain to real data: enumerate all users via timing without lockout
- Demonstrate the bypass enables something the program explicitly cares about

If the OOS mentions rate-limit OR brute-force → kill the angle immediately.

**OAuth 2.0 ROPC / password grant trap:** The Resource Owner Password Credentials
endpoint looks like a juicy target (direct password submission → brute-force surface).
But its most obvious attack angles (credential stuffing, brute-force, IP-rotation
bypass of per-IP rate-limit) land squarely in the rate-limit/brute-force exclusion
on almost every program. Unless you can chain to a REAL ATO (e.g. brute 4-digit OTP
→ proven takeover), don't invest time here. The "IP rotation bypasses rate-limit"
finding is THEORETICAL by definition — programs know this and exclude it explicitly.

### OOS pattern: "information disclosure without exploit"
Many mature programs (exchanges, fintech) write this into OOS word-for-word. If the
OOS lists it, source-map/version/error-message findings are dead — kill immediately.

### 2-strike rule
Don't retry the same failing approach more than twice. After ~10 min of failed
exploitation on one finding, or 6+ failed exploitation paths, stop and pivot.
Report "no exploitation path" and hand the decision to the operator.

### Time-box hard
1 target × 8 hours deep > 9 targets × 15 minutes shallow. But when a target is
exhausted, pivot — don't hunt for the 7th exploitation path.

### Signals to abandon
- 3+ endpoints return identical 401/403.
- Token/secret in source is a redacted placeholder.
- Consistent error format with no info leakage.
- Source maps contain only auto-generated code.
- 4+ targets in a row are dead ends → revisit program selection.
- Program OOS explicitly names your finding class (CORS, rate-limit, etc.)
  → no amount of technical quality will override a policy exclusion.

### Bounty vs VDP (Vulnerability Disclosure Program) — know the difference
A VDP (SECURITY.md with "report here" + no reward language) is NOT a bounty.
Spending time on VDPs = unpaid work. Before committing to a target, verify:
- Explicit reward amounts OR "will be compensated" language exists
- Check X/Twitter, Medium, Discord for bounty announcements (some projects
  announce bounties only on social media, not in their repo SECURITY.md)
- "We intend to reward" or "discretionary reward" = risky but possible
- No mention of payment anywhere = VDP only, skip for bounty hunting

---

## 10. Tooling (standard arsenal)

**Recon:** subfinder, amass, assetfinder, httpx, waybackurls, gau, katana, gospider,
nuclei (templates), ffuf, gobuster, feroxbuster, arjun, param-miner.

**JS/bundle analysis:** source-map-unpack, linkfinder, secretfinder; read `config.js`
and `__NEXT_DATA__` first (they leak API base URLs and runtime keys).

**Web exploit:** sqlmap, commix, XXEinjector, ysoserial, Burp Suite.

**Web3:** Foundry (forge/cast/anvil), Hardhat + ethers, Slither, Aderyn, Mythril,
Echidna/Medusa (fuzz), evm.codes, Tenderly (simulation).

**Cloudflare bypass:** patchright + headed + Xvfb (see `cloudflare-bypass` skill);
residential proxies for curl (datacenter IPs get blocked).

**Solana on-chain:** solana CLI, anchor-cli, solana-verify, `solana account <addr>`,
Solscan/Explorer for IDL/instruction decode, local-fork via `solana-test-validator --clone-upgradeable-program`,
anchor IDL extraction, Rust decompilation (sol-decompiler, ghidra-solana).

**Crypto exchange API testing:** residential proxy (DataImpulse) to bypass CF rate limits;
WebSocket (`websocket-client`) for orderbook/trade channel enumeration;
HMAC signature reconstruction from Redoc/OpenAPI specs.

---

## 11. One-Line Execution Summary

```
Read policy/OOS → passive recon → active enum → map attack surface →
prioritize (payments/auth/uploads/IDOR) → hypothesize per vuln class →
prove with minimal PoC → god-eye validate → CVSS + impact →
structured report → dedup check → submit → follow triage.
```

**The goal is a working exploit that passes triage and gets paid — not a list of
things that look interesting.**

---

## 12. Exchange / Auth-Layer Attack Patterns (learned from Ripio Trade)

### WebSocket channel enumeration
1. Connect to WS endpoint (often `wss://ws.<domain>`)
2. Send `{"method":"subscribe","params":["PAIR@channel"]}` — note error variants:
   - "Invalid method" → wrong message format
   - "Invalid topic" → right format, wrong channel name
   - "No subscription found" → need to subscribe first
3. Brute channel names: `level2`, `level_2_with_users`, `book`, `trades`, `ticker`
4. If `level_2_with_users` or similar exposes user UUIDs → info disclosure finding

### Registration endpoint abuse
- POST `/register` with existing email → check if:
  - Returns error "email exists" (safe)
  - Returns 201 + new UUID (duplicate account creation = business logic bug)
- Login error differentiation = user enumeration:
  - "Email not confirmed" = account exists + correct password (PASSWORD ORACLE)
  - "Invalid credentials" = wrong password OR non-existent
- Duplicate registration + confirmation email → Account Pre-Hijacking angle

### HMAC API signature bypass
- Many exchange APIs sign only the body, NOT query params
- If a private endpoint filters/scopes by query param → signature scope bypass
- Test: add query params to signed requests, observe if backend respects them

### Residential proxy rotation for auth testing
- CF rate-limits hit after ~5 requests to auth endpoints within 30s
- Use DataImpulse format: `http://user__cr.COUNTRY;sessid.ID:pass@gw.dataimpulse.com:823`
- Rotate `sessid` per batch to get fresh IPs
- Wait 35s+ between batches if rate-limited directly

---

## 13. Superteam Earn / Competition Bounties

### Key differences from traditional bug bounty
- Winner-takes-all (1st place only) — not tiered payouts
- Crowded (100+ submissions common) — need differentiation
- Deadline-driven — no "submit anytime"
- Judging is subjective (clarity, quality of fix, impact assessment)

### Assessment checklist before committing
- [ ] Prize vs effort ratio ($2k for smart contract audit = low)
- [ ] Submission count already (>100 = very competitive)
- [ ] Source code available? (no source = skip)
- [ ] Complexity of target (privacy/ZK/mixing = high vuln surface)
- [ ] Your edge (domain expertise, tooling, fresh eyes)

### Submission quality differentiators
- Fork-test PoC (not just theoretical analysis)
- Clear reproduction steps with exact program instructions
- Impact quantified in USD terms
- Suggested fix with code diff