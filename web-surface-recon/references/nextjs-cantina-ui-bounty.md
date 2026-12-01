# UI-bounty programs on Cantina (Next.js) + the Monad claim-flow case

Case: **Monad.xyz UI bounty** on Cantina (`cantina.xyz/bounties/a3806410-4f70-4023-8b29-103ddbd5b8a3`),
targets `app.monad.xyz` / `monad.xyz` / `deltav.monad.xyz` (2026-09-29). Everything below was done with
raw `urllib` + regex — no browser, no headless, zero active testing of the app.

## 1. The bounty page IS the program document — parse its flight payload

Cantina program pages are Next.js App Router. The rendered HTML is thin; **all** program data (scope,
reward tiers, deposit, rules, changelog) sits in the RSC/flight payload as **double-escaped JSON** inside
`self.__next_f.push([1,"…"])` chunks. Plain text-stripping (the HackenProof/SSR recipe in
`program-and-contact-discovery.md` Step 7) returns nothing useful here.

```python
s, html, hd = req(f"https://cantina.xyz/bounties/{bounty_id}")     # browser-ish UA
# unescape flight payload -> greppable JSON
p = html.unescape(html).replace('\\"', '"').replace('\\\\n', '\n').replace('\\\\u0026', '&')
for key in ("assetGroups", "submissionFee", "findingsCount", "kycRequired",
            "totalRewardsPot", "severityRewards", "changelog", "startDate", "currency"):
    i = p.find(f'"{key}"')
    if i >= 0: print(key, p[i:i+600])
```

Fields that mattered (quote them verbatim into `program_context/<slug>.txt`):

- `submissionFee: 30.00` — **a deposit is required to submit**. Banner said *"Deposit required $30"*.
  Cantina's own material: the fee is **refunded upon validation of a legitimate bug**. Surface this to the
  user *before* they invest a hunt — for a zero-capital hunter it is a hard gate (≈$30 USDC upfront).
- `severityRewards` — Critical/High/Medium only ($30,000 / $10,000 / $2,500); Low is unrated.
- `findingsCount: 198` — competitive program, duplicates are the main risk → verify novelty early.
- `assetGroups[].assets[]` — the authoritative in-scope list, **including per-asset test constraints**:
  `deltav.monad.xyz` carried *"Do not test against production. Use the staging environment instead:
  https://deltav-new.vercel.app/"* and *"Automated scanners such as DAST tools aren't allowed."*
  A staging URL handed to you by the program is the one place active testing is unambiguously allowed.
- OOS clause that shapes the whole hunt: `Privy.io` and `fun.xyz` are excluded **"unless reported to them
  first AND there is a clear impact to an in-scope asset"** — so a Privy-misconfig bug in the target's
  *integration* is still in play; a Privy-platform bug is not.

### The long `instructions` text has a length-prefixed marker

Flight carries long strings as `21:T<hexlen>,<content>` (row id, `T` = text, **hex** byte length). After
joining the `push` chunks, find the instructions row by regex on the marker or just search a distinctive
phrase:

```python
m = re.search(r'\b[0-9a-f]{2,6}:T', p)          # then read the hex length to slice exactly
i = p.find("Reward Eligibility")                # or jump straight to a known heading
print(p[i:i+3000])
```

That text is where the real constraints live (payout mechanics, KYC, conflict-of-interest, prohibited
behaviour). Monad's carried: payouts are handled by the foundation **directly**, denominated in USD, paid
in USDC or MON, and *"requires an invoice to be received via email for each payout"* → **even a
platform-only program still has an email touchpoint**, which matters for a user whose standing policy is
email-only submission. Reporting window: *"as soon as possible… ideally within 24 hours"*. Severity
examples name the payable classes outright (claim auth bypass before an airdrop event, duplicated claims,
user-data leak) — read them as the program telling you where the money is.

## 2. Scope masking vs the asset table

`cards.monad.xyz` was live, interesting, and **not in the asset list**. Programs often add a catch-all:
*"If you discover a vulnerability in any component not explicitly listed but which poses a risk to user
funds, user data, or system integrity, you may submit it for consideration."* That clause covers it — but
say so explicitly in the report/notes instead of assuming, and check whether the subdomain is the *same
product* as an in-scope asset (here `app.monad.xyz/cards` and `cards.monad.xyz` are two halves of one
campaign feature).

## 3. Reconstructing a wallet claim flow from the client bundle

For a Next.js App Router target, the app-logic chunk is the `app/page-*.js` file (small, e.g. 18 KB —
that is where the real flow lives; the big chunks are vendor SDKs). Mining recipe:

```python
refs  = sorted(set(re.findall(r'/_next/static/[^"\']+\.js', html)))
names = {u.split("/_next/static/")[-1] for u in refs}
for _ in range(3):                          # expand via chunk-map strings
    new = {m for n in names for m in re.findall(r'static/chunks/([a-zA-Z0-9_\-~.]+\.js)', blob[n])}
    names |= {x for x in new if x not in names and len(x) < 45}
# then grep every landed chunk
re.findall(r'fetch\(\s*["\'](/api/[^"\']+)["\']', all_js)      # endpoints
re.findall(r'(signTypedData|verifyingContract|chain_id|primaryType)', all_js)
```

What it produced on Monad Cards (7 days of hand-reversing collapsed into one pass):

```
POST /api/sbt/prepare   credentials:"include"  body {wallet_address}
  -> {claimant_address, tranche_id, contract_address, chain_id, domain, types, message}
signTypedData(domain, types, primaryType:"Claim",
              message {trancheId,claimant,receiver,deadline}, {address: claimant_address})
POST /api/sbt/claim     credentials:"include"  body {wallet_address, guard_color, signature, deadline}
```

Constants lifted straight from the bundle: contract `0x0636…5C71`, `domain.name "MonadCard"`,
**`chain_id: 10143` = Monad TESTNET** (mainnet is 143 — never assume the deployment you see on a `.xyz`
front is mainnet), grade list `["OG","Big Poster",…]`, `user_role` 1–17 buckets.

Design note worth recording (it is a *hint*, not a finding): the client signs **with the server-supplied
`claimant_address`**, and the app's own error string admits *"the signed-in account may not own the
claimant wallet"* → the walk-up-the-claim-path bug class is exactly *who gets assigned as claimant, and
who may pass that address to `signTypedData`*. That is where a Critical claim bypass would live; the
client code cannot answer it, the server's `/api/sbt/prepare` can.

## 4. A QA/mock harness shipped in the production bundle is NOT automatically a claim bypass

The Monad Cards bundle contained an entire internal debug panel plus cookie-driven mocks:
`mock-auth-state`, `mock-user-id`, `mock-role`, `mock-sbt-status` (`eligible|claimed|ineligible`),
`mock-claimed`, `mock-real-claim`, `claim-mode`, buttons *"Trigger Mint"* / *"Check claimant wallet"* /
*"Real claim (on-chain) — off = simulate"*, and a link to `/api/draft/disable` ("Exit Draft Mode").

This looks like a Critical (client-trusted eligibility for an airdrop claim). **Verify before writing
anything** — replay the same request twice, once clean and once with the mock cookies set:

```
POST /api/sbt/prepare  {"wallet_address":"0x…0001"}          -> 401 {"error":"Not authenticated with Twitter"}
POST /api/sbt/prepare  + Cookie: mock-auth-state=authenticated; mock-sbt-status=eligible; mock-user-id=1; mock-role=a
                                                             -> 401 {"error":"Not authenticated with Twitter"}
GET  /api/sbt/claim -> 405        GET / -> 200, no draft cookie, no draft banner
```

Identical 401 ⇒ the mock layer is **client-side QA tooling only**; the server still requires the OAuth
session. Record it as a tested negative ("harness leaks into production bundle = info at most") and do
**not** file it as an auth bypass. Same discipline applies to any `mock-*`/`debug`/`simulate` switch you
find: identify which layer consumes it before assigning severity.

## 5. What a fast passive pass on a big Next.js app yields

- `sitemap.xml` is the cheapest route inventory: 645 URLs, doubling because of locale mirrors (`/`, `/zh`,
  `/ko`) — dedupe by stripping the locale prefix. Feature map fell out immediately (`/cards`, `/agents`,
  `/agents/api-hub`, `/rewards`, `/app-hub/<dapp>`, `/app-hub`).
- Zero `/api/` literals across ~150 landed chunks ⇒ the app is a client-rendered shell over third-party
  APIs + RPC; its own surface is **client logic and wallet flows**, not REST routes (see
  `program-and-contact-discovery.md` Step 10 — absence of literals is not absence of surface).
- **CSP is a dependency disclosure**: `frame-src auth.privy.io` (auth vendor), `bridge.withpersona.com`
  (KYC), `api.moonpay.com` (on-ramp), fun.xyz, PostHog/Sentry, plus one odd first-party-ish host
  (`proxy-mn.gmonads.com`) that never appeared in any chunk — a lead, not a finding.
- No source maps (`*.js.map` → 404) and no `/api/*` on the origin ⇒ plan for bundle-only static analysis.

## 6. Other in-scope shapes seen here (for later passes)

- `deltav.monad.xyz` + its staging twin `deltav-new.vercel.app`: Next.js + **Privy** (the `/api/v1/*`
  passwordless / siwe / oauth / mfa handler list in its chunks is Privy's client SDK, not the app's API —
  do not report those paths as the target's endpoints). Data ("Startups · Programs · Moonshots ·
  Contributors · Investors") loads client-side; find the data source before building an account.
- `monad.xyz` (marketing) and the repo `github.com/category-labs/monad` with a `SECURITY.md` pointing at
  `security@category.xyz` for *"other security-related reports"* — that is the **codebase** policy, not the
  UI bounty's. Keep the two channels separate in notes so you never file a UI bug to the client repo.
