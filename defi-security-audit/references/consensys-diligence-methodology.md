# Consensys Diligence — Methodology (Study + Practice)
# Source: 152+ public reports, 5 deep-dives, Monetrix practice audit
# Updated: session 2 (Denaria 2, cETH, USDi, Scribble advanced, contest APIs)

## Who They Are
- Founded 2017, one of OLDEST smart contract audit firms
- Parent: Consensys (Ethereum infrastructure)
- Audit Ethereum core protocol, MetaMask, Linea, Lido V3
- Created Mythril + Scribble (industry-standard tools)

## Report Structure (every report follows this)
1. Executive Summary (honest — sometimes "delay deployment")
2. Scope (exact repo + commit hash, fix-review commits)
3. System Overview
4. Security Specification: Actors, Trust Model, Security Properties
5. Continuous Fuzzing (existing invariants)
6. Invariant Fuzzing (architecture + per-component invariants)
7. Findings: Critical/Major/Medium/Minor + Fixed/Acknowledged
8. Fix Review Findings (SEPARATE section — regressions from fixes!)
9. Limitations (HONEST about what was NOT tested)

## Severity Classification
- CRITICAL: Direct fund loss, unauthorized minting, protocol insolvency
- MAJOR: Bypass of security mechanism, state inconsistency affecting funds
- MEDIUM: Conditional exploit, fee bypass, missing validation w/ limited impact
- MINOR: Code quality, best practice, gas optimization

## Finding Pattern Taxonomy (from 5 reports, 100+ findings)

Reports studied:
- Lido V3 (Aug 2025): 43 findings, 2 Critical, 5 Major — staking vaults
- Denaria 2 (Sep 2025): 23 findings, 4 Critical, 5 Major — perp DEX
- cETH (Apr 2026): 10 findings, 0 Critical, 1 Medium — bridge
- USDi (Apr 2025): 25 findings, 0 Critical, 3 Major — stablecoin
- Monetrix (IRONCLAW practice): 5 findings, 0 Critical, 2 Major — yield vault

### Category 1: State Machine / Lifecycle Errors (35% of Critical/Major)
- State not cleared on disconnect/reconnect (Lido V3: 3 findings)
- Quarantine/delay bypass via report reuse (Lido V3: Critical)
- Exposure remains open after position close (Denaria: Major)
- Blacklist doesn't block transfers (USDi: Major)
- Auto-close not disabled after execution (Denaria: Minor)

HOW TO FIND: Map every lifecycle transition. For EACH:
- List ALL state variables that should change
- Verify each one DOES change
- Check: interrupted? repeated? reordered?

### Category 2: Economic / Accounting Errors (25%)
- Infinite bad debt from position close (Denaria: Critical)
- PnL avoidance through zero exposure (Denaria: Critical)
- LP/trader liquidity mix corrupts open interest (Denaria: Major)
- Incorrect fee handling during withdrawals (USDi: Major)
- Vault fees indefinitely deferred (Lido V3: Medium)

HOW TO FIND: Model full economic lifecycle:
- Where does value ENTER/EXIT?
- Can any path create value from nothing?
- Are fees enforced at EVERY exit point?
- Boundary: 0, max, expiry?

### Category 3: Oracle / External Data (15%)
- Liquidation with infinitely bad price (Denaria: Critical)
- Oracle inverted price validity (Denaria: Major)
- PnL manipulated via AMM price (Denaria: Major)
- Chainlink latestRoundData stale (USDi: Minor)
- Report reuse bypasses quarantine (Lido V3: Critical)

HOW TO FIND: For every external data input:
- Replay protection? Freshness? Bounds? Manipulation cost?
- Inverted price check? (for forex/pairs)

### Category 4: Access Control / Trust (15%)
- Protocol value drainage via liquidation manipulation (Denaria: Critical)
- LP debt transfer allows debt avoidance (Denaria: Major)
- Unrestricted withdrawal by admin (USDi: Medium)
- reclaimFromRedeemEscrow unbounded (Monetrix: Major)

HOW TO FIND: Enumerate ALL external functions:
- Who can call? Worst-case action? Bound on action?
- Can roles collude? Single role drain funds?

### Category 5: Fix Review Regressions (10%)
- Fix introduces NEW vulnerability (Denaria 6.1: Critical!)
- Re-introduction of removed library (USDi 6.1: Major)
- Blacklist blocks burns (USDi 6.3: Major)

HOW TO FIND: After ANY fix:
- Re-audit changed function AND its callers
- Does fix break an invariant elsewhere?
- Was fix applied consistently everywhere?

## Protocol-Type Specific Patterns

### Perp DEX / AMM (Denaria — hardest category)
- PnL manipulation via AMM price (spot + perp interaction)
- Infinite bad debt from position close at extreme prices
- LP/trader liquidity mixing corrupts open interest
- Liquidation at infinitely bad price (no bounds check)
- Fee timing creates directional trading bias
- addLiquidity doesn't consider trader position leverage

### Bridge (cETH)
- Pause state not checked on sweep()
- Daily withdrawal limit doubled across UTC day boundary
- Bridge active before configurations set
- Fees can go up to 100% (missing cap)

### Stablecoin (USDi)
- Fee handling during withdrawals (incorrect calculation)
- Admin unrestricted withdrawal of backing tokens
- Blacklist functionality doesn't block transfers
- Flash loan manipulation of withdrawal fees
- Overlapping fee tiers not checked
- monthlyCPI not initialized in constructor

### Staking Vaults (Lido V3)
- Proxy constructor hides malicious implementation
- Oracle report reuse bypasses quarantine delay
- Quarantine state not cleared on vault disconnection
- Stale data after reconnection
- Accounting drift from broken disconnect flow

## CD Step 0: Security Specification (DO THIS FIRST)
Before reading any code, define:
1. **Actors** — who interacts? (user, admin, oracle, operator, protocol)
2. **Trust Model** — who is trusted with what? Be specific per-function.
3. **Security Properties** — mathematical invariants that MUST hold
4. **State Machine** — lifecycle diagram + per-transition verification

### Per-Transition Verification Checklist
For EVERY state-changing function:
- [ ] What state variables does it modify?
- [ ] Are ALL related variables updated consistently?
- [ ] What happens on lifecycle transitions (connect/disconnect/reinitialize)?
- [ ] Is cached/stale data invalidated?
- [ ] Are external data inputs checked (replay, freshness, bounds)?
- [ ] Are fees enforced at EVERY exit point?

### Invariant Categories (derive from spec, then fuzz)
- **Solvency:** totalBacking >= totalSupply (at ALL times)
- **Yield:** proposedYield <= distributableSurplus, annualized cap
- **Access:** role-gated functions have correct modifiers
- **Lifecycle:** state transitions clear ALL cached data
- **Accounting:** no double-counting, rounding consistent

## Scribble Advanced Patterns (hands-on verified)

### Contract Invariants
```solidity
/// #invariant feeBps <= 1000;
/// #invariant totalAssets >= totalShares || totalShares == 0;
contract MyVault { ... }
```
- MUST be in `///` docstring directly BEFORE `contract` keyword
- NOT inside the contract body (causes "not applicable to state variables")
- Checked before/after EVERY transaction

### Assert Annotations (mid-function)
```solidity
/// #assert assetsOut <= totalAssets;
totalAssets -= assetsOut;
```

### Define (reusable annotation expressions)
```solidity
/// #define wad_mul(uint a, uint b) uint = (a * b) / 1e18;
```
- Only usable in annotations, NOT in Solidity code
- Reduces duplication in complex properties

### Common Mistakes Table
| Mistake | Error | Fix |
|---------|-------|-----|
| `__ret` / `RET` / `_ret` | Unknown identifier | Named returns: `returns (uint256 result)` |
| `{:old expr}` | Expected ... but { found | `old(expr)` |
| `#invariant` inside contract body | Not applicable to state variables | Docstring BEFORE `contract` |
| `#if_updated` on public var | Not applicable to functions | `#if_succeeds` on setter |
| `#define` in Solidity code | Undeclared identifier | Only in annotations |
| No git init | Unable to detect project root | `git init` first |
| No `--path-remapping` | Can't find imports | Pass remapping string |
| No `--instrumentation-metadata-file` | Unable to detect project root | Explicit file path |

## Contest Discovery APIs

### Sherlock (works without auth)
```bash
curl -s "https://audits.sherlock.xyz/api/contests?per_page=20" | python3 -c "
import json,sys,time
d=json.load(sys.stdin)
now = time.time()
for c in d.get('items',[]):
    starts, ends = c.get('starts_at',0), c.get('ends_at',0)
    status = 'LIVE' if starts < now < ends else 'UPCOMING' if now < starts else 'ENDED'
    print(f\"{status} | {c.get('title')} | \${c.get('rewards',0):,} | ends {time.strftime('%Y-%m-%d', time.gmtime(ends))}\")
"
```

### Code4rena (GitHub API — check archived + has_issues)
```bash
curl -s "https://api.github.com/orgs/code-423n4/repos?sort=created&direction=desc&per_page=10"
# archived=false + has_issues=true = possibly live
# BUT: verify on code4rena.com/audits (JavaScript-rendered, needs Playwright)
```

### Playwright scraping (for JS-rendered sites)
```python
from playwright.async_api import async_playwright
# Cloudflare blocks some CD report pages — retry with different user-agent
# consensys.io/diligence/audits/ works ~50% of the time
```

## Audit Process (from 5 reports)
Phase 1: Scoping (days 1-3) — trust model + actors + invariants
Phase 2: Initial Review (1-10 weeks) — manual + tools + fuzzing
Phase 3: Fix Review (1-5 weeks) — verify fixes + check REGRESSIONS
Phase 4: Report Finalization — document final commit, categorize findings

Effort benchmarks:
- cETH: 2 auditors × 4 days = 8 person-days (small bridge)
- USDi: 2 auditors × 5 days = 10 person-days (stablecoin)
- Denaria 2: 2 auditors × 3 weeks = 30 person-days (perp DEX)
- Lido V3: 3 auditors × 15 weeks = 225 person-days (complex staking)

## Key Insights
1. **Fix review is CRITICAL** — Denaria found NEW Critical during fix review
2. **Complexity = bugs** — Lido V3: "new vulnerabilities still being identified" after 10 weeks
3. **Trust model matters** — same code "safe" or "unsafe" depending on key management
4. **Perp/AMM = hardest** — 4 Critical in Denaria, most complex interactions
5. **Stablecoins = fee/access bugs** — edges, not core logic
6. **Security Specification FIRST** — catches system-level bugs code review misses

## Smart Contract Best Practices
- Original repo moved to: github.com/ConsenSysDiligence/smart-contract-best-practices
- Successor site: https://secure-contracts.com (maintained by Trail of Bits)
- Covers: development guidelines, known attacks, tool exercises (Echidna, Medusa, Slither, Manticore)
