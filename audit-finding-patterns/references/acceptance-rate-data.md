# Acceptance Rate Data — 4,611 Findings from 20 Contests

Extracted 2026-08-01 from Code4rena (14 contests, 503 findings) and Sherlock (6 contests, 4,108 findings).
All raw files saved to `~/.hermes/superagent-v7/tools/bug-report-study/`.

## C4 Acceptance Rate by Pattern (184 accepted / 503 total = 36.6%)

| Pattern | Accepted/Total | Rate | Insight |
|---|---|---|---|
| GAS_ISSUE | 2/3 | 66.7% | Hardcoded gas = almost always valid |
| OVERFLOW/CORRUPTION | 48/91 | 52.7% | Assembly/storage bugs frequently valid |
| MISSING_REFUND | 5/10 | 50.0% | Excess ETH not returned = valid |
| ROUNDING/PRECISION | 10/21 | 47.6% | Must show fund loss, not dust |
| FLASH_LOAN | 3/7 | 42.9% | Valid only with specific profit path |
| ACCESS_CONTROL | 22/58 | 37.9% | Valid when specific exploit, not "missing owner" |
| ORACLE_MANIPULATION | 32/86 | 37.2% | Must name exact oracle + manipulation path |
| FRONT_RUNNING/MEV | 6/17 | 35.3% | Rarely accepted — MEV ≠ bug |
| MISSING_SLIPPAGE | 2/6 | 33.3% | New integrations without minOut |
| REENTRANCY | 16/53 | 30.2% | Many FP — must be cross-function |
| DOS/LIVENESS | 5/21 | 23.8% | Almost always rejected without fund loss |
| INTEREST/REWARD | 5/22 | 22.7% | Rate/reward accounting bugs |
| FEE_ON_TRANSFER | 1/5 | 20.0% | Sometimes out of scope |
| LIQUIDATION | 5/37 | 13.5% | High volume but low acceptance |

## What Gets Accepted vs Rejected

**ACCEPTED findings share these traits:**
1. SPECIFIC: exact function, exact line, exact variable
2. EXPLOITABLE: clear path to profit or fund loss
3. NOT BY DESIGN: not a documented trade-off
4. NOT MEV: not just "front-running" or "sandwich"
5. NOVEL: not a duplicate of a known pattern
6. PoC: coded proof or clear attack flow provided

**REJECTED findings share these traits:**
1. VAGUE: "this could potentially lead to..."
2. THEORETICAL: requires unrealistic preconditions
3. BY DESIGN: protocol intentionally works this way
4. MEV: "attacker can front-run" (not a protocol bug)
5. DUPLICATE: same root cause as existing finding
6. NO IMPACT: technically correct but no fund loss

## The Formula

```
Submittable = SPECIFIC + EXPLOITABLE + NOT_BY_DESIGN + NOT_MEV + NOVEL + PoC
If ANY of these is missing → likely rejected.
```

## Contest-Level Acceptance Rates

| Contest | HIGH Submitted | Accepted | Rate |
|---|---|---|---|
| Basin 2023-07 | 53 | 1 (H-01) | 1.9% |
| Loopfi 2024-10 | 6 | 4 | 67% |
| Ronin 2024-10 | 17 | 4 | 24% |
| Kleidi 2024-10 | 6 | 1 | 17% |
| Nibiru 2024-11 | 28 | 24 | 86% |
| Loopfi 2024-07 | 100 | 32 | 32% |
| Size 2024-06 | 100 | 18 | 18% |
| Reserve 2024-07 | 27 | 22 | 81% |
| Optimism 2024-07 | 38 | 23 | 61% |
| Panoptic 2024-06 | 12 | 11 | 92% |

**Key insight:** Smaller contests have higher acceptance rates (less competition). Basin had 53 HIGH submissions for 1 accepted bug — the rest were duplicates or wrong.

## Basin H-01 Case Study (the ONE accepted HIGH out of 53)

**Bug:** `shift()` and `sync()` change reserves but SKIP `_updatePumps()` that `swap()` calls.
**Pattern:** MISSING_STATE_UPDATE — alternative entry points skip a state update function.
**Why 52 others failed:**
- 7 submitted "skim() has no access control" → BY DESIGN (permissionless)
- 5 submitted "shift() front-running" → MEV, not a bug
- 5 submitted "fee-on-transfer not handled" → OUT OF SCOPE
- 6 submitted same pump issue → DUPLICATE of H-01
- 28 non-duplicate rejections → wrong, vague, or no impact

**Lesson:** The real bug was a MISSING FUNCTION CALL in an alternative code path. Not reentrancy, not overflow, not access control. Pattern matching CANNOT find this — only entry-point-to-side-effect mapping does.

## Sherlock-Specific Patterns (4,108 findings)

Top patterns by volume (HIGH + MEDIUM):
1. BRIDGE/CROSS_CHAIN: 640 (357 H, 283 M)
2. LIQUIDATION: 464 (315 H, 149 M)
3. ORACLE_MANIPULATION: 356 (194 H, 162 M)
4. INTEREST/REWARD: 348 (179 H, 169 M)
5. REENTRANCY: 336 (176 H, 160 M)
6. ACCESS_CONTROL: 289 (185 H, 104 M)
7. ROUNDING/PRECISION: 284 (111 H, 173 M)
8. DOS/LIVENESS: 261 (108 H, 153 M)
9. STUCK_FUNDS: 198 (90 H, 108 M)
10. FRONT_RUNNING/MEV: 117 (62 H, 55 M)

## 14 Detection Rules (from accepted findings)

1. **MISSING_STATE_UPDATE**: Map ALL entry points → side effects. Every path that changes state must call ALL update functions. (Basin H-01, Loopfi #19)
2. **ORACLE_MANIPULATION**: Check oracle source: slot0/reserves = SPOT = manipulable. Must use TWAP/Chainlink. (Ronin #27, Cream, bZx)
3. **ACCOUNTING_ERROR**: Check reward/interest accrual: is balance snapshot at RIGHT time? (Loopfi #25, Compound)
4. **MISSING_SLIPPAGE**: Every swap/trade MUST have minOut/maxIn. Check new integrations. (Loopfi #22)
5. **ACCESS_CONTROL_BYPASS**: If whitelist checks selector only: can caller control params? (Kleidi #10)
6. **MISSING_REFUND**: Payable functions: is excess ETH refunded? (Ronin #29)
7. **CALCULATION_ERROR**: Exact-input vs exact-output: fee on CORRECT side? (Ronin #12)
8. **LOGIC_ERROR**: Trace boolean flags: is there a path that sets true? (Nibiru #78)
9. **WRONG_INPUT**: Does calculation use RIGHT input? User-specific vs global? (Nibiru #75)
10. **FLASH_LOAN**: Any state readable in 1 tx that affects pricing/voting? (Beanstalk, Cream)
11. **REENTRANCY**: External call before state update? Cross-function reads? (KyberSwap, Curve)
12. **SHARE_INFLATION**: totalAssets reads balanceOf(this)? Virtual shares? (Yearn, Morpho)
13. **ROUNDING**: mulDivDown vs mulDivUp: consistent direction? (dYdX)
14. **LIQUIDATION_BUG**: Position change without health check? (Euler Finance)

## Report Extraction Workflow

### C4 findings repos
```bash
# List repos
curl -s "https://api.github.com/orgs/code-423n4/repos?per_page=100&sort=created&direction=desc"
# Fetch HIGH findings
curl -s "https://api.github.com/repos/code-423n4/REPO/issues?state=all&per_page=100&labels=3%20(High%20Risk)"
# Accepted = labels contain "primary issue" or "selected for report" or "sponsor confirmed"
```

### Sherlock judging repos (bypass API rate limit with git clone)
```bash
git clone --depth 1 "https://github.com/sherlock-audit/REPO-judging.git"
# Format: line1=codename, line2=blank, line3=severity (High/Medium/Low)
# Parse severity from lines[2].strip().lower()
```

### GitHub API rate limit bypass
When `api.github.com` returns rate limit exceeded (60/hr unauthenticated):
- Use `git clone --depth 1` instead — no API needed
- Works for both C4 and Sherlock repos
- Parse markdown files locally
