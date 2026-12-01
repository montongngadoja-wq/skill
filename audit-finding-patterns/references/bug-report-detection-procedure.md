# Bug-Report-Driven Audit Procedure

Derived from 4,611 findings across 20 contests (C4 + Sherlock). This is an ACTIVE procedure to run during every audit, not a passive reference.

## When to Apply

Run this procedure AFTER line-by-line reading, BEFORE final verdict. It converts pattern recognition from 4,611 reports into targeted checks that pattern-matching tools miss.

## Phase 1: Entry-Point-to-Side-Effect Mapping (Rule #1 — highest value)

**From Basin H-01: 53 HIGH submitted, 1 accepted. The accepted one was a MISSING FUNCTION CALL in an alternative code path.**

For EVERY contract:
1. List ALL external/public functions that modify state
2. For each state variable, list which functions WRITE to it
3. For each "update" function (e.g., `_updatePumps`, `accrueInterest`, `sync`), verify EVERY path that changes the underlying state calls it
4. Flag any path that changes reserves/balances/rates WITHOUT calling the update function

```
CHECKLIST per contract:
□ List state-changing entry points (including inherited, fallback, receive)
□ For each: trace which internal update/sync/accrue functions it calls
□ Compare: does path A call updateX() but path B (same state change) skip it?
□ If YES → potential MISSING_STATE_UPDATE bug
```

## Phase 2: Acceptance-Rate-Guided Prioritization

Focus audit effort on patterns with HIGH acceptance rates. Don't waste time on patterns that get rejected.

### Always investigate (≥50% acceptance):
| Pattern | Rate | What to check |
|---|---|---|
| Missing refund | 75% | Payable functions: is excess ETH returned? Check `msg.value > required` paths |
| Overflow/corruption | 53% | Assembly blocks, packed storage, uint128 casts, memory operations |
| Missing refund/excess | 50% | `call{value: amt}` where amt < msg.value, mint/borrow with leftover |
| Rounding/precision | 48% | div-before-mul, share conversion, fee splitting. Must show FUND LOSS not dust |
| Flash loan | 43% | State readable in 1 tx that affects pricing/voting/share conversion |

### Investigate if specific (35-40% acceptance):
| Pattern | Rate | What to check |
|---|---|---|
| Access control | 38% | Specific bypass path, not "missing onlyOwner". Check whitelist selector-only checks |
| Oracle manipulation | 37% | Name exact oracle + manipulation path. slot0/reserves = SPOT = manipulable |
| Front-running/MEV | 35% | Only if protocol has specific mitigation that's broken. Generic MEV = rejected |
| Missing slippage | 33% | New integrations without minOut/maxIn. Established DEXs = by design |

### Skip unless killer PoC (<30% acceptance):
| Pattern | Rate | Why usually rejected |
|---|---|---|
| Reentrancy | 30% | Most contracts have guards. Must be cross-function or cross-contract |
| DoS/liveness | 24% | Without fund loss = rejected. "Can grief" ≠ bug |
| Interest/reward | 23% | Must show concrete profit, not "slightly unfair" |
| Liquidation | 14% | High volume, low acceptance. Must show bad debt or evasion path |

## Phase 3: The 14 Detection Rules (run as checklist)

For each rule, spend 2-5 minutes checking. Total: ~30-60 minutes per protocol.

```
 #1 MISSING_STATE_UPDATE    → Phase 1 above (most valuable)
 #2 ORACLE_MANIPULATION     → Is oracle source TWAP or spot? Can reserves be manipulated in 1 tx?
 #3 ACCOUNTING_ERROR        → Is reward/interest snapshot taken at RIGHT time? Before or after state change?
 #4 MISSING_SLIPPAGE        → Every swap/trade/liquidity op: is there minOut/maxIn/deadline?
 #5 ACCESS_CONTROL_BYPASS   → If whitelist checks selector only: can caller control params to bypass?
 #6 MISSING_REFUND          → Payable functions: trace excess ETH. Mint with msg.value > cost?
 #7 CALCULATION_ERROR       → Exact-input vs exact-output: is fee on the CORRECT side?
 #8 LOGIC_ERROR             → Boolean flags: is there ANY path that sets true? (Nibiru #78: always false)
 #9 WRONG_INPUT             → Does calc use user-specific or global value? Should it be the other?
#10 FLASH_LOAN              → Any state readable in 1 tx that affects pricing/voting/share conversion?
#11 REENTRANCY              → External call before state update? Cross-function state reads?
#12 SHARE_INFLATION         → totalAssets reads balanceOf(this)? Virtual shares offset? First depositor?
#13 ROUNDING                → mulDivDown vs mulDivUp: consistent direction? Who absorbs loss?
#14 LIQUIDATION_BUG         → Position change without health check? Can liquidation fail → bad debt?
```

## Phase 4: Submit-or-Skip Decision Tree

Before writing a report, run this filter:

```
Is it SPECIFIC? (exact function, line, variable)
  NO → SKIP (vague = rejected)
  YES ↓

Is it EXPLOITABLE? (clear path to profit or fund loss)
  NO → SKIP (theoretical = rejected)
  YES ↓

Is it BY DESIGN? (documented trade-off, Q&A confirms intentional)
  YES → SKIP (unless design creates privilege escalation — Pattern #27)
  NO ↓

Is it MEV? ("attacker can front-run" without broken mitigation)
  YES → SKIP (MEV ≠ bug, 35% acceptance only if mitigation broken)
  NO ↓

Is it NOVEL? (not duplicate of existing finding/known issue)
  NO → SKIP (duplicate = wasted effort)
  YES ↓

Do you have a PoC? (coded proof or step-by-step attack flow)
  NO → WRITE PoC FIRST, then submit
  YES → SUBMIT

Severity check:
  Permissionless + profitable → HIGH
  Requires trusted role → MEDIUM at best
  Dust/rounding without fund loss → LOW (don't submit to contests)
  User error / edge case → INFO (don't submit)
```

## Phase 5: Contest-Specific Calibration

### Small contests (<50 submissions): higher acceptance, less competition
- Loopfi, Kleidi, Ronin: 17-67% acceptance
- Focus on correctness over speed

### Large contests (100+ submissions): lower acceptance, duplicates kill
- Basin: 53 HIGH → 1 accepted (1.9%)
- Size: 100 HIGH → 18 accepted (18%)
- Focus on NOVELTY — the obvious bugs are already found

### Sherlock vs C4 differences:
- Sherlock: more bridge/cross-chain (640 findings), more liquidation (464)
- C4: more oracle (86), more overflow (91), more access control (58)
- Sherlock format: severity on line 3 of markdown, codename on line 1
- C4 format: GitHub issues with labels ("primary issue" = accepted)

## Source Data

All raw data saved to `~/.hermes/superagent-v7/tools/bug-report-study/`:
- 4,613 .md findings from 20 contests
- `FINAL_503_analysis.json` — C4 pattern classification
- `sherlock_FINAL_analysis.json` — Sherlock pattern classification
- `complete_analysis.json` — combined analysis with acceptance rates
