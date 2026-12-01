# Drill Series — Answer Keys & Lessons

## Drill 1: YieldVault (Level 1)
- **CRITICAL**: `strategyBalance` double-counting — harvest sends tokens to vault AND increments strategyBalance. totalAssets = balance + strategyBalance counts yield twice.
- **HIGH**: Inflation attack via `donate()` — no shares minted, share price inflated, next depositor gets 0 shares.
- **MEDIUM**: `address(this).balance` checks ETH not ERC20 in withdraw().
- **Lesson**: Trace where yield physically moves vs where accounting thinks it moves.

## Drill 2: LendingPool (Level 1-2)
- **CRITICAL**: Self-liquidation profit — `liquidate()` is permissionless, borrower pays own debt and gets 5% bonus. Risk-free ~4.6% per 30 days.
- **HIGH**: `liquidator` variable set in constructor but NEVER checked in `liquidate()` — missing access control.
- **MEDIUM**: `outstandingDebt` excludes interest → credit line bypass.
- **MEDIUM**: Liquidation bonus paid from pool (lenders' money), not borrower penalty.
- **Lesson**: Unused variables = missing access control. Always check who CAN call vs who SHOULD call.

## Drill 3: StakingVault (Level 2)
- **FALSE ALARM**: MasterChef reward pattern is correct — rewardDebt resets properly on every action.
- **Real bug (HIGH)**: Oracle `updateRewardRate()` — if lpPrice=1, rewardRate=1e36/sec. Oracle trust model determines severity.
- **Lesson**: Know proven patterns (MasterChef). Don't waste time "finding bugs" in well-studied code. Focus on what's DIFFERENT.

## Drill 4: VaultManager + PriceFeed (Level 3)
- **HIGH**: Liquidator gets ALL collateral, not proportional to debt. 100 ETH collateral / 50K debt → liquidator pays 50K, gets 200K.
- **HIGH**: TWAP manipulation — single keeper can inject extreme price into ring buffer, inflating TWAP for 10 updates.
- **MEDIUM**: Hook external call after state changes — cross-contract manipulation if hook has keeper permissions.
- **LOW**: No freshness check on oracle (stale TWAP).
- **Lesson**: "Liquidator gets all collateral" is a classic. Always check: does reward match work?

## Drill 5: EpochVault (Level 4)
- **HIGH**: `harvestYield()` doesn't call `_settleEpoch()` → epoch boundary not enforced → late depositors get overpaid.
- **HIGH**: `setStrategy()` has NO nonReentrant → re-enter via withdrawAll → drain multiple strategies.
- **MEDIUM**: `totalDeposits = 0` → division by zero in `_calcClaimable` → permanent fund lock.
- **Lesson**: Every state-changing function must settle epochs. Admin-only ≠ safe.

## Drill 6: Gov + Staking + Treasury (Level 5)
- **CRITICAL**: Governance can set investRatio=100% → invest all funds → unstaking permanently bricked.
- **HIGH**: Flash-loan governance — stake → vote → unstake in 1 tx (if unlockDelay=0) or 7 days.
- **MEDIUM**: Treasury.withdraw sends ETH to arbitrary address (reentrancy protected but cross-contract risk).
- **MEDIUM**: investRatio change doesn't force divestment of existing investments.
- **Lesson**: Governance = attack vector. "Governance can do X" is NOT a valid dismissal.

## Drill 7: ProtocolX (Level 6)
- **CRITICAL**: `totalDebt -= repayAmount - fee` but `debt[user] -= repayAmount` → totalDebt undercounts by fee portion → insolvency drift.
- **FALSE ALARM**: Interest index per-user tracking is correct (standard compound interest pattern).
- **FALSE ALARM**: Staking rewards don't leak from lending (lastUpdateTime updates globally).
- **MEDIUM**: No liquidation mechanism → bad debt accumulates → pool insolvent.
- **Lesson**: #1 real bug pattern = accounting drift. totalX must ALWAYS equal sum(individual X). Check every function that modifies both.

## Drill 8: 0-Day Hunt Methodology (Level 7)
No code. Pure framework:
1. Map the money (10 min)
2. Find the lies / break invariants (15 min)
3. Follow stale state (15 min)
4. Break the composition (10 min)
5. Think like the attacker (10 min)
6. Write the PoC (10 min)

## Halmos Tooling Workaround (discovered this session)
```
Halmos 0.3.3/0.3.4.dev4: "executor has been shutdown" on test 2+ in multi-test contract.
NOT OOM. Z3/yices work fine standalone on generated SMT files.
FIX: Split into one-test-per-contract (separate .t.sol files).
Bitwuzla more memory-efficient than yices/z3 on low-RAM VPS (7.8GB).
Cross-validate: bitwuzla PASS + standalone Z3 proofs = sufficient coverage.
Upgrade: pip install git+https://github.com/a16z/halmos.git@main
```
