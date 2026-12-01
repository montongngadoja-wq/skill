---
name: audit-finding-patterns
title: "Audit Finding Patterns: How Top Firms Think"
description: "Use when auditing Solidity for HIGH/CRITICAL bugs."
tags: [audit, patterns, findings, trail-of-bits, openzeppelin, c4, sherlock]
triggers:
  - auditing a smart contract protocol for vulnerabilities
  - looking for HIGH/CRITICAL findings in a codebase
  - reviewing code with an attacker mindset
  - preparing a bug bounty submission
---

# Audit Finding Patterns — How Top Firms Think

Extracted from 351 reports / 6,500+ findings: Sigma Prime (141), Halborn (190), Trail of Bits (4), OpenZeppelin (3), C4 (6+138 wardens), Consensys Diligence (6), New Alchemy (1).

## 6 Meta-Patterns

### 1. COMBINATION EXPLOIT
Two Informational bugs = one CRITICAL. Never dismiss small deviations.
- ToB-UniV4: strict equality + wrong constant = fee > 100%
- **Ask: "If this bug meets another bug, what happens?"**

### 2. CROSS-FUNCTION STATE CORRUPTION
Function A corrupts state that Function B assumes.
- ToB-UniV4: collectProtocolFees between sync() and settle()
- **Ask: "What if function X is called in the middle of Y?"**

### 3. ECONOMIC INCENTIVE ANALYSIS
Every bug: who profits? Cost of attack vs profit?
- ToB-Reserve: DoS Dutch auction → buy cheap
- **Ask: "Is attacking this profitable after gas costs?"**

### 4. TOCTOU RACE CONDITION
State changes between check and use.
- ToB-FraxGov: proposal validation bypassed via pending allowlist
- **Ask: "Can state change between validation and execution?"**

### 5. RELAY/PROXY ESCAPE HATCH
Indirect calls bypass direct access controls.
- ToB-FraxGov: relay() calls targets that propose() blocks
- **Ask: "Can restrictions be bypassed via indirect call?"**
- Check: relay(), multicall(), delegatecall(), Governor patterns

### 6. PRECISION LOSS ACCUMULATION
Rounding errors compound over many operations.
- C4-Wildcat: multiple small withdraws → last user can't withdraw
- **Ask: "Can attacker force many small operations to amplify rounding?"**

### 7. UPGRADE MIGRATION GAP (Sigma Prime)
New state variable added in upgrade never initialized → default 0 → bypass.
- SP-EigenLayer: `withdrawalDelayBlocks` uninitialized after M2 upgrade → delay = 0
- SP-EigenLayer: `_addShares()` not updated for slashing → over-delegation
- **Ask: "What NEW state vars does this upgrade add? Is there a migration? What does default=0 break?"**

### 8. ROUNDING TO TOTAL LOSS (Sigma Prime)
Division rounds to 0 → catastrophic, not dust.
- SP-EigenLayer: `slashingFactor` rounds to 0 → COMPLETE loss of withdrawable shares
- SP-EigenLayer: min slashing amount → no token burnt
- **Ask: "Can this division result in 0? Is 0 a valid output? Does 0 = total loss, not partial?"**

### 9. FLASH LOAN + CONTEXT LEAK (Sigma Prime)
Callback/hook accesses internal context that should be private.
- SP-Term-V2: flash-loan borrower context leaks to public swap() → fund theft
- SP-Term-V2: Vault fulfillOrder atomic context leaks to malicious callback
- **Ask: "What context is still active during this callback? Can an external contract read internal state via callback?"**

### 10. LIQUIDATION MECHANISM FAILURE (Sigma Prime)
Liquidation can FAIL → bad debt.
- SP-Bullet: liquidation threshold mismatch → evasion
- SP-Bullet: insurance fund empty → liquidation reverts
- SP-Near-Burrow: min debt too low → liquidation cost > debt → nobody liquidates
- **Ask: "When can liquidation FAIL? Can insurance fund be empty? Is min debt enough to incentivize liquidators?"**

### 11. INFLATION ATTACK ON EMPTY VAULT (Halborn — ~8% of reports)
First depositor manipulates share price → next depositor gets 0 shares.
- Halborn-Ploopy/Strike/Compound: "EMPTY MARKETS VULNERABLE TO INFLATION ATTACKS"
- Mitigation: virtual offset (ERC4626), dead shares, min deposit
- **Ask: "Is this vault new/empty? Can first depositor inflate share price? Is there a virtual offset?"**

### 12. INTERNAL BALANCE ≠ EXTERNAL BALANCE (Halborn)
Accounting drift from actual token balance → drain without transfer.
- Halborn-Beanstalk: internal balance tokens drained by any user
- **Ask: "Does internal accounting always equal external balance? Can you withdraw without an actual transfer?"**

### 13. CROSS-CHAIN MESSAGE INTEGRITY (Sigma Prime + Halborn)
Bridge messages replayed/spoofed across chains.
- SP-Taiko: wrong token assigned on message recall; bridged ERC20 migration missing access control
- Halborn-Bridge: missing msg.value vs amount check → drain; no chain-id whitelist
- **Ask: "Can this message replay on another chain? Is chain-id validated? Is msg.value == amount? Is the signature replay-protected per-chain?"**

### 14. GOVERNANCE MANIPULATION (Sigma Prime + Halborn)
Voting power changes between vote and execute; low totalLocked → takeover.
- SP-DXDAO: low totalLocked → guild takeover; early withdrawal manipulates execution voting power
- Halborn-EsLode: voting power manipulated via flash loan; vote multiple times via delegation
- **Ask: "Can voting power change between vote and execute? What if totalLocked = 0? Can a flash loan fund a vote?"**

### 15. GENERIC RESCUE FUNCTION BYPASSES SPECIFIC ACCESS CONTROL
A generic `withdraw(token, amount)` rescue function blocks SOME tokens but not ALL restricted ones.
- Flying Tulip Escrow: `withdraw()` blocks `denomination` but NOT `FT` token
  → Owner calls `withdraw(address(FT), amount)` → bypasses recipient-only `withdrawFT()`
  → Fix: `require(token != address(denomination) && token != address(FT))`
- **Ask: "Does the generic rescue/emergency function exclude ALL tokens that have specific withdrawal paths? List every token with a dedicated withdraw function, then check the generic one blocks each."**
- Severity: depends on trust model. If `owner` is trusted multisig → MEDIUM. If owner can be compromised → HIGH.

### 16. DYNAMIC EIP-712 DOMAIN SEPARATOR
`DOMAIN_SEPARATOR` recomputed from mutable `name()` → admin can invalidate all outstanding permits.
- Flying Tulip FT: `setName()` changes name → domain separator changes → all signed permits invalid
- **Ask: "Is the EIP-712 domain separator computed from mutable state? Can admin invalidate outstanding signatures?"**
- Usually LOW/INFO (documented risk), but check if it enables griefing on time-sensitive operations.

### 17. PAUSE BYPASS VIA CONFIGURATOR/EXEMPT ROLE
Pause exempts certain roles (configurator, endpoint) → compromised exempt role can move funds while paused.
- Flying Tulip FT: `_update()` exempts configurator as sender, from, or to
  → Configurator can `transferFrom(user, configurator, amount)` if allowance exists, even while paused
- **Ask: "Who is exempt from pause? Can an exempt role move third-party funds? What allowances exist?"**
- Usually documented/intentional, but check if the exemption is broader than necessary.

### 18. DOCS-VS-ONCHAIN DIVERGENCE (Strategy/Contract Replacement)
Docs list contract addresses that NO LONGER MATCH on-chain reality. Strategies, oracles, or key contracts were swapped without updating documentation or disclosing the change.
- Flying Tulip: Docs listed AaveStrategy addresses (0x0987..., 0x51e8..., 0x2e43...) but on-chain strategies were REPLACED with Spark Savings ERC4626 vaults (0xCFb9..., 0xF201..., 0x3f53...)
  → Aave = fully liquid (withdraw anytime)
  → Spark Savings = rate-limited (maxWithdraw < total position)
  → Result: 35% of USDC collateral ($5.4M) and 48% of wETH (2,292 ETH) effectively LOCKED
  → Users with large PUT positions CANNOT divest full amount → divest() reverts
  → NOT in KNOWN_ISSUES.md, NOT disclosed anywhere
- **Audit steps:**
  1. Extract ALL contract addresses from docs/whitepaper/bounty page
  2. For each address, check on-chain: does the deployed contract match what docs describe?
  3. For strategies/vaults: call `strategies(i)` on wrapper, compare to docs-listed address
  4. If different: identify the NEW contract type (probe function signatures)
  5. Check if the NEW contract has DIFFERENT risk properties (withdrawal limits, caps, pausability)
  6. Check `maxWithdraw()` / `maxRedeem()` vs full position size
- **Ask: "Do the docs match reality? Were any contracts swapped after deployment? Does the replacement have different risk properties (liquidity, caps, access control)?"**
- Severity: MEDIUM-HIGH if it locks user funds without disclosure. Higher if the replacement is less secure than the original.

### 19. EXTERNAL VAULT WITHDRAWAL LIMITS (ERC4626 maxWithdraw < position)
Protocol deposits into external ERC4626 vaults that have withdrawal caps, queues, or rate limits. The protocol's own accounting assumes full liquidity but the vault disagrees.
- Flying Tulip: Spark Savings (spUSDC, spETH) vaults have `maxWithdraw(strategy) < convertToAssets(strategy.shares)`
  → Strategy holds 15.4M USDC worth of shares but can only withdraw 10M
  → Wrapper's `availableToWithdraw()` correctly reports the limit
  → But `divest()` for full position amount REVERTS because collateral needed > maxWithdraw
  → Users must use `maxDivestable()` and divest in chunks over time
- **Audit steps:**
  1. For each external vault: call `maxWithdraw(strategyAddr)` and `maxRedeem(strategyAddr)`
  2. Compare against `convertToAssets(strategy.balanceOf(vault))` (full position value)
  3. If maxWithdraw < full position → calculate locked amount and percentage
  4. Check: does the protocol's exit path handle partial withdrawals gracefully?
  5. Check: is this disclosed to users? In docs? In KNOWN_ISSUES?
- **Ask: "Can the external vault actually return all deposited funds? What's the withdrawal cap? Is the protocol's exit path designed for partial fills?"**
- Severity: MEDIUM if users can exit in chunks (inconvenience). HIGH if full exit is permanently blocked.

### 20. STRATEGY TYPE SWAP WITHOUT DISCLOSURE
Protocol replaces one strategy implementation with a fundamentally different type (e.g., AaveStrategy → SparkSavingsStrategy) without updating docs, KNOWN_ISSUES, or user-facing risk disclosures. The new type has different risk properties (withdrawal limits, counterparty risk, pausability).
- Flying Tulip: Docs listed AaveStrategy addresses; on-chain had SparkSavingsStrategy
  → Aave = fully liquid (pool.withdraw anytime)
  → Spark = rate-limited (maxWithdraw = liquid balance, rest in DSR)
  → Neither KNOWN_ISSUES.md nor docs mentioned the change
- **Audit steps:**
  1. Extract strategy addresses from docs/whitepaper
  2. Call `wrapper.strategies(i)` on-chain → compare to docs
  3. If different: probe function signatures (`aToken()` vs `positionToken()`)
  4. Identify the NEW contract type and its risk properties
  5. Check if the new type has withdrawal limits, caps, or pausability
- **Ask: "Do the strategy addresses in docs match on-chain? Was the strategy type changed? Does the new type have different liquidity properties?"**
- Severity: MEDIUM-HIGH if it locks user funds without disclosure. Combine with Pattern 19 for maximum impact.

### 21. AGGREGATE LIQUIDITY SHORTFALL (Bank Run)
Individual positions are within withdrawal limits, but the SUM of all positions exceeds available liquidity. First-come-first-served race during stress.
- Flying Tulip: Each USDC PUT individually < maxWithdraw, but collateralSupply($15.4M) > availableToWithdraw($10M)
  → During bank run: early divesters drain vault liquidity
  → Later users' divest() REVERTS
  → canDivest() returns true NOW but may return false in 5 minutes
- **Audit steps:**
  1. Get `PM.collateralSupply(token)` for each collateral token
  2. Get `wrapper.availableToWithdraw()` for each wrapper
  3. If collateralSupply > availableToWithdraw → bank run shortfall exists
  4. Calculate: what % of users get stuck?
  5. Check: is there a withdrawal queue or pro-rata mechanism? (If not → FCFS race)
- **Ask: "Can ALL users exit simultaneously? What % gets stuck? Is there a fair queuing mechanism?"**
- Severity: MEDIUM (no direct loss, but access risk during stress). Higher if the protocol promises instant exit.

### 22. WITHDRAWAL PATH ABSENCE CHECK (Anti-False-Positive)
Before claiming a withdrawal cap is exploitable, verify there's NO alternative exit path that bypasses the cap.
- Flying Tulip: SparkStrategy.withdrawUnderlying() transfers vault SHARES directly (bypasses maxWithdraw)
  → BUT: PutManager has NO `divestUnderlying()` function
  → AND: wrapper has NO `withdrawUnderlying()` function
  → Therefore: no bypass path exists, cap is binding
- **Audit steps:**
  1. List ALL exit paths from user position → underlying token
  2. For each path: does it call vault.withdraw() (capped) or transfer shares (uncapped)?
  3. Check if PutManager/wrapper expose the uncapped path
  4. If uncapped path exists AND is accessible → cap is not binding → finding invalid
- **Ask: "Is there ANY path from user position to liquidity that bypasses the vault's maxWithdraw?"**
- This check PREVENTS false positives. Always verify before claiming a cap is exploitable.

### 23. SWAP MATH APPROXIMATION OVERSHOOT (Oracle-based AMM / Bin-based liquidity)
Protocols using analytical closed-form solutions (quadratic/sqrt) for swap position targeting may produce output that doesn't match the actual curve at the final position.
- Metric OMM (Sherlock #1279): `computeAnalyticalTargetPosForBuyToken0()` uses quadratic root formula, then iterative linear scaling refinement. When `totalIn > remaining`, output is rescaled proportionally: `out0 = out0 * remaining / totalIn`. This is a LINEAR approximation of a NON-LINEAR (quadratic) curve.
  → If the proportional rescale overshoots → trader gets MORE output than the curve allows → value leak from LPs
  → If it undershoots → trader gets LESS → protocol keeps dust (safe)
- **Audit steps:**
  1. Identify the analytical target position function (quadratic/sqrt/closed-form)
  2. Trace the iterative refinement logic (how many correction passes?)
  3. After ALL corrections, verify: `out == calculateOutputFromPosition(balance, startPos, finalPos)`
  4. Fuzz test with realistic bounds: `assert(out == curveOut)` for 10K+ runs
  5. Check both swap directions (buy token0, sell token0) — mirrored math may have asymmetric bugs
- **Ask: "After the analytical approximation + all corrections, does the output EXACTLY match the curve at the final position? Or is there a linear-scaling residual?"**
- Severity: MEDIUM if trader can systematically extract value. LOW if dust-level rounding.

### 24. TRANSIENT STORAGE REENTRANCY GUARD (EIP-1153) — Tool False Positive
Protocols using `MetricReentrancyGuardTransient` or OZ `ReentrancyGuardTransient` (EIP-1153 transient storage) are NOT recognized by Aderyn or older Slither versions.
- Metric OMM: All state-changing functions use `nonReentrant(PoolActions.SWAP)` with transient tstore/tload
- Aderyn reports "H-1: Reentrancy: State change after external call" → FALSE POSITIVE
- **Triage rule:** If the contract imports `TransientSlot` or uses `tstore`/`tload` for reentrancy, dismiss Aderyn/Slither reentrancy findings as FP. Verify: (1) guard covers ALL state-changing external functions, (2) guard uses unique action IDs per function (prevents cross-function reentrancy), (3) `_nonReentrantAfter()` is called even on revert paths (or revert clears transient storage automatically).

### 25. EXTENSION/HOOK STATE WRITES DURING SIMULATE-AND-REVERT
Protocols with extension/hook systems (Uniswap V4 hooks, Metric OMM extensions) that call extensions during `simulateSwapAndRevert()` — extensions write to their OWN storage, which IS rolled back by the revert. But check:
- Do extensions use `try/catch` around external calls? The catch block may execute state changes that persist even if the outer call reverts.
- Can an attacker call `simulateSwapAndRevert()` to grief extension state? (No — revert clears everything)
- Metric OMM: PriceVelocityGuard writes `lastMidPriceX64` in `beforeSwap`. OracleValueStopLoss writes `highWatermarks` in `afterSwap`. Both rolled back by `revert SimulateSwap(...)`. SAFE.
- **Ask: "Do extensions use try/catch? Can any extension state change survive the simulate-and-revert?"**

### 27. ORACLE BLACKLIST BYPASS VIA PERMISSIONLESS REGISTRATION
Oracle systems with a `register()` function that clears blacklists allow anyone to undo admin security measures.
- Metric OMM (Sherlock #1279): `OracleBase.register(feedId, pool, factory)` is permissionless (costs 1 wei) and contains: `if (blacklisted[pool]) { blacklisted[pool] = false; }`
  → Admin blacklists compromised pool → attacker calls register() with 1 wei → blacklist CLEARED
  → Documented in code but documented ≠ safe
- **Ask: "Can an unprivileged party undo an admin security action? What's the cost?"**
- Severity: MEDIUM if it defeats emergency response. LOW if non-critical.

### 28. L2 FUTURE_TOLERANCE (Oracle Timestamp Lag)
L2 price providers allow oracle timestamps in the future to accommodate sequencer lag, creating a staleness window.
- Metric OMM: `PriceProviderL2._isStale()` allows `refTime > block.timestamp` up to `FUTURE_TOLERANCE` (max 1hr)
- **Ask: "What's the max total staleness window (MAX_TIME_DELTA + FUTURE_TOLERANCE)? Can a trader profit within that window after fees?"**
- Severity: LOW/INFO (design trade-off). Higher if tolerance is very large.

### 29. PERMISSIONLESS ORACLE PUSH GRIEFING (Monotonicity Front-Run)
Oracles with permissionless push + monotonicity checks can be griefed by front-running with slightly higher timestamps.
- Metric OMM CompressedOracle: fallback() allows ANYONE to push; monotonicity = newer timestamp wins
  → Attacker front-runs pusher with timestamp+1ms → legitimate push fails → griefing only
- **Ask: "Can attacker inject WRONG data, or just block legitimate updates?"**
- Severity: LOW (griefing). Higher if wrong data injection possible.

### 30. CROSS-OPERATION ACCOUNTING INCONSISTENCY (Cap Bypass via Split Operations)
When a cap/limit is enforced across multiple operations (send/allocate/distribute), check whether EACH operation's validation reads ALL state variables the cap depends on.
- Coinbase Flywheel CashbackRewards: `_validatePaymentReward()` counts `distributed` for SEND but `distributed + allocated` for ALLOCATE only
  → Manager calls allocate(50) + send(50) independently → both pass cap(50) → total = 100 > cap
  → Fix: always include both `distributed + allocated` in cap check for ALL operations
- **Ask: "Does each operation's cap validation read ALL state dimensions? Can splitting across operations bypass the aggregate cap?"**
- Severity: MEDIUM when requires trusted role. HIGH when permissionless.

### 31. FORCED DONATION / ECONOMICALLY IRRATIONAL STATE CONSUMPTION (Anti-Pattern)
Externally-triggerable state changes that LOOK exploitable but cost the attacker more than they damage the victim.
- Kiln V1 CL Dispatcher: `dispatch{value: 31 ether}(pubKeyRoot)` consumes one-time 32 ETH exemption flag (`toggleWithdrawn = true` permanently). Mechanically valid — anyone CAN trigger it. BUT: the 31 ETH goes to the WITHDRAWER (not back to attacker). Victim ends up +27.8 ETH net, attacker -31 ETH.
  → Flash loan doesn't help (ETH goes to withdrawer, not back to caller)
  → Self-attack = self-harm (lose 3.2 ETH in extra fees)
  → This is a FORCED DONATION, not an exploit
- **Triage rule:** Before claiming a permissionless state consumption is a bug, trace WHERE the ETH/tokens go. If `msg.value` flows to the victim (not back to caller), it's a donation. Calculate: `attacker_cost > victim_damage`? If yes → NOT exploitable.
- **Ask: "After the state is consumed, does the attacker get their capital back? Or does it flow to the victim/protocol? Is attacker_cost > victim_damage?"**
- Severity: NOT submittable. At most INFO ("permissionless function can be called with arbitrary value").

### 26. COLLECTFEES / SURPLUS CALCULATION VIA balanceOf() (Donation Attack Surface)
Protocols that calculate fees/surplus as `balanceOf(pool) - internalAccounting` are vulnerable to donation attacks inflating the surplus.
- Metric OMM: `surplus = balance0() * SCALE - binTotals.scaledToken0 - notionalFee`
  → Attacker donates tokens → surplus inflates → collectFees distributes donated tokens to admin+protocol
  → Attacker LOSES the donated tokens (they go to admin/protocol, not back to attacker)
  → NOT profitable for external attacker UNLESS attacker is also a surplus recipient
- **Triage rule:** Donation attacks on surplus calculation are NOT exploitable for profit UNLESS the attacker can also be the recipient of the surplus distribution. Check: who receives the surplus? If admin+protocol only → not exploitable. If LPs receive pro-rata → attacker who is also LP could profit.
- **Ask: "Who receives the surplus from collectFees? Can the attacker also be a recipient?"**

## Specific Bug Patterns (by frequency)

### Missing Input Validation (#1 most common)
- Permit/signature functions: check token address, amount, caller
- C4-Revert H-01: permit2 accepts ANY ERC20 as USDC

### Copy-Paste Bugs
- Similar functions with wrong variable updated
- C4-Superposition H-01: update_emergency_council updates nft_manager

### Missing Bounds Checks
- lower < upper, index < length, value > 0
- C4-Superposition H-03: mint_position without lower < upper check

### Rounding Direction Exploitation
- Floor vs Ceil = who absorbs the loss?
- Check: sum of all parts == total? (invariant)

### Approval Not Revoked on Transfer
- ERC721/ERC20 transfer must clear approvals
- C4-Superposition H-02: NFT reclaim via stale approval

### Stale Index / Desync
- Per-user state not updated after partial settlement
- Panoptic: insolvent user charged interest repeatedly

### TTL/Expiry State (K2/Soroban)
- Missing state ≠ zero state. unwrap_or(0) = DANGEROUS
- Always fail closed, not open

### Tuple Destructuring Order
- Multi-return functions: caller binds wrong order
- Panoptic: getEMAs() returns (spot,fast,slow) but caller reads (eons,slow,fast)

### Off-by-One in Assembly
- Calldata: arr.offset points to LENGTH word, not first element
- Need +0x20 to skip length. Last element often missed.

### Packed Storage Carry
- Addition to packed fields overflows into adjacent bits
- Use mask + OR, never addition

## Oracle Validation Checklist
```
□ updatedAt != 0
□ answeredInRound >= roundId
□ answer > 0
□ answer < maxAnswer
□ Staleness: block.timestamp - updatedAt < threshold
□ Fallback: what if oracle down?
□ Circuit breaker: what if price hits min/max?
```

## Pre-Submit Checklist
```
□ Permissionless? (no admin action needed)
□ Profit incentive? (attacker gains $)
□ Coded PoC? (not just description)
□ Honest severity? (no overclaim)
□ Checked duplicates?
□ In-scope contract?
□ Existing mitigations checked?
□ Combinable with other findings?
□ Quantifiable impact? ($ amount)
□ Simple fix? (1-line = more likely valid)
□ Upgrade/migration gap? (new state var uninitialized)
□ Rounding → total loss? (division to 0)
□ Cross-chain replay/spoof?
□ Callback/hook context leak?
□ Governance manipulation?
□ Liquidation failure path?
□ Internal == external balance?
□ Reentrancy guard on all external calls?
□ Fee/interest math correct?
□ Docs match on-chain reality? (addresses, strategy types, parameters)
□ External vault withdrawal limits checked? (maxWithdraw vs full position)
□ Strategy contracts match docs? (swapped without disclosure?)
□ Aggregate liquidity: collateralSupply vs availableToWithdraw per token?
□ Alternative exit paths checked? (no bypass around withdrawal caps?)
□ External strategy/vault source code READ? (not just protocol's own contracts)
□ Swap math approximation verified? (output matches curve at final position)
□ Transient storage reentrancy guard recognized? (don't FP-flag EIP-1153)
□ Extension/hook state writes during simulate-and-revert checked?
□ collectFees/surplus donation attack surface checked? (who receives surplus?)
□ Oracle blacklist/whitelist bypass via permissionless functions? (register clears blacklist?)
□ L2 future tolerance checked? (MAX_TIME_DELTA + FUTURE_TOLERANCE total staleness?)
□ Permissionless oracle push griefing? (monotonicity front-run?)
□ Factory bin validation checked? (lengthE6=0, distance overflow, bin count limits?)
□ EXTSLOAD storage layout alignment verified? (slot constants match pool layout?)
□ Unchecked block multiplications bounded? (verify each product < 2^256)
□ Fee-on-transfer / rebase token compatibility? (balanceOf checks reject them?)
□ Pause levels: can LPs always exit? (removeLiquidity NOT paused?)
□ Cross-operation cap consistency? (does each operation's cap check read ALL state dimensions?)
□ Forced donation check? (if msg.value flows to victim not attacker, it's NOT an exploit — trace ETH flow!)
```

## Firm-Specific Style
- **Sigma Prime** (141 reports): formal/academic; upgrade migration gaps, rounding-to-total-loss, cross-chain, liquidation failure. Always has Test Suite appendix.
- **Halborn** (190 reports): direct/actionable, "(HAL-01) TITLE - SEVERITY"; access control, reentrancy, input validation, inflation attacks. Top recurring: missing zero-addr check (~40%), missing reentrancy guard (~35%), floating pragma (~30%).
- **Trail of Bits**: combination exploits, invariant testing, conservative severity (no Critical)
- **OpenZeppelin**: standards compliance, memory/assembly, signature malleability, inflation attacks
- **C4 Wardens**: creative, economic reasoning, PoC-driven, speed matters

## Bug-Report-Driven Audit Procedure (ACTIVE — run every audit)

See `references/bug-report-detection-procedure.md` for the full 5-phase procedure derived from 4,611 findings across 20 contests. Converts pattern recognition into targeted checks:
1. Entry-point-to-side-effect mapping (Basin H-01 pattern — highest value, 1.9% acceptance)
2. Acceptance-rate-guided prioritization (focus on ≥50% acceptance patterns first)
3. 14 detection rules as a 30-60 minute per-protocol checklist
4. Submit-or-skip decision tree (SPECIFIC + EXPLOITABLE + NOT_BY_DESIGN + NOT_MEV + NOVEL + PoC)
5. Contest-specific calibration (small vs large, Sherlock vs C4)

**Run AFTER line-by-line reading, BEFORE final verdict.**

## References
- See `references/finding-patterns-detail.md` for full examples with code
- See `references/firm-report-sources.md` for public report repos/URLs (Sigma Prime, Halborn, ToB, OZ) and bulk-extraction workflow
- See `references/bug-report-detection-procedure.md` for the active 5-phase audit procedure from 4,611 findings
- See `references/acceptance-rate-data.md` for per-pattern acceptance rates and contest-level data
