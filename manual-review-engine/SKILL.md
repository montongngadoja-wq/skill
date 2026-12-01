---
name: manual-review-engine
description: "Use when auditing Solidity. 6-phase hypothesis-first review."
tags: [audit, manual-review, hypothesis, solidity, defi]
triggers:
  - manual review
  - hypothesis
  - review engine
  - baca code
  - analisis manual
---

# MANUAL REVIEW ENGINE — Hypothesis-First Audit

## WHEN TO USE
- **AFTER** running 30-item tool matrix (tools catch low-hanging fruit first)
- Tools give baseline + entry points → manual review finds what tools MISS
- Manual review = most expensive resource (brain). Save for logic/economic/cross-contract bugs.
- Drill practice: use drill series to sharpen skills

## CORRECT WORKFLOW (top-tier firm order)
```
1. Run 30-item tool matrix (Slither, Mythril, Echidna, Halmos, Z3, etc.)
2. Triage tool findings (dismiss FP, 5-10 min)
3. Tools give ENTRY POINTS → read surrounding code
4. manual_review.py → generate hypotheses for what tools MISSED
5. Deep trace survivors → PoC + profit calc
6. Verdict
```
Why tools first:
- Tools = cheap, fast, exhaustive (106 detectors in 30 sec)
- Manual review = expensive (brain). Save for logic/economic/cross-contract.
- Tools prove coverage. Manual review fills the GAP.
- Tool findings guide where to look deeper.

## TOOL
```bash
python3 ~/.hermes/superagent-v7/tools/manual_review.py <file_or_dir> [--json report.json] [--slither slither.json]
```

## 16-PHASE FRAMEWORK

### Phase 1: MAP THE MONEY (2 min)
- Where does money ENTER? (deposit, stake, supply, mint, bridge)
- Where does money EXIT? (withdraw, unstake, borrow, claim, liquidate)
- Where does money MOVE? (transfer, swap, invest, harvest)
- Who controls each exit? (permissionless? admin? timelock?)
- Draw diagram: boxes = contracts, arrows = money flow

### Phase 2: FIND THE LIES (5 min)
- Find INVARIANTS: totalX == sum(individual X)
- Check EVERY function that modifies both totalX and individual X
- Look for: `totalX -= (amount - fee)` ≠ `individual -= amount` → DRIFT
- Check: balanceOf-based accounting + donate/receive = inflation attack
- Check: internal balance tracker (strategyBalance) vs actual token movement

### Phase 3: FOLLOW STALE STATE (5 min)
- Find update/settle/accrue functions
- Check: does EVERY state-changing function call the update first?
- #1 bug source: function that SHOULD call update but DOESN'T
- Common: harvestYield() skips _settleEpoch(), unstake() skips _accrueInterest()

### Phase 4: BREAK COMPOSITION (3 min)
- External call BEFORE state update (CEI violation)?
- Hook/callback after state change — can it manipulate oracles?
- Cross-contract: A calls B calls A (reentrancy across contracts)?
- Arbitrary .call() to user-controlled address?

### Phase 5: THINK LIKE ATTACKER (3 min)
- Something for nothing? (mint without deposit)
- Something twice? (double claim, double withdraw)
- Someone else loses so I gain? (dilute stakers, inflate share price)
- Flash loan amplification? (1-block capital → outsized impact)
- Repeatable? (one-time = MEDIUM, repeatable = CRITICAL)
- Profit after gas? (if profit < gas, not exploitable)

### Phase 6: PATTERN SCAN (2 min)
- tx.origin authentication
- delegatecall to non-immutable target
- selfdestruct
- unchecked arithmetic blocks
- Division before multiplication
- Missing zero-address checks

### Phase 7: CROSS-CONTRACT ANALYSIS (v2)
- Build call graph: A→B→A cycles = cross-contract reentrancy
- External state dependency: reads balanceOf/getPrice from other contract
- Can that external state be manipulated within 1 tx?

### Phase 8: MULTI-TX ATTACKS (v2)
- Setup function writes state → exploit function reads it (2 txs)
- Epoch/period boundary: harvest/claim skips settlement
- No timelock between setup and exploit = exploitable

### Phase 9: ORACLE MANIPULATION (v2)
- Spot price without TWAP = flash-loan manipulable
- Missing staleness check (updatedAt)
- Single oracle source (no fallback)
- Oracle value used without bounds check (price > 0, < max)

### Phase 10: GOVERNANCE & TIMELOCK (v2)
- Governance without timelock = instant malicious execution
- Admin functions without timelock = key compromise = instant rug
- Flash-loan voting: balanceOf-based voting power without snapshot/lock
- Pause/unpause without delay

### Phase 11: ERC-4626 CHECKS (v2)
- First depositor inflation attack (no virtual shares/offset)
- totalAssets() uses balanceOf = manipulable via donation
- Missing deposit/mint limits (no circuit breaker)
- Wrong rounding direction (RoundUp in convertToShares = favors user)

### Phase 12: PROXY & UPGRADE (v2)
- Storage collision: no __gap or ERC-7201 namespaced storage
- Unprotected upgrade function (no onlyOwner)
- Re-initialization: initialize() without initializer modifier
- UUPS implementation not locked (_disableInitializers missing)

### Phase 13: CROSS-CHAIN BRIDGE (v2)
- Message replay: no nonce/executed tracking
- Unvalidated source chain (srcChainId without allowlist)
- No rate limiting / daily cap on bridge
- LayerZero compose message ordering

### Phase 14: INTEREST RATE MODEL (v2)
- Unchecked arithmetic in rate calculation (overflow)
- Rate subtraction can underflow → interest stops
- Mixed compound/simple interest = arbitrage

### Phase 15: ROUNDING DIRECTION (v2)
- mulDiv with RoundUp in deposit/withdraw = favors user (should favor protocol)
- Multiple divisions in one expression = precision loss
- ERC-4626 spec: convertToShares/convertToAssets must round DOWN

### Phase 16: SLITHER INTEGRATION (v2)
- Load Slither JSON output (--slither flag)
- Cross-reference: Slither HIGH/MEDIUM findings as ENTRY POINTS
- Filter known FP patterns (arbitrary-send-eth on wallet, weak-prng for time)
- Remaining findings → manual deep-dive surrounding code

## TOP 20 BUG PATTERNS (from drills + v2 phases)

| # | Pattern | Severity | Phase | Detection |
|---|---------|----------|-------|-----------|
| 1 | Accounting drift (totalX ≠ sum X) | CRITICAL | 2 | Check fee deduction in totalX update |
| 2 | Stale state (update not called) | HIGH | 3 | Find functions that skip settlement |
| 3 | Missing access control | HIGH | 1 | Variable set in constructor but never checked |
| 4 | Donation/inflation attack | HIGH | 2 | balanceOf accounting + donate/receive |
| 5 | Spot oracle (no TWAP) | HIGH | 9 | Flash loan → manipulate reserves → read price |
| 6 | Flash-loan governance | HIGH | 10 | Stake + vote + unstake in 1 tx |
| 7 | CEI violation | HIGH | 4 | External call before state write, no nonReentrant |
| 8 | Governance rug | CRITICAL | 10 | Admin can invest/lock all user funds |
| 9 | Epoch boundary skip | HIGH | 8 | harvest() doesn't settle epoch |
| 10 | Missing liquidation | MEDIUM | 5 | Lending without liquidate() function |
| 11 | Cross-contract reentrancy (A→B→A) | HIGH | 7 | Call graph cycle detection |
| 12 | Multi-tx setup→exploit | MEDIUM | 8 | Setup writes state, exploit reads it |
| 13 | Oracle staleness (no updatedAt) | MEDIUM | 9 | Chainlink without timestamp check |
| 14 | No governance timelock | HIGH | 10 | Instant proposal execution |
| 15 | ERC-4626 inflation (no virtual shares) | HIGH | 11 | First depositor attack |
| 16 | Storage collision (no __gap) | HIGH | 12 | Upgradeable without gap/ERC-7201 |
| 17 | Re-initialization (no initializer mod) | HIGH | 12 | initialize() callable multiple times |
| 18 | Cross-chain message replay | CRITICAL | 13 | No nonce/executed tracking |
| 19 | Interest rate overflow (unchecked) | HIGH | 14 | Unchecked arithmetic in rate calc |
| 20 | Wrong rounding direction | MEDIUM | 15 | RoundUp in convertToShares (favors user) |

## WORKFLOW (within manual review phase)
```
1. Triage tool findings first (dismiss FP from Slither/Mythril/etc)
2. manual_review.py → hypotheses for what tools MISSED (30 sec)
3. Read hypotheses → dismiss false positives (5 min)
4. Survivors → deep trace + PoC (15 min)
5. Cross-validate with tool output
6. Verdict
```

## DRILL SERIES
Location: `~/.hermes/superagent-v7/tools/manual-review-drills/`
- drill1.sol — YieldVault (inflation + double-count)
- drill2.sol — LendingPool (self-liquidation)
- drill3.sol — StakingVault (MasterChef + oracle)
- drill4.sol — VaultManager+PriceFeed (cross-contract)
- drill5.sol — EpochVault (multi-tx timing)
- drill6.sol — Gov+Staking+Treasury (governance rug)
- drill7.sol — ProtocolX (accounting drift, real C4 patterns)
- drill8_methodology.sol — 0-Day Hunt Framework

## ATTENTION PRIMITIVES — decide WHERE a bug can be, before reading proof math

- **Verification behind a boolean** (`if (proofsEnabled) { ECDSA.recover(...); require(validSigners[...]) }`).
  A cryptographic check that can be switched off moves the trust into a state flag. Enumerate four
  things: the default written at deploy/initialize, who can set it (owner? or the very proposer/
  attester being constrained?), whether it is one-way (`enable*` with no disable), and what the
  unverified fallback trust is. A party who can flip the gate that constrains them is a lead; a gate
  only the owner flips with the flag on from genesis is centralization, not a finding.
- **Prove+finalize merged / no challenge window.** When the challenge step is gone (finalize is a
  no-op, or prove and finalize are one call), the *only* remaining gate is the proposer/attester
  identity and that identity's state. Hunt there — who can *become* proposer/signer/attester,
  uninitialized or front-runnable proxy `initialize`, signature domain/signer registry — not in the
  Merkle/proof arithmetic, which is usually copied verbatim from audited upstream bedrock.
- **Read the exit path before the entry path.** In bridge/portal code start at the function that
  actually moves value (`proveAndFinalize*`, `finalizeWithdrawal*`, ERC20/custom-gas-token branch),
  because that is where a chosen index, a stale root, or an accounting variable pays out. Audit any
  custom-gas-token branch as separate code: it transfers tokens the native path never touches and is
  the usual divergence from upstream.
- **Ring-buffer / append-only oracle indices.** In a ring buffer the *oldest* slot is the next write
  slot (`(latest + 1) % n`) and the lookup search must range over the population window mapping
  logical→physical with `idx % len`. A search that walks physical indices without the modulo wrap
  silently reads unwritten slots; a `latest/next` counter that keeps increasing while the array stops
  growing indexes out of bounds. Then check whether the index is caller-supplied and whether a root
  that has been *overwritten* is still accepted for its block number.
- **Hardcoded constants are hypotheses, not findings.** Grep the whole downloaded tree (including
  vendored libs) for the constant and for its symbolic name. Present only in the project's own file
  = project-specific value; compare to the upstream source of truth (genesis/spec) before claiming a
  soundness problem. A hardcoded genesis/state root (output root, message-passer storage root) is
  only exploitable if the attacker-supplied proof key can exist in the trie that root names: a root
  whose trie holds nothing but fixed predeploy slots (implementation/admin slots) can prove nothing,
  so "forged withdrawal against the genesis output" is dead even when the constant is wrong. Check
  the trie contents, not the constant's value, before writing it up.
- **Execution order inside the money function.** Read the sequence literally: emit → reentrancy
  guard → already-finalized check → state write → external call. An event emitted before the guard
  is an event-only quirk (no state), not a finding; a state write after the external call is CEI and
  is. Also diff each deviation from the audited upstream base against the contract's own docstring —
  when the deviation is *documented* ("removed finalization period", "limited number of outputs"),
  it is design, and design claims are not paid findings.

## ACCESS-CONTROL SWEEP — the modifier list is not the answer

- **Never conclude "no access control" from a modifier list.** Inline checks are the common style:
  `function release() external { if (msg.sender != distributor) revert NotDistributor(); ... }`.
  Scan the function BODY for `msg.sender` / `_msgSender` / `tx.origin` before flagging anything.
- Detect the *presence* of any modifier (strip only visibility/payable/virtual/override/returns), do
  not allow-list names like `only*`: custom names (`proxyCallIfNotAdmin`, `whenNotPaused`) slip an
  `only[A-Z]` regex and manufacture false "unprotected" hits that waste a whole pass.
- Internal helpers (`_withdraw`, `_transferFrom`, `_localRegister`) always look unprotected — their
  authz lives in the public callers. Flag only `external`/`public` first, then read the caller chain.
- **`cast call` is an authorization oracle.** `eth_call` executes the body against live state, so a
  call from a foreign sender that *succeeds* proves no caller check fired; a revert naming a role/authz
  error is the negative result. Values of 0/self for args are enough for the probe. Interpret a success
  only after reading the source — permissionless-by-design (e.g. `withdrawETH()` to a fixed
  `paymentReceiver`, quoter paths, `poke`/`distribute` triggers) is not a bug.
- **`cast call <implAddr> "getter()(type)" --rpc-url <rpc>`** reads immutables and constructor-written
  state straight off an implementation contract — the way to learn defaults (`maxOutputCount`,
  `proofsEnabled`) when only a proxy or deployer address is in scope. Keep a `cast` RPC access in the
  loop: name it in the constants/state checklist, since a hardcoded value you can read live is not a
  hypothesis any more.
- Resolve proxy → implementation on-chain (`implementation()`, `admin()`, EIP-1967 slot
  `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`) before reasoning about which
  contract the money path actually runs in.

## AUDITING A NEW RELEASE OF AN AUDITED CONTRACT

When scope is a versioned release (`v1.5.0`, `v0.3.0`) of code that already has audits:
1. Prove the deployed source matches the tag (Sourcify v2 / `cast code` + keccak) **before** logic work.
2. Diff with comments stripped (comment-strip + `difflib`), read only expression/order/authz hunks;
   `require → revertWithError`, `i++ → ++i`, `--counter` before validation are equivalent when the
   function still reverts — do not write them up.
3. Recompute every storage-slot constant (`cast keccak`), verify hand-written assembly by hand
   (word count, prefix offset, free-memory pointer), and inventory `certora/specs/*.spec` rule names
   to know which properties are already machine-checked and where to stop.
4. A guard that is called **before** the authz check is not a bypass when the following revert rolls
   the log back; a fix already sitting in the vendor's repo (even unreleased) makes the bug "known".

Commands, the exact trap list, and the 0-finding closing protocol: `references/version-diff-hunting.md`.

## PITFALLS
- **Calibrate a sweep before trusting a null result.** A sweep that returns zero candidates has only
  proven that its detector is blind, not that the code is clean — run it against one case you already
  know is reachable and unguarded; if it misses that, the instrument is wrong, not the target.
- EOA-vs-contract escapes like `msg.sender == address(0)` in a proxy modifier (transparent-proxy
  pattern) are only reachable from `eth_call`/simulation, not from on-chain execution. Do not report
  them; verify the escape is unreachable before the finding, not after writing it up.
- False positive rate 60-80% is NORMAL. Don't submit without PoC.
- MasterChef pattern (accRewardPerShare/rewardDebt) is PROVEN. Don't waste time.
- "Governance can do X" is NOT a valid dismissal. Governance = attack vector.
- Always calculate PROFIT. "This might be exploitable" is NOT a finding.
- Missing function (no liquidation) IS a bug, not just "design choice".

## DAILY PRACTICE
- 07:00: Read 1 accepted C4/Sherlock report. Reconstruct attack in head.
- 09:00: Hunt 1 contract with 6-phase framework.
- 12:00: Verify manual findings vs tools.
- 15:00: Re-drill (timed, beat previous).
- 18:00: Update pattern library.
