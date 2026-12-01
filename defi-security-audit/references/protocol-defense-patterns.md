# Protocol Defense Patterns — Quick Reference
# From studying 8 protocols: Arcadia, Morpho, Aave V3, EtherFi, Lido, Kelp, Basin, EigenLayer

## TVL Accounting (Critical for Inflation Attack Immunity)

| Protocol | Method | Inflation Safe? |
|----------|--------|-----------------|
| Arcadia V2 | balanceOf-based + donateToTranche() | ❌ VULNERABLE |
| Basin | balanceOf-based + sync() | ❌ VULNERABLE |
| Morpho | Stored (totalSupplyAssets += deposit) | ✅ IMMUNE |
| Aave V3.1 | virtualUnderlyingBalance (stored) | ✅ IMMUNE |
| EtherFi | Stored (totalValueInLp/OutOfLp) | ✅ IMMUNE |
| Lido | Stored (buffered + CL validators) | ✅ IMMUNE |
| Kelp (rsETH) | Plain mintable ERC20 (no shares) | ✅ N/A (no share price) |
| EigenLayer | balanceOf + 1e3 virtual offset | ✅ MITIGATED (1000× cost) |

**Rule:** If protocol uses `balanceOf(address(this))` for accounting AND has any permissionless function that affects balance (donate, sync, skim) → inflation attack vector exists.

**Token type → attack class mapping:**
| Token type | Inflation? | Primary risk to audit |
|-----------|-----------|----------------------|
| Share-based rebasing (stETH, eETH) | No | Oracle rate manipulation |
| ERC4626 with virtual shares | No | Virtual shares deployed = 0? |
| ERC4626 without virtual shares | YES | Donation attack |
| Plain mintable ERC20 (rsETH) | N/A | Mint access control + oracle rate |

## Share Conversion Protection

| Protocol | Method | Value |
|----------|--------|-------|
| Arcadia V2 | VAS (virtual assets/shares) | 0 (deployed) ❌ |
| OZ ERC4626 | _decimalsOffset() | 0 (default) ⚠️ |
| Morpho | VIRTUAL_SHARES | 1e6 ✅ |
| Aave Stata | Rate-based (not share-based) | N/A ✅ |
| EtherFi | Share-based rebasing (no ERC4626) | N/A ✅ |
| Lido | Share-based rebasing (stone in elevator) | N/A ✅ |

**Rule:** Check virtual shares value. VAS=0 + permissionless donate = exploitable. VAS≥1e6 = attack cost prohibitive.

## Defense Layer Inventory

| Defense | Morpho | Aave | EtherFi | Lido | Kelp | Arcadia | Basin | EigenLayer |
|---------|--------|------|---------|------|------|---------|-------|------------|
| Stored accounting | ✅ | ✅ | ✅ | ✅ | ✅ mint-ctrl | ❌ | ❌ | ⚠️ balOf+1e3 |
| Virtual shares | ✅ 1e6 | N/A | N/A | N/A | N/A | ❌ 0 | ❌ | ✅ 1e3 |
| ReentrancyGuard | ❌ (optimistic) | ❌ (optimistic) | ✅ dual | ✅ | unknown | ❌ | ❌ | ✅ |
| Rate non-decrease | N/A | N/A | ✅ | N/A | N/A | ❌ | ❌ | N/A |
| Rebase/period cap | N/A | N/A | ✅ 25bps | ✅ stake limit | ✅ 5K ETH/day | N/A | N/A | N/A |
| Snapshot+verify | ❌ | ❌ | ✅ | ❌ | unknown | ❌ | ❌ | ❌ |
| Permissionless rebalance | N/A | N/A | N/A | ✅ | N/A | ❌ | ❌ | N/A |
| Bad debt isolation | ✅ per-market | ✅ deficit | N/A | ✅ socialize | unknown | ❌ cascade | N/A | ✅ slashing |
| Escrow segregation | N/A | N/A | ✅ | N/A | unknown | ❌ | N/A | N/A |
| Rate limiting mint/burn | N/A | N/A | ✅ | N/A | ✅ period cap | ❌ | ❌ | N/A |
| Withdrawal delay+slashing | N/A | N/A | N/A | N/A | N/A | N/A | N/A | ✅ |
| DepositScalingFactor | N/A | N/A | N/A | N/A | N/A | N/A | N/A | ✅ |
| Allocation delay | N/A | N/A | N/A | N/A | N/A | N/A | N/A | ✅ |

## Patterns Worth Stealing (for code quality assessment)

### 1. Snapshot + Verify (EtherFi PriorityWithdrawalQueue)
```
Before: snapshot balances
Execute: operation
After: verify post-conditions match expected
→ Catches internal bugs that unit tests miss
```

### 2. nonDecreasingRate (EtherFi LiquidityPool)
```
modifier: P1*S0 >= P0*S1 (rate can't decrease during operation)
→ Prevents any operation from diluting existing holders
```

### 3. Rate-based ERC4626 (Aave Stata Token)
```
shares = assets * RAY / liquidityIndex (NOT totalShares/totalAssets)
→ Inflation attack IMPOSSIBLE (rate is global, monotonically increasing)
→ Donation can't affect rate
```

### 4. Permissionless forceRebalance (Lido VaultHub)
```
ANYONE can fix unhealthy vault
→ Don't wait for owner/governance
→ Uses vault's own funds
```

### 5. Optimistic Accounting (Morpho)
```
State update → callback → transferFrom
→ Re-entry = pay again = no profit
→ Saves 20K gas vs ReentrancyGuard
```

### 6. Anti-Loop in Report (Lido VaultHub)
```
maxLiabilityShares prevents: fund → mint → burn → apply old report → withdraw
→ Conservative: locks MORE than needed
```

### 7. External rate-set with period cap (Kelp rsETH)
```
Rate is SET by oracle operator (not DEX-computed) → harder to flash-manipulate
Period cap (5K ETH/day) limits flash-loan deposit exposure
Trade-off: centralization risk (oracle operator compromised = arbitrary rate)
```

### 8. Magnitude-Based Slashing + DSF (EigenLayer)
```
maxMagnitude starts at WAD (1e18), decreases on each slash
slashingFactor = maxMagnitude (× beaconChainSlashingFactor for beacon ETH)
withdrawable = depositShares × DepositScalingFactor × slashingFactor

DSF "forgives" prior slashing for new deposits:
  if prevDepositShares == 0: DSF = DSF / slashingFactor (fresh start)
  else: DSF = (currentShares + added) / ((prevShares + added) × slashingFactor)

Withdrawal delay: shares remain SLASHABLE during MIN_WITHDRAWAL_DELAY_BLOCKS
  → can't escape slashing by queueing withdrawal
  → slashing applied at END of delay (not queue time)

Allocation/deallocation delays prevent "slash and run":
  → new allocation: not slashable until delay passes
  → deallocation: remains slashable until delay passes

EDGE CASE (confirmed PoC 7/7): slashingFactor rounds to 0 when mag < 1e9 AND beaconSF ≤ 1e9
  → stakers lose ALL withdrawable shares even though operator NOT fully slashed
  → requires ~30× slashes of 50% — extreme edge case, not exploitable for profit
```

## Target Selection Insights

**Mature protocols with 5+ defense layers = nearly impossible to find bugs in core.**
- Morpho (555 lines, 3 layers): 0 bugs
- Aave V3.1 (21K lines, 4 layers): 0 bugs
- EtherFi (39K lines, 6 layers): 0 bugs
- Lido (36K lines, 5 layers): 0 bugs

**Where bugs actually are:**
- Protocols with 1-2 defense layers (Arcadia, Basin) → found bugs
- EXTENSIONS of mature protocols (Stata token, VaultHub, custom IRMs)
- Protocol deployed < 6 months
- V1→V2 upgrades (removed protections)
- Cross-protocol integrations built ON TOP of mature protocols

**ROI heuristic:**
```
HIGH ROI: new deploy (<3mo) + open source + <2 audits + TVL $10M-$500M
MED ROI:  V1→V2 upgrade + open source + check regressions
LOW ROI:  3+ years + 4+ audits + $5B+ TVL (Morpho, Aave, Lido, EtherFi)
ZERO ROI: closed source + no Etherscan API key (Kelp — can triage but can't confirm bugs)
```

**Closed-source red flag:** A protocol with $1B+ TVL and fully private GitHub + no verified
source is itself a risk factor. You can black-box triage (see SKILL.md "Black-box on-chain
audit") but cannot confirm a bug for submission without source. Prefer open-source targets.

**User preference:** When user says "audit X" / "coba X" / "pelajari X", they may want BOTH:
1. Study code patterns as reference (for learning)
2. Hunt for bugs (for bounty)
Do both simultaneously — extract patterns AND look for vulnerabilities. If they say
"cari bug" specifically, weight toward bug hunting; if "pelajari", weight toward patterns.
