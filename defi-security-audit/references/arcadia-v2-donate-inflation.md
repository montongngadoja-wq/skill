# Arcadia Finance V2 — donateToTranche Inflation Attack (Case Study)

## Finding Summary
`donateToTranche()` in LendingPool V2 vulnerable to first-depositor inflation attack.
V1 protection removed, intended VAS mitigation deployed as 0. Submitted to HackenProof as HIGH.

## Contracts (Base Mainnet)
| Contract | Address |
|----------|---------|
| LendingPool (WETH) | `0x803ea69c7e87D1d6C86adeB40CB636cC0E6B98E2` |
| LendingPool (USDC) | `0x3ec4a293Fb906DD2Cd440c20dECB250DeF141dF1` |
| Tranche Sr (WETH) | `0x393893caeb06b5c16728bb1e354b6c36942b1382` |
| Tranche Sr (USDC) | `0xefe32813dba3a783059d50e5358b9e3661218dad` |

## Root Cause
V1 (`arcadia-lending`): `require(ERC4626(tranche).totalSupply() >= 10**decimals)` — REMOVED in V2.
V2 (`lending-v2` LendingPool.sol line 363): no threshold check. Comment says "use virtual shares"
but Tranche VAS deployed as 0.

```solidity
// Tranche.sol line 295
shares = supply == 0 ? assets : assets.mulDivDown(supply + VAS, totalAssets() + VAS);
// VAS = 0 on both deployed tranches → no protection
```

## Attack
```
1. deposit(1 wei) → 1 share (supply=0, shares=assets)
2. donateToTranche(0, 100 WETH) → 1 share = 100 WETH
3. victim deposit(10 WETH) → shares = 10e18 * 1 / 100e18 = 0 (rounds to zero)
4. attacker redeem(1) → ~110 WETH
```
Repeatable: after redeem, totalSupply returns to 0.

## VAS On-Chain Verification (key technique)
```
WETH Tranche: convertToShares(1000000) = 895898
  VAS=0:  1000000 * 108892525884111683494 / 121545612218438310302 = 895898 ✅ MATCH
  VAS=1e18: 896720 ❌
  → VAS = 0 confirmed
```

## Severity: HIGH (not CRITICAL)
- Bug exists in code ✅
- NOT exploitable on live pools (totalSupply already large)
- Exploitable on NEW pool/tranche deployment or if totalSupply resets to 0
- Permissionless, direct fund loss when conditions met
- Lesson: don't overclaim CRITICAL — needs conditions = HIGH

## Category for submission
"Price Manipulation" / "Share Price Manipulation" (inflates share price via donation)
NOT: access control, reentrancy, oracle, front-running, DoS

## Other findings from this audit (lower severity)
- LiquidatorL2 `bid()`: assets transferred to bidder BEFORE payment collected (callback risk) — MEDIUM
- `_calculateTotalShare`: division by zero if any asset has 0 balance → auction bricked — MEDIUM
- Sequencer downtime resets auction startTime without bound — LOW
- `flashAction` callback pattern trusts Account for health check — LOW

## Repo notes
- `lending-v2` repo clones but missing `lib/accounts-v2` submodule (private)
- Can't compile tests without submodule, but src/ readable for manual audit
- Arcadia uses EIP-1167 minimal proxies + Gnosis Safe 2/5 multisig for guardian/treasury
