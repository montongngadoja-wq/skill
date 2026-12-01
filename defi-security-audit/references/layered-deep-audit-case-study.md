# Layered Deep Audit Case Study: Flying Tulip Bounty #248

## Context
- Bounty: Sherlock bug bounty #248, $100K-$1M CRITICAL
- Protocol: Flying Tulip (FT token + Perpetual PUT NFTs + yield wrappers)
- Chains: Ethereum (active, $150M+ TVL), Sonic, BSC, Avalanche, Base
- Contracts: PutManager, pFT (ERC721), ftYieldWrapper, CircuitBreaker, FlyingTulipOracle, AaveStrategy, YieldClaimer, pFTMarketplace
- Source: ~3,000 lines from Blockscout verified source (eth.blockscout.com keyless API)

## What Layers 1-2 Found (Surface)
- Slither + 5 custom detectors + Semgrep 5 rules: 14 findings, all LOW/INFO
- Fork tests on 5 chains: 19/19 PASS, all invariants hold
- Pricing math fuzz (50K Echidna): ALL PASSING
- PUT data integrity (169 sampled): 0 anomalies
- Wrapper accounting: all match
- CircuitBreaker: all wrappers registered and protected
- Verdict at this point: "No bug worth submitting"

## What Layer 3 Found (The Real Bug)
**Docs-vs-onchain divergence check:**

Docs listed strategy addresses:
- USDC: 0x0987fb9Ae6CDc6E71DeFcf710833ACfc36e3ba7D (AaveStrategy)
- USDT: 0x51e85E0820a508B0a1034aB1fa4F260372F3DB03 (AaveStrategy)
- wETH: 0x2e43F825FBA9018D6303E9CF978cAd9Ac54B04AE (AaveStrategy)

On-chain actual strategies (via `wrapper.strategies(0)`):
- USDC: 0xCFb9D82C426335C458ED78625B29B013c632FF2C (Spark Savings spUSDC vault)
- USDT: 0xF20119F84b7D54B6B1d6392EFEf19658515f99a8 (Spark Savings spUSDT vault)
- wETH: 0x3f537EF4313297b53BB827C02f3CC381Ad080AEb (Spark Savings spETH vault)

**Strategy type identification (Layer 6):**
- Probed function signatures: `aToken()` → NO, `pool()` → NO, `convertToAssets()` → YES
- Identified as ERC4626 vaults (Spark Savings by MakerDAO/Sky)
- Vault names confirmed: "Spark Savings USDC" (spUSDC), "Spark Savings ETH" (spETH)

## What Layer 7 Found (Withdrawal Limits)
```solidity
// For each strategy, compare maxWithdraw vs full position:
uint256 stratShares = IERC20(vault).balanceOf(strategy);
uint256 fullValue = IERC4626(vault).convertToAssets(stratShares);
uint256 maxW = IERC4626(vault).maxWithdraw(strategy);
```

Results:
| Asset | Position Value | maxWithdraw | Locked | Locked % |
|-------|---------------|-------------|--------|----------|
| USDC  | $15.42M       | $9.99M      | $5.43M | 35.22%   |
| wETH  | 4,792 ETH     | 2,500 ETH   | 2,292 ETH | 47.83% |
| USDT  | $17.23M       | $17.23M     | $0     | 0% (fully liquid) |

## Impact
- Users with PUT positions backed by USDC or wETH CANNOT divest their full position
- `divest(id, full_ft_amount)` → `wrapper.withdraw(collateralNeeded)` → collateralNeeded > maxWithdraw → REVERT
- Users must use `maxDivestable()` and divest in chunks over time as vault frees up liquidity
- NOT disclosed in KNOWN_ISSUES.md, NOT in docs, NOT mentioned anywhere
- Docs still say "AaveStrategy" which is fully liquid — misleading

## Severity Assessment
- MEDIUM-HIGH: Permissionless impact (any user with large PUT affected), fund accessibility at risk, undisclosed
- Not CRITICAL: funds exist and are accessible in chunks, not permanently lost
- Not LOW: 35-48% of collateral effectively locked, significant UX/solvency concern

## Key Lessons
1. **Code can be perfect but deployment state can diverge from docs** — always verify on-chain reality
2. **Strategy replacement is an invisible attack surface** — no tool detects "docs say X but chain has Y"
3. **External vault withdrawal limits are a composability risk** — protocol assumes full liquidity but vault disagrees
4. **Don't stop at "all tests pass"** — the bug was in the DEPLOYMENT, not the CODE
5. **Layer 3 (docs-vs-onchain) is the highest-ROI check for mature, well-audited protocols** — code-level bugs are already found, but operational changes aren't tracked

## Reproduction
```bash
# 1. Get docs-listed strategy addresses from bounty page/docs
# 2. Compare to on-chain:
cast call $WRAPPER "strategies(uint256)(address)" 0 --rpc-url $RPC
# 3. If different, identify the new contract:
cast call $NEW_STRAT "positionToken()(address)" --rpc-url $RPC
cast call $VAULT "name()(string)" --rpc-url $RPC
# 4. Check withdrawal limits:
cast call $VAULT "maxWithdraw(address)(uint256)" $STRATEGY --rpc-url $RPC
cast call $VAULT "convertToAssets(uint256)(uint256)" $SHARES --rpc-url $RPC
# 5. If maxWithdraw < convertToAssets(shares) → LOCKED FUNDS FINDING
```
