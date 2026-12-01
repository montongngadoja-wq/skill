# Arcadia Finance — Audit Findings & Architecture Notes

## Architecture
- LendingPool (Guardian + TrustedCreditor + DebtToken + InterestRateModule)
- Tranches are Solmate ERC4626 (Senior/Junior)
- DebtToken is inverted-rounding ERC4626 (debt tracking)
- External: Vault (collateral), Liquidator (Dutch auction)

## Key Security Properties
- ERC4626 inflation attack mitigated: `totalAssets()` reads from LendingPool's `realisedLiquidityOf`, NOT `balanceOf(this)`. Direct token transfers don't affect share price.
- `donateToTranche()` has `10^decimals` threshold (prevents first-minter attack)
- CEI pattern throughout (no ReentrancyGuard, but state before external calls)
- Tranche locked during auctions (prevents JIT liquidity + frontrunning bad debt)
- DebtToken non-transferable (no approve/transfer/permit)

## Findings (no CRITICAL/HIGH)
1. **No ReentrancyGuard** — CEI only. Fragile to future modifications.
2. **doActionWithLeverage** — NO redundant health check after vaultManagementAction. Trusts Vault.
3. **Interest rate flash manipulation** — deposit huge → rate drops → borrow → withdraw. Not profitable (origination fee + rounding > savings).
4. **skim() permissionless** — safe (delta always ≥ 0, blocked during auctions)
5. **Tokens sent to Tranche unrecoverable** — not counted in totalAssets, no rescue function

## What to Target Instead
- Vault implementation (vault-v2) — complex action logic, external DeFi calls
- Liquidator — Dutch auction timing, auction proceeds handling
- ActionHandler integrations — external protocol interactions
- Oracle/risk module — collateral valuation

## Lesson
Well-audited lending protocols (CertiK + Halborn) have solid cores. Bug hunters should focus on EDGES: integrations, external calls, composability, post-audit changes.
