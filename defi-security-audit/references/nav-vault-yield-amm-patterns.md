# NAV Vault + Yield AMM Audit Patterns
# From: Sherlock Tare (9/9 PoC), Pendle (10/10 PoC), EigenLayer (7/7 PoC)

## NAV-Based Vault Bugs (ERC-7540 async deposit/redeem)

### portfolioFactor Inflation
- CALCULATING_AGENT sets factor up to 2x → NAV doubles
- Redemption at inflated price extracts excess from vault
- BOUNDED by idleLiquidity() check (can't drain more than idle USDC)
- Max redeemable shares = idle * totalSupply / lastNav

### NAV Staleness
- lastNav cached from last updateNav() computation
- Loan defaults between computations → true NAV drops, lastNav stays high
- Redeemer gets assets based on stale (higher) NAV → excess extracted
- Window = maxNavAge config (e.g., 4h = significant window)
- _requireFreshNav() checks: navStart==0, lastNav>0, nonce match, config match, age

### Collected Cash Double-Count
- After collectCashflows(): USDC balance increases (cash received)
- BUT loan value still includes investorPrincipalWithdrawable + investorInterestWithdrawable
- NAV = balance + loanValue → cash counted TWICE
- Amplified by portfolioFactor: double-count * factor

### Servicer Valuation Manipulation
- Servicer controls loan status + nextDueDate → determines discount bucket
- Active+current = factor 1.0, ChargedOff = factor ~0.2
- Attack: set ChargedOff → NAV drops 73% → deposit cheap → restore → redeem high
- 75% profit confirmed in PoC
- Requires servicer collusion (role-gated) — check contest scope!

### Contest Scope Warning
Sherlock Tare README: "Servicer is trusted. Calculating Agent is trusted."
→ portfolioFactor + servicer findings = OUT OF SCOPE
→ NAV staleness affecting untrusted investors = POTENTIALLY IN SCOPE
→ "if they can hurt OTHER loans/users, this can be considered valid"

## Yield Tokenization AMM (Pendle)

### rateScalar Explosion Near Expiry
- rateScalar = scalarRoot * 365days / timeToExpiry
- At 1 second: rateScalar = 3.15e25 (extreme sensitivity)
- Small trades near expiry → massive rate swings → oracle manipulation
- TWAP mitigates single-block, but low liquidity + multi-block = risk

### Proportion Cap (96%)
- MAX_MARKET_PROPORTION = 0.96e18
- Prevents buying/selling almost all PT
- logit(0.96) = ln(24) ≈ 3.178 = max lnProportion

### skim() vs sync()
- Pendle skim(): sends excess to treasury, accounting UNCHANGED → SAFE
- Basin sync(): reads balanceOf, updates reserves → VULNERABLE
- Key difference: skim doesn't affect share price

### Rounding Direction
- LP entry: rawDivUp (user pays MORE)
- LP exit: divDown (user gets LESS)
- Always favors protocol → no exploitation possible

### Fee Asymmetry
- Sell PT: fee = preFeeAsset * (1 - feeRate)
- Buy PT: fee = (preFeeAsset * (1 - feeRate)) / feeRate
- Buy fee larger (÷ feeRate < 1) → by design, not exploitable

### Storage Safety
- int128 max = 1.7e38 (trillion times ETH supply) → no overflow
- uint96 max = 7.9e28 (safe for any realistic rate) → no overflow

## EigenLayer Slashing Math

### slashingFactor Rounding to Zero
- slashingFactor = mag * beaconSF / WAD
- When mag < 1e9 AND beaconSF <= 1e9 → slashingFactor = 0
- Staker loses ALL withdrawable shares while operator NOT fully slashed
- Requires ~30x slashes of 50% (extreme edge case)
- Not exploitable for profit, but total loss for affected stakers

### DSF (DepositScalingFactor)
- "Forgives" prior slashing for new deposits
- Prevents gaming around slash events
- Precision loss < 0.1% (negligible)

### Withdrawal Delay
- Shares remain slashable during delay → can't escape slashing
- Slashing applied at END of delay period
