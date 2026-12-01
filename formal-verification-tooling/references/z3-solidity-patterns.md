# Z3 Patterns for Solidity Protocol Math

Concrete encodings that worked on real protocol libraries (Aave V4, MiniPerpDEX).

## SharesMath Virtual Offset (ERC4626 inflation defense)
```python
VIRTUAL = 10**6
# toSharesDown: assets * (totalShares + VIRTUAL) / (totalAssets + VIRTUAL)
shares = assets * (totalShares + VIRTUAL) / (totalAssets + VIRTUAL)
# With virtual offset, first depositor gets ~1:1 even when pool empty
# → inflation attack blocked because virtual dominates
```
**Gotcha:** Z3 may report "inflation possible" with tiny totals (ts=1, ta=2).
This is a division artifact — verify the state is REACHABLE via contract flow.
In practice Hub.add has `require(shares > 0)` which blocks the 0-share case.

## Rounding Direction Verification
```python
# draw uses ceil (user gets MORE debt shares — protocol-favoring)
drawnShares = (amount * RAY + index - 1) / index  # ceil
# restore uses floor (user burns FEWER shares — leaves phantom debt)
restoredShares = (amount * RAY) / index  # floor
# gap = ceil - floor = 0 or 1 share → dust, not exploitable
```

## Liquidation Bonus Bounds
```python
# bonus = minBonus + (maxBonus - minBonus) * (THRESHOLD - hf) / (THRESHOLD - hfMaxBonus)
# PROVEN: bonus never exceeds maxBonus when hf > hfMaxBonus (mulDivDown)
# Initial Z3 "exceeds" result was Int division artifact — re-check with floor div
```

## Premium Underflow Reachability
```python
# calculatePremiumRay = premiumShares * drawnIndex - premiumOffsetRay
# Underflow if premiumOffsetRay > premiumShares * drawnIndex
# Z3 finds it theoretically possible, BUT:
# → restoredPremiumRay <= premiumDebtRay always (capped by .min())
# → state NOT reachable via liquidation/repay paths
# Always trace reachability after Z3 counterexample!
```

## totalAddedAssets Underflow
```python
# totalAdded = liquidity + swept + owed.fromRayUp() - realizedFees - unrealizedFees
# Theoretically underflows if fees > liquidity + owed
# BUT: owed grows faster than fees (fees = % of interest growth)
# Only reachable with deficit + zero mintFeeShares — extremely unlikely
```

## Workflow: Z3 Counterexample → Reachability Check
1. Z3 finds counterexample (sat)
2. Ask: "Is this state reachable through actual contract functions?"
3. Trace the call paths that would produce the counterexample inputs
4. If unreachable → property holds in practice (document why)
5. If reachable → REAL BUG, write PoC

This two-step (Z3 + reachability) avoids false positives that plague
pure-SMT approaches on complex protocol state machines.
