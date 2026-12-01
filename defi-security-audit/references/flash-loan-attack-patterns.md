# Flash Loan Attack Patterns — Verified Math + PoC

## Pattern 1: Oracle Manipulation (bZx, Harvest Finance)

```
Setup: Pool has 10000 tokenA + 20000 tokenB → price = 2.0 B/A
Attack:
  1. Flash loan 5000 tokenA
  2. Dump into pool: newReserveA = 15000, newReserveB = k/15000 = 13333
  3. New price = 13333/15000 = 0.889 (crashed 55%!)
  4. Deposit tokenB as collateral at normal price
  5. Borrow tokenA at crashed price (cheap)
  6. Repay flash loan + 0.05% fee
  7. Profit = borrowed - fee

Math verified:
  Normal price: 2.0e18
  Manipulated:  0.889e18 (55% crash)
  TWAP impact:  0.37% (12s block / 1800s window)
```

## Pattern 3: Liquidation Attack (Mango Markets)

```
Setup: Victim has 100 ETH collateral, 150K USDC debt, ETH=$2000
  Health ratio = 200000/150000 = 133% (healthy)

Attack:
  1. Flash loan ETH, dump → price crashes to $1400
  2. Health ratio = 140000/150000 = 93% (LIQUIDATABLE at 80%!)
  3. Liquidate: pay 150K USDC, get ETH at 5% discount
  4. ETH to seize = 150000 * 1.05 / 1400 = 112.5 ETH
  5. But victim only has 100 ETH! (protocol bug: no cap)
  6. Buy back ETH cheap, repay flash loan
  7. After price recovers: 100 ETH = $200K, paid $150K → profit ~$50K
```

## Pattern 4: Governance Attack (Beanstalk $182M)

```
Setup: 100M gov tokens, 20% quorum = 20M
Attack:
  1. Flash loan 21M tokens (> quorum)
  2. Delegate voting power to self
  3. Pass malicious proposal (drain treasury)
  4. Execute immediately (NO TIMELOCK!)
  5. Sell tokens, repay flash loan
  6. Profit: $82M

Defense:
  → Snapshot voting power BEFORE proposal creation
  → 24-48h timelock on execution
  → Flash loan must be repaid in same tx → can't hold for timelock
```

## Pattern 5: Recursive Leverage (0 capital, 3x exposure)

```
Flash loan 1000 ETH, LTV = 75%:
  Loop 1: deposit 1000, borrow 750
  Loop 2: deposit 750, borrow 562
  Loop 3: deposit 562, borrow 421
  Loop 4: deposit 421, borrow 316
  Loop 5: deposit 316, borrow 237
  Total exposure: 3050 ETH with 0 capital!
  Total debt: 2049 ETH
  Liquidation if ETH drops >10.4%

Risk: Very sensitive to price drops
Profit: If yield > borrow rate, earn on 3x with 0 capital
```

## TWAP vs Spot Defense

```
Spot manipulation: 55% price change (1 block)
TWAP impact: manipulation × (12s / 1800s) = 0.37% change
→ TWAP barely affected, spot crashed
→ ALWAYS check: does protocol use spot or TWAP?
```
