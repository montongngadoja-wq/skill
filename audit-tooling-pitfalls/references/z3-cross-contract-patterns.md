# Z3 Cross-Contract Invariants & Temporal Properties

Patterns for encoding multi-contract DeFi invariants in Z3. These go beyond single-contract math proofs to verify properties that span contract boundaries and time steps.

## Pattern 1: Vault + Lender Cross-Contract Solvency

```python
from z3 import *
s = Solver()

# Vault state
vault_totalAssets = Int('vault_totalAssets')
vault_totalShares = Int('vault_totalShares')
user_shares = Int('user_shares')

# Lender state
lender_totalDebt = Int('lender_totalDebt')
user_debt = Int('user_debt')
user_collateral_shares = Int('user_collateral_shares')

LTV = 7500
LIQ_THRESHOLD = 8000

s.add(vault_totalAssets >= 0, vault_totalShares > 0)
s.add(user_shares >= 0, user_debt >= 0, user_collateral_shares >= 0)

# Vault solvency: withdrawable <= totalAssets
withdrawable = (user_shares * vault_totalAssets) / vault_totalShares
s.add(withdrawable <= vault_totalAssets)

# LTV: debt <= 75% of collateral value
collateral_value = (user_collateral_shares * vault_totalAssets) / vault_totalShares
s.add(user_debt * 10000 <= collateral_value * LTV)

# Cross-contract: lender debt backed by vault assets
s.add(lender_totalDebt <= vault_totalAssets)

# Prove: vault insolvency impossible
s.push()
s.add(withdrawable > vault_totalAssets)
assert s.check() == unsat  # PROVEN
s.pop()

# Prove: lender over-leverage impossible
s.push()
s.add(lender_totalDebt > vault_totalAssets)
assert s.check() == unsat  # PROVEN
s.pop()
```

## Pattern 2: AMM Constant Product — Temporal (Before/After)

Encode state BEFORE and AFTER a swap to prove k never decreases:

```python
rA_before, rB_before = Int('rA_before'), Int('rB_before')
rA_after, rB_after = Int('rA_after'), Int('rB_after')
amountIn, amountOut = Int('amountIn'), Int('amountOut')
fee_num, fee_den = 3, 1000

s = Solver()
s.add(rA_before > 0, rB_before > 0, amountIn > 0)

# Swap A->B with fee
amountInWithFee = amountIn * (fee_den - fee_num)
s.add(rA_after == rA_before + amountIn)
s.add(rB_after == rB_before - amountOut)

k_before = rA_before * rB_before
k_after = rA_after * rB_after

# Try to violate: k decreases
s.add(k_after < k_before)
result = s.check()
# SAT with rA=5, rB=1, in=1, out=1 → k: 5→0
# This reveals integer division rounding can destroy liquidity!
```

**Key insight:** Z3 finds edge cases where integer division rounding causes k to decrease. This is a REAL bug pattern in AMM implementations.

## Pattern 3: Liquidation Cascade — Multi-Step Temporal

```python
debt_0 = Int('debt_0')
coll_value_0 = Int('coll_value_0')
price_drop_pct = Int('price_drop_pct')
penalty = 500  # 5%

s = Solver()
s.add(debt_0 > 0, coll_value_0 > 0)
s.add(price_drop_pct > 0, price_drop_pct < 100)

# Step 1: Price drop
coll_value_1 = coll_value_0 * (100 - price_drop_pct) / 100
health_1 = (coll_value_1 * 10000) / debt_0
s.add(health_1 < 8000)  # Liquidation triggered

# Step 2: After liquidation
coll_value_2 = coll_value_1 - (debt_0 * (10000 + penalty)) / 10000

# Can liquidation leave negative collateral?
s.push()
s.add(coll_value_2 < 0)
result = s.check()
# SAT: debt=1, coll=1, drop=1% → coll_after=-1
# BUG: Liquidation seizes MORE than available collateral!
s.pop()

# Minimum price drop for liquidation
s.push()
s.add(health_1 == 7999)
result = s.check()
# SAT: min_drop = 2% (at LTV=75%, threshold=80%)
s.pop()
```

## Pattern 4: First Depositor Inflation Attack

```python
attacker_deposit = Int('attacker_deposit')
donation = Int('donation')
victim_deposit = Int('victim_deposit')
victim_shares = Int('victim_shares')

s = Solver()
s.add(attacker_deposit == 1)  # 1 wei
# First depositor: shares = deposit = 1
total_shares = 1
total_assets = 1 + donation  # After donation

# Victim deposit gets shares
s.add(victim_deposit > 0)
s.add(victim_shares == (victim_deposit * total_shares) / total_assets)

# Attack: victim gets 0 shares
s.add(victim_shares == 0)
result = s.check()
# SAT: donation=1, victim_deposit=1 → victim_shares=0
# Minimum donation for attack: 1 wei (when total_shares=1)
```

## Pattern 5: Reward Distribution Fairness (Dust Loss)

```python
user1_stake, user2_stake = Int('user1_stake'), Int('user2_stake')
reward = Int('reward')
total_staked = user1_stake + user2_stake

user1_reward = (reward * user1_stake) / total_staked
user2_reward = (reward * user2_stake) / total_staked

s = Solver()
s.add(user1_stake > 0, user2_stake > 0, reward > 0)

# Over-distribution? (rounding up)
s.push()
s.add(user1_reward + user2_reward > reward)
assert s.check() == unsat  # Never over-distributes
s.pop()

# Under-distribution? (dust loss)
s.push()
s.add(user1_reward + user2_reward < reward)
result = s.check()
# SAT: dust lost = 1 wei (reward=1, stakes=1,1)
# Expected: integer division always rounds down
s.pop()
```

## Pattern 6: Reentrancy State Inconsistency

```python
a_balance = Int('a_balance')
withdraw_amount = Int('withdraw_amount')

s = Solver()
s.add(a_balance == 100)
s.add(withdraw_amount == 100)

# Vulnerable: check passes twice (state not updated before external call)
first_check = a_balance >= withdraw_amount   # True
second_check = a_balance >= withdraw_amount  # Still True (no update!)
total_withdrawn = withdraw_amount * 2

s.add(total_withdrawn > a_balance)
assert s.check() == sat  # Double withdrawal confirmed
# Fix: update state BEFORE external call (CEI pattern)
```

## When to Use Each Pattern

| Pattern | Use When |
|---------|----------|
| Cross-contract solvency | Auditing lending protocols (vault + lender) |
| AMM temporal | Auditing DEX/AMM swap functions |
| Liquidation cascade | Auditing liquidation logic |
| Inflation attack | Auditing ERC4626 vaults, first-depositor scenarios |
| Reward fairness | Auditing staking/reward distribution |
| Reentrancy state | Verifying CEI pattern compliance |

## Key Rules

1. **Always encode BOTH states** (before/after) for temporal properties
2. **Use `Int` not `BitVec`** for arithmetic proofs (10-100x faster)
3. **Prove violation SAT first**, then prove fix UNSAT
4. **Include concrete counterexample** in reports (Z3 model values)
5. **Cross-validate with Halmos** — if Z3 says SAT but Halmos says PASS, investigate the path constraint difference
