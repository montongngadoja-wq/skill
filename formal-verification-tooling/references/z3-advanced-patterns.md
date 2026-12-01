# Z3 Advanced Patterns: Quantified, Array Theory, Bitvector, Multi-Step Temporal

## Array Theory for Mappings

Z3's Array theory encodes Solidity mappings exactly:

```python
from z3 import *

# mapping(address => uint256) balances
balances = Array('balances', IntSort(), IntSort())
user = Int('user')

# Read: balances[user]
Select(balances, user)

# Write: balances[user] = amount
Store(balances, user, amount)

# Nested: mapping(address => mapping(address => uint256)) allowances
allowances = Array('allowances', IntSort(), ArraySort(IntSort(), IntSort()))
# Read: allowances[owner][spender]
Select(Select(allowances, owner), spender)
# Write: allowances[owner][spender] = amount
Store(allowances, owner, Store(Select(allowances, owner), spender, amount))
```

## Quantified Invariants (ForAll / Exists)

```python
# "ALL users have non-negative balance after deposit"
s.add(ForAll([user], Select(balances_after, user) >= 0))

# "EXISTS a user who can over-withdraw" (violation check)
s.add(Exists([user], Select(balances_after, user) < 0))
```

**Pitfall:** Quantified formulas over Arrays can be slow. Keep the quantifier body simple (linear arithmetic). Nested quantifiers + nonlinear = timeout.

## CRITICAL: m.eval(expr) vs m[variable]

```python
m = s.model()

# For DECLARED variables (Int('x')): both work
m[x]           # ✅
m.eval(x)      # ✅

# For EXPRESSIONS (derived values): ONLY m.eval() works
borrow = (assets * 75) / 100   # this is an expression, not a variable
m[borrow]      # ❌ Z3Exception: "Integer, Z3 declaration, or Z3 constant expected"
m.eval(borrow) # ✅ returns the concrete value
```

**Rule:** Always use `m.eval(...)` for anything that isn't a bare `Int('name')` declaration.

## Bitvector Patterns (EVM-exact)

```python
# uint256 overflow detection
a = BitVec('a', 256)
b = BitVec('b', 256)
s.add(a > 0, b > 0)
s.add(ULT(a * b, a))  # product < a = overflow (unsigned)

# uint128 truncation (like Morpho Midnight consumed[maker][group] = uint128(newConsumed))
val = BitVec('val', 256)
truncated = Extract(127, 0, val)  # lower 128 bits
s.add(UGT(val, BitVecVal(2**128 - 1, 256)))  # val > max uint128
# If upper bits non-zero → silent data loss

# Division before multiplication (precision loss)
x, y, z = BitVecs('x y z', 256)
bad = UDiv(x, y) * z       # (x/y)*z — loses precision
good = UDiv(x * z, y)      # (x*z)/y — correct
s.add(ULT(bad, good))       # proves precision loss exists
```

## Multi-Step Temporal Encoding

Encode state at each step as separate variables, link with constraints:

```python
# 5-step lending lifecycle
# Step 0: deposit
assets_0 = Int('assets_0')
s.add(assets_0 >= 100)

# Step 1: borrow (LTV 75%)
borrow = (assets_0 * 75) / 100

# Step 2: price drop
drop = Int('drop')
s.add(drop >= 1, drop <= 99)
assets_2 = assets_0 * (100 - drop) / 100

# Step 3: health check
health = (assets_2 * 100) / borrow
s.add(health < 80)  # underwater

# Step 4: liquidation
seized = borrow * 105 / 100  # 5% penalty
remaining = assets_2 - seized

# Question: insolvent after liquidation?
s.add(remaining < 0)  # → SAT at drop=98%, remaining=-77
```

**Verified results:**
- Insolvency: SAT at 98% drop (remaining=-77)
- Bad debt: SAT at 98% drop (assets=2, debt=76)
- Min drop for liquidation trigger: 40%
- AMM k-invariant (single swap, no fee): UNSAT (k never decreases)
- AMM k-invariant (with 0.3% fee): UNSAT (k always increases)
- 3-user reward dust: max 2 wei (stakes=2,7,2, reward=26)

## ERC20 Approve Race Condition (temporal)

```python
old_allow = Int('old_allow')
new_allow = Int('new_allow')
frontrun_spend = Int('frontrun_spend')

s.add(old_allow == 100)
s.add(new_allow == 50)  # owner changes 100 → 50
s.add(frontrun_spend > 0, frontrun_spend <= old_allow)

total_spent = frontrun_spend + new_allow
s.add(total_spent > old_allow)  # → SAT: frontrun=51, total=101 > 100
# Fix: increaseAllowance/decreaseAllowance (OZ SafeERC20)
```

## Performance Notes

- 3-swap AMM temporal (nested division chains): **TIMEOUT** at 60s. Simplify to 1-swap.
- Quantified + Array + nonlinear: avoid combining. Keep quantifier bodies linear.
- BitVec(256) multiplication: timeout. Use Int for arithmetic proofs, BitVec only for overflow.
- Multi-step temporal with 5+ steps: works if each step is linear. Division at each step compounds.
