---
name: formal-verification-tooling
title: "Formal Verification: Z3, Coq, CodeQL, K Framework"
description: "Use when proving Solidity properties with formal methods."
tags: [formal-verification, z3, coq, codeql, k-framework, smt]
triggers:
  - proving or disproving smart contract invariants mathematically
  - finding counterexamples to safety properties
  - running formal verification beyond fuzzing
  - writing Z3/Coq/CodeQL specs for Solidity contracts
---

# Formal Verification Tooling

## When to Use

- Fuzzing (Echidna/Medusa) found nothing but you suspect a bug exists
- You need to PROVE a property holds for ALL inputs (not just sampled ones)
- You need a concrete counterexample with exact values
- Verifying math libraries (rounding, overflow, precision)

## Tool Selection Guide

```
Need counterexamples fast?        → Z3 (seconds)
Need mathematical certainty?      → Coq (hours, manual)
Need taint-flow / dataflow?       → CodeQL (minutes, no Solidity)
Need EVM-level semantic proofs?   → K Framework / kprove (hours)
Need cloud-proven specs?          → Certora (needs API key)
```

## Z3 Workflow (Fastest — Use First)

### Install
```bash
pip3 install z3-solver
```

### Core Pattern: Negate-to-Prove
```python
from z3 import *
s = Solver()
amount = Int('amount')
feeBps = Int('feeBps')
s.add(amount > 0, feeBps >= 0, feeBps <= 10000)
fee = (amount * feeBps) / 10000
s.add(fee > amount)  # NEGATE the property
if s.check() == unsat:
    print("PROVEN")
elif s.check() == sat:
    print(f"BUG: {s.model()}")
```

### BitVec for Overflow Detection (EVM-exact)
```python
amt = BitVec('amt', 256)
bps = BitVec('bps', 256)
s.add(ULT(amt * bps, amt))  # overflow check
# Use UGT/ULT for unsigned comparison
```

### Pitfalls
- `Int` = mathematical (no overflow). Use `BitVec('x', 256)` for EVM-exact.
- Z3 division artifacts: may report counterexamples unreachable in practice. Always verify reachability.
- Z3 cannot prove reachability through contract control flow.

## Coq Workflow

### Install: `apt-get install -y coq`

### Critical Lemmas for Solidity Math
```coq
Nat.div_le_mono: forall a b c, c <> 0 -> a <= b -> a/c <= b/c
Nat.div_mul: forall a b, b <> 0 -> a * b / b = a
Nat.div_mul_le: forall a b, a / b * b <= a
Nat.div_small: forall a b, a < b -> a / b = 0
```

### Pitfalls
- `nia` CANNOT handle `Nat.div`. Use explicit lemmas + `lia`.
- Large literals cause stack overflow. Parameterize instead.
- `Nat.div_le_mono` needs explicit `c <> 0` proof: `assert (c <> 0) as H by lia.`
- Proof pattern: `assert` → `pose proof` → `specialize` → `rewrite` → `exact`.

## CodeQL Workflow

### Install
```bash
curl -sL "https://github.com/github/codeql-cli-binaries/releases/latest/download/codeql-linux64.zip" -o codeql.zip
unzip -q codeql.zip -d /opt/ && export PATH="/opt/codeql:$PATH"
```

### Pitfalls
- **NO Solidity support.** Use Semgrep/Slither for Solidity.
- Best for Python/JS/Java taint-flow analysis.

## Halmos Workflow (Solidity-native symbolic execution)

Halmos runs symbolic tests directly on Foundry test contracts — no separate spec language.

### Install: `pip3 install halmos` (needs `forge` on PATH)

### Test prefix: functions must start with `check_` (not `test_`)
```solidity
function check_depositRedeem_roundtrip(uint256 amount) public {
    vm.assume(amount > 0 && amount < 500_000e18);
    // ... deposit, redeem ...
    assertLe(amount - assetsOut, 1, "ROUNDTRIP_LOSS");
}
```
To run the SAME file under Foundry fuzz, `sed 's/function check_/function test_/'` — Foundry needs `test_` prefix.

### CLI pitfalls (learned the hard way):
- `--solver-timeout` is **AMBIGUOUS** → errors with "could match --solver-timeout-branching, --solver-timeout-assertion". Use the full flag names.
- There is **NO `--bound` flag** for bit-width bounding (some docs suggest it — it doesn't exist).
- Solvers: `--solver {yices,z3,cvc5,bitwuzla}`. Default yices.

### CRITICAL: `bound()` is NOT a Halmos cheatcode — use `require()` instead

Halmos explores the FULL uint256 range for symbolic inputs. `bound()` is a Foundry cheatcode that Halmos ignores completely. This causes spurious counterexamples at extreme values.

```solidity
// WRONG — Halmos ignores bound(), explores 0 and type(uint256).max
function check_invariant(uint256 amt) public {
    amt = bound(amt, 1, 1e30);  // IGNORED by Halmos
    // ...
}

// CORRECT — Halmos respects require() as path constraints
function check_invariant(uint256 amt) public {
    require(amt >= 1 && amt <= 1e30, "range");  // Halmos prunes these paths
    // ...
}
```

**Verified:** Halmos with `bound()` → counterexamples at `amt=0xe000...`. Same property with `require()` → PASS.

### CRITICAL limitation: nonlinear integer division → TIMEOUT on ALL solvers
Any invariant involving `(a * b) / c` with symbolic a,b,c (nested division, multi-user cross-terms, conversion roundtrips) will TIMEOUT on Yices2, Z3, cvc5, AND bitwuzla. This is fundamental to SMT nonlinear integer arithmetic, not a config issue. Linear invariants, state consistency, and preview-vs-actual matching solve in <1s.

### CRITICAL: ALWAYS run multiple solvers — timeout ≠ safe

**Verified:** `check_inflationAttackUnprofitable` on a MiniVault:
- Z3: **TIMEOUT** (31.6s, no answer)
- Yices: **FAIL** (3.8s, counterexample found!)
- Bitwuzla: **FAIL** (3.4s, counterexample found!)

If only Z3 was run, the conclusion would be "timeout, probably safe." Yices/Bitwuzla proved a REAL inflation attack in <4s.

**Rule:** Run EVERY property with at least 2 solvers. If one times out, the other may solve it instantly. Solver strengths differ:
```
Z3:       Best for linear arithmetic, Int proofs. Weak on nonlinear bitvector.
Yices:    Best for bitvector + nonlinear. Fast counterexamples. DEFAULT choice.
Bitwuzla: Similar to Yices, sometimes faster on bitvector-heavy properties.
cvc5:     Good for strings/arrays, rarely needed for Solidity.
```

**Workflow:**
```bash
# Run all 3 in sequence (each <60s for typical properties):
halmos --contract Props --solver yices --solver-timeout-assertion 30000
halmos --contract Props --solver z3 --solver-timeout-assertion 30000
HALMOS_ALLOW_DOWNLOAD=1 halmos --contract Props --solver bitwuzla --solver-timeout-assertion 30000
# Compare: if ANY solver finds FAIL → real bug. If ALL timeout → use Z3 Int cross-check.
```

### CRITICAL: run Halmos in a MINIMAL standalone project, not the full repo
Halmos runs `forge build --ast` which compiles the ENTIRE project. On a large multi-contract repo (58 contracts, 24K+ lines of deps), compilation alone exceeds any reasonable timeout — even for a trivial 1-line property. This is a compile bottleneck, NOT a solver issue.

```bash
# WRONG: hangs >120s compiling the whole monorepo
cd /tmp/flywheel && halmos --contract CashbackProps

# CORRECT: extract logic into a self-contained project, solves in <1s
mkdir -p /tmp/halmos-minimal && cd /tmp/halmos-minimal
forge init --no-commit --force .
# Write property contracts that replicate the exact math inline (no imports from main repo)
halmos --contract CashbackProps --solver-timeout-assertion 10000 --statistics
```

Verified: a property that times out at 120s in the full repo solves in 0.28s standalone. Replicate the exact arithmetic/logic inline; don't import the real contract.

### Calling external functions from a property: use `this.`
Inside a `check_` function, calling another external function on the same contract needs `this.foo()` (external dispatch). Bare `foo()` fails with "Undeclared identifier".
```solidity
function check_supply(address a, uint256 amt) external {
    this.mint(a, amt);   // CORRECT — external call
    // mint(a, amt);     // WRONG — Undeclared identifier
}
```

### Property classes: what solves fast vs times out
```
FAST (<1s):  addition/subtraction, comparisons, overflow checks, state tracking,
             bug-existence proofs (buggy-vs-correct), supply consistency, transfer conservation
TIMEOUT:     multiplication of large bitvectors, division by non-power-of-2,
             monotonicity-through-multiplication
```

### Halmos + Foundry fuzz are COMPLEMENTARY — run both
Halmos PASS does NOT mean safe. In one session Halmos proved `inflation_attack_resistance` PASS, but Foundry fuzz (10K runs) found a counterexample Halmos's symbolic paths never explored:
```
ERC4626 virtual offset +1 (OZ default) is INSUFFICIENT:
deposit(1 wei)→1 share; donate(6041 ETH); victim deposit(1 ETH)
shares = (1e18 * 2) // 6041e18 = 0  ← victim gets nothing
Fix: offset +1 → +1e6
```
**Workflow:** write `check_` invariants → run Halmos (proves linear ones) → rename to `test_` → run `forge test --fuzz-runs 10000` (catches nonlinear counterexamples). A clean Halmos run + clean fuzz run = real confidence.

## K Framework Workflow

### Install
```bash
curl -sL "https://github.com/runtimeverification/k/releases/download/v7.1.337/kframework_7.1.337_amd64_ubuntu_noble.deb" -o k.deb
dpkg -i k.deb && apt-get install -f -y
```

### Prove: `kompile X.k --main-module X --backend haskell` then `kprove spec.k --definition ./X-kompiled`
- `#Top` = PROVEN. Anything else = FAILED.
- Use reachability claims with `<k>` cell (functional claims unsupported in haskell backend).
- Kontrol CLI has pyk version issues — use K directly.

## Cross-Validation Strategy
Apply Z3 + Coq + Echidna to the SAME property. When tools DISAGREE, investigate — that's where bugs hide.

## References
- See `references/z3-solidity-patterns.md` for contract-specific encoding patterns
- See `references/z3-advanced-patterns.md` for Array theory, ForAll/Exists, BitVec overflow, multi-step temporal, m.eval() pitfall
