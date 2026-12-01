# PoC Validation Workflow for Logic Bugs

When a logic bug is found via manual review, validate with THREE independent methods before submission:

## 1. Z3 SMT Proof (mathematical)

Prove the bug exists AND the fix prevents it:
```python
from z3 import *

# Bug exists: SAT
s = Solver()
# ... model the buggy paths ...
assert s.check() == sat  # bypass confirmed

# Fix works: UNSAT
s2 = Solver()
# ... model the corrected paths ...
assert s2.check() == unsat  # fix prevents bypass
```

Always include a concrete numeric example in the output.

## 2. Foundry PoC Test (code-level)

Write a test contract in the PROTOCOL's own test/ directory:
- Use the protocol's actual structs, enums, and imports
- Mock external dependencies (escrow, oracle) with minimal stubs
- Write 4-6 proof functions covering:
  - `test_proof1_operationA_passes_at_cap()` — first operation passes
  - `test_proof2_operationB_ignores_state()` — second operation ignores first's state
  - `test_proof3_total_exceeds_cap()` — combined exceeds cap
  - `test_proof4_correct_impl_prevents()` — fixed version would catch it
  - `test_proof5_variant_also_affected()` — other operations have same bug
  - `test_proof6_max_exploit()` — maximum damage scenario

### Common PoC compilation fixes:
- Invalid hex addresses: `0xCAMPAIGN` → `0xCAFE01` (only hex chars A-F)
- Missing struct fields: check actual struct definition with grep
- Constructor args: check actual constructor signature
- Use `emit log_named_uint()` for readable output

## 3. Tool Cross-Validation (negative evidence)

Run Mythril + Slither + Aderyn on the vulnerable contract. Expected: 0 detections.
This proves the bug is a LOGIC bug invisible to automated tools — strengthens the report.

## Report Strength Hierarchy

```
STRONGEST: Z3 SAT + Foundry 6/6 PASS + tools miss it
STRONG:    Foundry PASS + manual trace
WEAK:      Manual trace only (no code proof)
```

## Coinbase Bounty Specifics

### Tier structure:
- Tier 0: Core assets (Smart Wallet, cbBTC, cbETH) — max $5M
- Tier 1: Base/Coinbase contracts (Flywheel, BuilderCodes, Commerce) — max $5K

### Saturation:
- 4 prior audits (Cantina ×2, Certora, Code4rena)
- 1,410 findings already submitted
- Code quality TOP TIER — expect 0-1 findings per 10K lines

### What automated tools found vs missed on Coinbase:
```
Slither:  4 reentrancy (Flywheel) → ALL FP (nonReentrant guard)
          2 arbitrary-from (Commerce) → ALL FP (escrow auth)
          2 findings (Permissions) → ALL FP (by design)
Aderyn:   9 HIGH across 4 repos → ALL FP
Mythril:  0 issues on 12+ contracts
Semgrep:  2 noise findings
Echidna:  4/4 PASS (50K runs)
Medusa:   48/48 PASS (50K runs)
Halmos:   2/3 PASS (1 INFO: zero-address owner)

Manual:   1 MEDIUM (CashbackRewards cap bypass) — ONLY manual found it
```

### Key lesson:
On mature, well-audited codebases, automated tools produce ONLY false positives.
The single real finding was a business logic inconsistency that no tool can detect.
Manual line-by-line reading is the ONLY reliable method for logic bugs.
