# Certora CVL — Formal Verification Notes

## Setup
```bash
pip install certora-cli  # v8.18+
export CERTORA_KEY=<key> # from prover.certora.com (cloud-based)
```

## Config file (certora.conf)
```json
{
  "files": ["src/Contract.sol"],
  "verify": "ContractName:specs/Spec.spec",
  "solc": "solc0.8.27",
  "optimistic_loop": true,
  "loop_iter": 3
}
```

## CVL Syntax

### Methods block (declare external functions)
```cvl
methods {
    function totalAssets() external returns (uint256) envfree;
    function shares(address) external returns (uint256) envfree;
}
// envfree = callable without tx context (view functions)
```

### Ghost variables (track history Solidity can't)
```cvl
ghost uint256 ghostDeposited { init_state axiom ghostDeposited == 0; }
ghost mapping(address => uint256) ghostUserDeposits {
    init_state axiom forall address a. ghostUserDeposits[a] == 0;
}
```

### Invariants (hold in EVERY reachable state)
```cvl
invariant solvency() totalShares() == 0 || totalAssets() >= totalShares();
invariant feeCap() feeBps() <= 1000;
invariant shareConservation() forall address a. shares(a) <= totalShares();
```

### Rules (properties across transactions)
```cvl
rule depositIncreases(method f, env e, calldataarg args) {
    uint256 before = totalAssets();
    f(e, args);
    assert (f.selector == sig:deposit(uint256).selector) => totalAssets() > before;
}
```

### Key keywords
```
envfree     — no tx context needed
env         — tx environment (msg.sender, value)
calldataarg — arbitrary function arguments
method      — arbitrary function (parametric rules)
forall      — universal quantifier
axiom       — assumption (taken as true)
assert      — property to prove
require     — precondition
sig:        — function selector
init_state  — initial state constraint
preserved   — induction step
```

## When to use
- Echidna first (fast, finds counterexamples)
- Certora for critical invariants (solvency, conservation)
- Pre-launch final gate for protocols >$100M TVL
