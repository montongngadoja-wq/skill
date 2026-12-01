---
name: standalone-audit-project
description: "Build testable subset of complex multi-repo protocol."
version: 1.0.0
metadata:
  hermes:
    tags: [audit, foundry, build, setup, complex-repos]
    related_skills: [audit-tooling-pitfalls, smart-contract-audit-tooling, audit-completion-protocol]
---

# Standalone Audit Project Setup

## When to Use

When auditing a protocol with:
- Multiple repos with cross-repo imports
- Heavy external deps (LayerZero, Uniswap, Chainlink) that can't resolve
- `via_ir = true` needed for stack-too-deep but breaks Halmos
- Git submodules not initialized or private repos inaccessible
- Build fails due to missing test/script deps but core logic is analyzable

## The Pattern

**Do NOT waste time fixing the full repo build.** Extract core logic into a standalone Foundry project.

### Step 1: Identify Buildable Core

```
Priority order:
1. State-changing contracts with complex logic (vaults, routers, oracles)
2. Libraries with math (interest models, share price, rounding)
3. Storage contracts (ERC-7201 patterns)
4. Skip: interfaces-only, mocks, test helpers, LayerZero/Uniswap wrappers
```

### Step 2: Create Standalone Project

```bash
mkdir -p /tmp/<name>-standalone/{src,test,lib}
cd /tmp/<name>-standalone
forge init --no-git --force

# Copy ONLY files that don't need unresolvable deps
cp /path/to/repo/src/CoreLogic.sol src/
cp /path/to/repo/src/MathLib.sol src/

# Create MINIMAL interfaces for external deps
cat > src/interfaces/IExternal.sol << 'EOF'
// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;
interface IExternal {
    function neededFunction(uint256) external returns (uint256);
}
EOF

# Fix imports
find src -name "*.sol" -exec sed -i 's|"../interfaces/|"./interfaces/|g' {} \;

# Install OZ (usually needed)
forge install OpenZeppelin/openzeppelin-contracts --no-git
forge install OpenZeppelin/openzeppelin-contracts-upgradeable --no-git

# Remappings
cat > remappings.txt << 'EOF'
@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/
@openzeppelin/contracts-upgradeable/=lib/openzeppelin-contracts-upgradeable/contracts/
forge-std/=lib/forge-std/src/
EOF
```

### Step 3: Configure foundry.toml

```toml
[profile.default]
solc = "0.8.29"  # Match target repo
src = "src"
out = "out"
libs = ["lib"]
via_ir = true     # If target uses it
optimizer = true
optimizer_runs = 200
evm_version = "cancun"  # Match target
```

### Step 4: Build and Verify

```bash
forge build 2>&1 | tail -5
# If stack-too-deep: enable via_ir
# If missing imports: create minimal stubs
# Iterate until: "Compiler run successful!"
```

## Halmos Compatibility (CRITICAL)

**via_ir strips AST → Halmos cannot parse build output.**

Solution: Create a SEPARATE minimal project for Halmos properties:

```bash
mkdir -p /tmp/halmos-<name>/{src,test,lib}
cd /tmp/halmos-<name>
forge init --no-git --force

# Copy ONLY the contract under test (simplified if needed)
# NO via_ir in foundry.toml
# If stack-too-deep: simplify the contract (extract logic into smaller functions)

# Halmos properties use check_ prefix
cat > test/Props.t.sol << 'EOF'
// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;
import "forge-std/Test.sol";
import "../src/Target.sol";

contract Props is Test {
    Target target;
    function setUp() public { target = new Target(); }
    
    function check_property_name(uint128 rawInput) public {
        uint256 input = uint256(rawInput) % BOUND + MIN;
        // ... property assertion
        assert(result <= expected);
    }
}
EOF

# Run with all 3 solvers, --loop 20 for loop-heavy code
halmos --solver z3 --contract Props --solver-timeout-assertion 30000 --loop 20
halmos --solver bitwuzla --contract Props --solver-timeout-assertion 30000 --loop 20
halmos --solver yices --contract Props --solver-timeout-assertion 30000 --loop 20
```

## Echidna Harness Pattern

**Echidna does NOT support function arguments.** Use state-based approach:

```solidity
contract EchidnaHarness {
    Target target;
    uint256 public param1;
    uint256 public param2;
    
    constructor() { target = new Target(); param1 = DEFAULT; }
    
    // Setters for fuzzer to call
    function setParam1(uint256 x) public { param1 = x % MAX + MIN; }
    function setParam2(uint256 x) public { param2 = x % MAX + MIN; }
    
    // Properties (no arguments!)
    function echidna_invariant_holds() public view returns (bool) {
        try target.functionUnderTest(param1, param2) returns (uint256 result) {
            return result <= EXPECTED_MAX;
        } catch { return true; }  // Reverts are acceptable
    }
}
```

## Mythril Configuration

**--solc-json must be a FILE, not inline JSON. Must include remappings + viaIR:**

```bash
cat > /tmp/mythril_settings.json << 'EOF'
{"optimizer":{"enabled":true,"runs":200},"evmVersion":"cancun","viaIR":true,"remappings":["@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/","forge-std/=lib/forge-std/src/"]}
EOF

python3 -m mythril analyze src/Target.sol \
  --solc-json /tmp/mythril_settings.json \
  -t 3 --execution-timeout 60
```

## Medusa Command

```bash
# Correct: medusa fuzz (not bare 'medusa')
medusa fuzz 2>&1 | tail -20

# Config: medusa.json in project root
# targetContracts must match contract names in build output
# propertyTesting.testPrefixes: ["echidna_"]
# assertionTesting.enabled: true
```

## Fork Test Pattern

```solidity
contract ForkTest is Test {
    function setUp() public {
        vm.createSelectFork("https://arbitrum-one-rpc.publicnode.com");
    }
    
    function test_Invariants() public {  // NOT 'view' — emit modifies state
        ITarget target = ITarget(DEPLOYED_ADDRESS);
        uint256 value = target.getter();
        emit log_named_uint("value", value);
        assertGe(value, EXPECTED_MIN);
    }
}
```

## Deployed vs Repo Version Check

For upgradeable protocols, ALWAYS check:
```python
# Read IMPLEMENTATION_VERSION from deployed contract
version = contract.functions.IMPLEMENTATION_VERSION().call()
# Compare with repo
# Mismatch is EXPECTED if protocol upgraded since bounty commit
# Document it but don't report as finding
```

## References

- `references/stablecoin-yield-vault-patterns.md` — Architecture, invariants, attack vectors, and FP patterns for stablecoin yield vault protocols (from USDai audit).

## Pitfalls

1. **Don't spend >15 min fixing full repo build** — extract core and move on
2. **via_ir + Halmos = incompatible** — always need separate non-via_ir build
3. **Echidna: no function args** — state-based harness only
4. **Mythril: --solc-json is a FILE path** — not inline JSON string
5. **Medusa: `medusa fuzz`** — bare `medusa` just shows help
6. **Foundry test: `emit` in `view` function = compile error** — remove `view`
7. **Halmos: `--contract` not `--test`** for contract name filtering
8. **Halmos: `--loop N`** to increase loop unrolling bound (default 2 is too low)
9. **OZ v5.x moved ReentrancyGuardUpgradeable** — check actual path in lib/
10. **forge build --skip test --skip script** still fails if test imports missing deps — use standalone project instead
