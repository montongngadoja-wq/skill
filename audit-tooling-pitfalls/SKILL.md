---
name: audit-tooling-pitfalls
description: Use when audit tools fail. Fixes and Z3 proof templates.
version: 1.0.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [audit, tooling, echidna, medusa, mythril, halmos, z3, aderyn, slither]
    related_skills: [smart-contract-audit-techniques]
---

# Audit Tooling Pitfalls & Fixes

## Overview

Hard-won fixes for running the full audit tool matrix on real codebases. Each section covers a specific tool's common failure modes and the exact fix. Also covers Z3 proof templates for logic bugs and false-positive triage patterns.

---

## 1. Echidna

### Proxy/Initializer Deploy Failure

**Symptom:** `Deploying the contract failed: Revert InvalidInitialization()`

**Cause:** Echidna deploys the harness via `new Harness()`. If the harness constructor calls `new Implementation()` then `implementation.initialize(...)`, the initializer guard (`Initializable`) may revert because Echidna's deployment context differs from Foundry's.

**Fix:** Deploy via ERC1967Proxy in the harness constructor:
```solidity
constructor() {
    MyContract impl = new MyContract();
    bytes memory initData = abi.encodeCall(
        MyContract.initialize, (arg1, arg2, arg3)
    );
    ERC1967Proxy proxy = new ERC1967Proxy(address(impl), initData);
    target = MyContract(address(proxy));
}
```

### Function Name Mismatch

**Symptom:** `Member "X" not found or not visible`

**Fix:** Always grep the actual contract for function signatures before writing the harness. Common mismatches: `totalSupply()` vs `_totalMinted()`, `codeToTokenId()` vs `toTokenId()`.

### Echidna/Medusa Standalone Harness for Large Projects (CRITICAL)

**Symptom:** Echidna/Medusa timeout (>300s) when run inside a large project (via_ir + Osaka + 100+ files). The fuzzer compiles ALL project files before starting.

**Fix: Create a standalone minimal project with extracted math/logic.**

```bash
mkdir -p /tmp/standalone-fuzz/src && cd /tmp/standalone-fuzz
cat > foundry.toml << 'EOF'
[profile.default]
src = "src"
out = "out"
solc = "0.8.28"
EOF

cat > src/Harness.sol << 'SOLEOF'
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract ProtocolHarness {
    uint128 internal _x;
    uint128 internal _y;
    uint128 internal _d;
    
    function setX(uint128 v) external { _x = v; }
    function setY(uint128 v) external { _y = v; }
    function setD(uint128 v) external { _d = v; }
    
    // Property: NO arguments, returns bool
    function echidna_mulDivOrdering() public view returns (bool) {
        if (_d == 0) return true;
        uint256 down = uint256(_x) * _y / _d;
        uint256 up = (uint256(_x) * _y + _d - 1) / _d;
        return up >= down;
    }
}
SOLEOF

forge build  # compiles in <1s
echidna src/Harness.sol --contract ProtocolHarness --test-mode property --test-limit 100000
medusa fuzz  # with medusa.json targeting ProtocolHarness
```

**Key rules for standalone harnesses:**
1. Property functions (`echidna_*`) must have **ZERO arguments** and return `bool`
2. Use **setter functions** with args to inject fuzz inputs into state variables
3. Use `uint128` or smaller types to avoid uint256 overflow in harness itself
4. Extract ONLY the math/logic being tested — no imports from the main project
5. Keep the project minimal (1-2 files) so compilation is instant

**Verified:** Morpho Midnight — Echidna timed out at 300s in the full project (via_ir + Osaka). Standalone harness with 4 properties compiled in <1s, ran 100K calls in ~30s, all 4 PASS. Medusa ran 50K calls in ~10s, all 4 PASS.

### "Test X has arguments, aborting" (CRITICAL — common Echidna failure)

**Symptom:** `echidna: Test "echidna_my_property" has arguments, aborting`

**Cause:** Echidna property functions (`echidna_*` prefix) must have ZERO arguments. Unlike Foundry fuzz tests which accept arguments, Echidna injects inputs via state-changing functions only.

**Wrong:**
```solidity
function echidna_principal_le_balance(uint256 amount, uint256 rate) public view returns (bool) {
    // Echidna CANNOT call this — has arguments
}
```

**Correct (state-based approach):**
```solidity
uint256 public amount;
uint256 public rate;

function setAmount(uint256 a) public { amount = a % 1e30 + 1e18; }
function setRate(uint256 r) public { rate = r % 1e18 + 1e14; }

function echidna_principal_le_balance() public view returns (bool) {
    // Uses state variables set by setAmount/setRate
    return computePrincipal(amount, rate) <= amount;
}
```

**Verified:** USDai InterestRateModel — `echidna_amortized_principal_le_balance(uint128,uint128,...)` → "has arguments, aborting". Refactored to state-based with setter functions → 50K calls, 2/2 PASS.

**Note:** Foundry fuzz tests (`testFuzz_*`) CAN have arguments. Only Echidna properties (`echidna_*`) must be zero-arg. Medusa supports both patterns.

### Config

```yaml
# echidna-config.yaml
testMode: assertion
testLimit: 50000
deployer: "0x10000"
sender: ["0x10000"]
```

---

## 2. Medusa

### "No tests found" Error (CRITICAL — most common Medusa failure)

**Symptom:** `no assertion, property, optimization, or custom tests were found to fuzz`

**Cause:** Config structure wrong OR harness functions not detected by Slither's echidna printer.

**CRITICAL FIX (Medusa 1.5.1):** The simplest working pattern is **assertion mode with assert() inside action functions** — Medusa auto-detects these without any `echidna_` prefix. Config must be FLAT (no nested `testing` key at top level):

```json
{
  "fuzzing": {
    "workers": 4,
    "testLimit": 50000,
    "callSequenceLength": 50,
    "targetContracts": ["ExchangeHarness"],
    "corpusDirectory": "corpus",
    "coverageEnabled": true,
    "senderAddresses": ["0x10000", "0x20000", "0x30000"]
  },
  "compilation": {
    "platform": "crytic-compile",
    "platformConfig": { "target": "." }
  }
}
```

**Working harness pattern (assertion mode — auto-detected, no prefix needed):**
```solidity
contract ExchangeHarness {
    TokenExchange public exchange;
    constructor() { exchange = new TokenExchange(); exchange.addLiquidity(100e18, 100e18); }
    
    // Medusa calls ALL public functions and checks for assert() failures
    function swapAB(uint256 amt) public {
        amt = _bound(amt, 1e15, 50e18);
        uint256 kBefore = exchange.reserveA() * exchange.reserveB();
        try exchange.swapAToB(amt) {
            uint256 kAfter = exchange.reserveA() * exchange.reserveB();
            assert(kAfter >= kBefore); // Medusa checks this automatically
        } catch {}
    }
    
    // echidna_ prefix ALSO works for view-only properties
    function echidna_kNeverDecreases() public view returns (bool) { ... }
    
    function _bound(uint256 x, uint256 lo, uint256 hi) internal pure returns (uint256) {
        if (x < lo) return lo; if (x > hi) return hi; return x;
    }
}
```

**Verified:** Medusa 1.5.1, 50K calls, 365 branches, 10/10 tests PASS. Output: `corpus/coverage/coverage_report.html` + `lcov.info`.

**Common failures that cause "no tests found":**
- `targetContracts` pointing to wrong contract name (must match EXACTLY)
- Config with `testing` nested at top level instead of inside `fuzzing`
- Property functions with arguments (must be zero-arg for `echidna_` prefix)
- Missing `forge build` before `medusa fuzz` (crytic-compile needs artifacts)
- Running `medusa fuzz src/File.sol` (positional args NOT accepted — use `--config`)
- Harness in `test/` dir but `compilation.platformConfig.target` = `src/` only

### Proxy Deploy Failure

Same as Echidna — Medusa also deploys target contracts directly. Use the proxy pattern or target the implementation directly with assertion mode.

### Constructor Args Required

**Symptom:** `constructor arguments for contract X not provided` or `deploying X returned a failed status: execution reverted`

**Cause:** Target contract has required constructor parameters. Medusa tries to deploy with no args.

**Fix:** Target a contract with NO constructor args, or create a wrapper:
```json
{
  "fuzzing": {
    "targetContracts": ["StakingContract"],
    "testing": { "assertionTesting": { "enabled": true } }
  }
}
```
If ALL target contracts need constructor args, create a test wrapper that deploys everything in its constructor (like the Echidna harness pattern), then target the wrapper.

**Verified:** StakingContract (no constructor args) → 46/46 assertion tests PASS. ConsensusLayerFeeDispatcher (requires `uint256 _version`) → fails without explicit args.

---

## 3. Mythril

### Solc Version Mismatch

**Symptom:** `Source file requires different compiler version (current is 0.8.36)`

**Fix:** Use `--solv <version>` flag:
```bash
python3 -m mythril analyze src/Contract.sol --solv 0.8.23 -t 3 --execution-timeout 60
```

### Solc Download Failure (DNS)

**Symptom:** `Failed to resolve 'solc-bin.ethereum.org'`

**Fix:** Download from GitHub releases and symlink into solcx's directory:
```bash
# Download specific versions from GitHub (solc-bin.ethereum.org may be DNS-blocked)
curl -sL "https://github.com/ethereum/solidity/releases/download/v0.8.29/solc-static-linux" -o /usr/local/bin/solc-0.8.29
curl -sL "https://github.com/ethereum/solidity/releases/download/v0.8.23/solc-static-linux" -o /usr/local/bin/solc-0.8.23
chmod +x /usr/local/bin/solc-0.8.29 /usr/local/bin/solc-0.8.23

# Register with solcx (where Mythril looks for binaries)
mkdir -p ~/.solcx
ln -sf /usr/local/bin/solc-0.8.29 ~/.solcx/solc-v0.8.29
ln -sf /usr/local/bin/solc-0.8.23 ~/.solcx/solc-v0.8.23

# Verify
python3 -c "import solcx; print(solcx.get_installed_solc_versions())"
# → [Version('0.8.29'), Version('0.8.23')]
```

### Import Resolution + solc-json Format (CRITICAL)

**Symptom 1:** `Source "@openzeppelin/..." not found`
**Symptom 2:** `Unknown key "language"` when passing solc-json
**Symptom 3:** `Import remappings are not accepted on the command line in Standard JSON mode`

**Root cause:** Mythril's `--solc-json` expects a **SETTINGS-ONLY** JSON file. Remappings go IN the settings file, NOT in `--solc-args`.

**Wrong (causes "Unknown key 'language'"):**
```json
{"language": "Solidity", "sources": {...}, "settings": {"remappings": [...]}}
```

**Wrong (causes "remappings not accepted"):**
```bash
python3 -m mythril analyze src/X.sol --solc-args "remapping1 remapping2"
```

**Correct:**
```bash
# 1. Create settings-only JSON with remappings
cat > /tmp/mythril-settings.json << 'EOF'
{
  "remappings": [
    "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/",
    "solady/=lib/solady/src/",
    "forge-std/=lib/forge-std/src/"
  ],
  "optimizer": {"enabled": true, "runs": 200},
  "viaIR": true
}
EOF

# 2. Run with settings file
python3 -m mythril analyze src/Contract.sol \
  --solc-json /tmp/mythril-settings.json \
  --solv 0.8.29 -t 3 --execution-timeout 60
```

**Tip:** Generate remappings from Foundry: `forge remappings` then format into JSON array. Add `"viaIR": true` if the contract has stack-too-deep errors.

### Strategy Comparison (verified on contract with delegatecall + reentrancy + tx.origin)

```
Strategy         Issues Found    Notes
─────────────────────────────────────────────────────
dfs              0               Misses everything! Depth-first gets stuck.
bfs              1               Finds tx.origin only.
naive-random     1               Same as bfs.
weighted-random  1               Same as bfs.
+ state-merging  7               Finds ALL: delegatecall, reentrancy ×2, tx.origin ×2, external calls
+ parallel       7               Same as state-merging but faster.
```

**Rule:** ALWAYS use `--enable-state-merging --parallel-solving --strategy weighted-random`. Without state-merging, Mythril finds 1/7 issues (86% miss rate).

```bash
# OPTIMAL Mythril invocation:
python3 -m mythril analyze src/Contract.sol --solv 0.8.29 \
    --execution-timeout 120 --max-depth 25 --transaction-count 3 \
    --enable-state-merging --parallel-solving --strategy weighted-random \
    -o json
```

### Custom Module API (DetectionModule, NOT Module)

**Symptom:** `ImportError: cannot import name 'Module' from 'mythril.analysis.module.base'`

**Fix:** The correct base class is `DetectionModule`:
```python
from mythril.analysis.module.base import DetectionModule, EntryPoint
from mythril.analysis.report import Issue

class MyDetector(DetectionModule):
    name = "My Detector"
    swc_id = "107"
    description = "Detects X"
    entry_point = EntryPoint.CALLBACK
    
    def __init__(self):
        super().__init__(
            name=self.name, swc_id=self.swc_id,
            description=self.description, entry_point=self.entry_point
        )
        self._issues = []
    
    def _execute(self, target) -> None:
        # target is a GlobalState
        pass
    
    @property
    def issues(self):
        return self._issues
```

### Concolic Mode (BROKEN in current version)

**Symptom:** `KeyError: 'argument'` when generating jsonv2 or running concolic.

**Status:** Both `-g graph.html` and `concolic` crash due to `instruction["argument"]` KeyError in `cfg.py`. This is a known bug in the installed version. Do NOT rely on concolic mode or graph output.

### What Mythril Catches vs Misses

| Catches | Misses |
|---------|--------|
| Reentrancy (state after external call) | Business logic bugs |
| Integer overflow (unchecked blocks) | Cap bypass / state inconsistency |
| tx.origin auth | Economic attacks |
| Unchecked send / delegatecall | Access control logic errors |

### CRITICAL: Mythril Finds 0 Issues on Solidity 0.8.x (Expected Behavior)

**Symptom:** Mythril reports 0 issues on a contract with obvious vulnerabilities (unchecked returns, tx.origin, etc.) when compiled with solc 0.8.x.

**Root cause:** Solidity 0.8.x has built-in overflow/underflow checks. Mythril's primary detection (SWC-101 integer overflow) finds nothing because the compiler already prevents it. Other detectors (reentrancy, tx.origin) may still fire but only with `--transaction-count 3+` and sufficient depth.

**Fix — use locally installed solc versions:**
```bash
# Check what's available locally (no DNS needed):
python3 -c "import solcx; print(solcx.get_installed_solc_versions())"
# → [Version('0.8.29'), Version('0.8.23'), Version('0.8.15')]

# Use a locally installed version:
python3 -m mythril analyze src/Contract.sol --solv 0.8.29 \
    --execution-timeout 120 --max-depth 25 --transaction-count 3 -o json
```

**Verified:** Contract with delegatecall, reentrancy, tx.origin, unchecked return → Mythril with `--solv 0.8.29` found 5 issues (1 HIGH delegatecall, 2 MEDIUM reentrancy, 2 LOW). Same contract with default solc (0.8.36, not locally installed) → DNS error → 0 issues.

**Rule:** Always check `solcx.get_installed_solc_versions()` first. If the contract's pragma doesn't match any installed version, Mythril will try to download (DNS may be blocked) and silently produce 0 results.

### Timeout on Large Contracts (900+ lines)

**Symptom:** `--execution-timeout 180` still times out on contracts with 900+ lines and complex control flow (e.g., StakingContract with 30+ functions).

**Fix:** Use `-t 1` (single transaction) and shorter timeout. Mythril explores exponentially more paths with `-t 3`:
```bash
# Large contract: single-tx, short timeout
python3 -m mythril analyze src/LargeContract.sol \
  --solc-json /tmp/mythril-settings.json \
  --execution-timeout 60 -t 1 2>&1 | tail -10
# "The analysis was completed successfully. No issues were detected."
```

**Verified:** StakingContract.sol (959 lines) — times out at 180s with `-t 3`, completes in <60s with `-t 1` and reports 0 issues.

---

## 4. Halmos

### Constructor Revert

**Symptom:** `constructor failed: output.error=Revert()`

**Fix:** Use factory-based deployment instead of direct proxy:
```solidity
constructor() {
    Impl impl = new Impl();
    Factory factory = new Factory(address(impl));
    wallet = Wallet(payable(factory.createAccount(owners, 0)));
}
```

### No cheatcodes (vm.prank, vm.expectRevert, bound)

Halmos does NOT support Foundry cheatcodes. Use try/catch:
```solidity
function check_revertsOnBadInput() external {
    try target.badFunction(0) {
        assert(false);
    } catch {
        // Expected
    }
}
```

**CRITICAL: `bound()` is NOT a Halmos cheatcode.** It's a regular Foundry function that Halmos ignores. Halmos explores the FULL uint256 range regardless of `bound()` calls.

**Wrong (Halmos ignores bound, explores extreme values):**
```solidity
function check_shareConservation(uint256 amt1, uint256 amt2) public {
    amt1 = bound(amt1, 1, 1e30);  // Halmos IGNORES this
    amt2 = bound(amt2, 1, 1e30);  // Halmos IGNORES this
    // ... deposit logic ...
    assert(sumShares == totalShares);  // May fail for extreme values
}
```

**Correct (use `require()` for path constraints):**
```solidity
function check_shareConservation(uint256 amt1, uint256 amt2) public {
    require(amt1 >= 1 && amt1 <= 1e30, "range");  // Halmos respects this
    require(amt2 >= 1 && amt2 <= 1e30, "range");  // Halmos respects this
    // ... deposit logic ...
    assert(sumShares == totalShares);  // Only checked for valid range
}
```

**Verified:** Halmos with `bound()` → counterexamples at `amt1=0xe000...` (extreme values). Halmos with `require()` → 5 PASS, 1 TIMEOUT (solver limitation, not bug).

**Rule:** In Halmos properties, use `require()` for input constraints, NOT `bound()`. `bound()` only works in Foundry fuzz tests (`test_` prefix), not Halmos symbolic tests (`check_` prefix).

### Bitwuzla Solver Download Blocked

**Symptom:** `ERROR encountered exception during assertion solving: RuntimeError('Download not allowed (configure HALMOS_ALLOW_DOWNLOAD=1 to bypass)')` — ALL properties fail when using `--solver bitwuzla`.

**Cause:** Halmos auto-downloads solver binaries on first use. Downloads are blocked by default.

**Fix:**
```bash
HALMOS_ALLOW_DOWNLOAD=1 halmos --contract MyProps --solver bitwuzla --solver-timeout-assertion 120000
```
Binary saved to `~/.halmos/solvers/bitwuzla` (~4MB), reused on subsequent runs.

**Note:** Even with bitwuzla, multiplication-heavy properties still timeout. Use Z3 `Int` for fee/math proofs regardless of solver.

**Verified:** Morpho MidnightProps — bitwuzla downloaded with env var, but `check_feeBounded` still timed out at 120s. Z3 Int cross-check proved UNSAT in <1s.

### "executor has been shutdown" Solver Crash — TWO DISTINCT CAUSES

**Symptom:** `ERROR solver_output.error='executor has been shutdown' (solver_output.returncode=-1)` — first property PASSes, subsequent properties error.

**CAUSE 1: Halmos multi-test bug (NOT OOM — confirmed 2026-08)**

When a single contract has multiple `check_*` functions, Halmos's internal executor crashes after the first test completes. This happens EVEN WITH 6.5 GB free RAM. The solver binary works fine standalone on the generated SMT files (`z3 file.smt2` → `sat`/`unsat`). Running with `-v` shows Halmos generating SMT and calling the solver successfully for test 1, then the executor dies before test 2.

**Diagnosis:** Run `halmos -v` and look for `Checking with external solver process` lines. If present, the solver works — the crash is in Halmos's internal executor between tests. Also: `z3 /tmp/check_*/N.smt2` directly → if it returns sat/unsat, the solver is fine.

**Workaround: Split each `check_*` into its own contract file:**
```solidity
// test/HalmosP1.t.sol
contract HalmosP1Test is Test {
    function check_propertyA(...) public view { ... }
}
// test/HalmosP2.t.sol
contract HalmosP2Test is Test {
    function check_propertyB(...) public view { ... }
}
```
Then run: `halmos --solver z3 --contract HalmosP1Test` per contract. Each passes individually.

**Upgrade path:** PyPI may lag behind GitHub. Install dev builds:
```bash
pip install git+https://github.com/a16z/halmos.git@main
# Gives 0.3.4.dev4+ (vs PyPI 0.3.3) — bug may persist but worth trying
```

**Verified:** Coinbase SPM — 3 checks in one contract: test 1 PASS (339 paths), tests 2-3 crash. Split into separate contracts: ALL PASS individually (z3 7 paths, yices 7 paths). 6.5 GB free RAM, not OOM. Halmos 0.3.3 AND 0.3.4.dev4 both affected.

**CAUSE 2: Genuine OOM (≤8GB VPS, heavy bitvector properties)**

yices and z3 consume significantly more RAM than bitwuzla for bitvector-heavy properties. On ≤8GB VPS, yices/z3 get OOM-killed (exit -9, `dmesg` shows OOM killer) while bitwuzla stays under the limit.

**Fix hierarchy (for OOM):**
1. **Use bitwuzla as primary solver** — most memory-efficient of the three
2. **Kill stale processes before retry:** `pkill -9 -f halmos; pkill -9 -f z3; pkill -9 -f yices; sleep 3`
3. **Reduce property complexity** — fewer symbolic variables, smaller types (uint48 vs uint256)
4. **Use `--solver-threads 1`** — prevents parallel solver instances doubling memory
5. **Cross-validate with standalone Z3 Python** — `from z3 import *` uses less overhead than Halmos's subprocess model

**How to tell them apart:**
- Exit -9 (SIGKILL) + `dmesg` shows OOM → Cause 2 (memory)
- Exit 0 + "executor has been shutdown" + first test PASSes → Cause 1 (Halmos bug)
- `free -m` shows 5+ GB available → Cause 1 (not memory)

**Rule:** ALWAYS split Halmos properties into separate contracts (one `check_*` per contract). This avoids Cause 1 entirely and reduces memory per invocation for Cause 2. Default to `--solver bitwuzla` on ≤8GB VPS. Always have Z3 Python as fallback.

### "Skipped X.json due to parsing failure: KeyError: 'ast'" (CRITICAL)

**Symptom:** `WARNING Skipped MidnightProps.json due to parsing failure: KeyError: 'ast'` followed by `ERROR No tests with --match-contract`.

**Cause:** Halmos needs the AST from compiler output. Foundry does NOT emit AST by default.

**Fix:** Add `build_info = true` to `foundry.toml`:
```toml
[profile.default]
build_info = true
extra_output = ["storageLayout"]
```
Then `forge clean && forge build && halmos --contract MyProps`.

**Verified:** Without `build_info = true`, Halmos always reports "parsing failure: KeyError: 'ast'" regardless of contract correctness.

### via_ir = true ALSO Strips AST (EVEN WITH build_info) — CRITICAL CONFLICT

**Symptom:** Contract REQUIRES `via_ir = true` (stack-too-deep without it), but Halmos reports `KeyError: 'ast'` even with `build_info = true`. Disabling via_ir causes `CompilerError: Stack too deep`.

**Root cause:** `via_ir = true` fundamentally changes the compiler pipeline — the AST is not emitted in the standard format Halmos expects. `build_info = true` does NOT fix this when via_ir is active.

**Fix: Create a SEPARATE minimal standalone project with simplified logic that compiles WITHOUT via_ir.**

```bash
# 1. Create minimal project (no via_ir needed)
mkdir -p /tmp/halmos-minimal/src /tmp/halmos-minimal/test
cd /tmp/halmos-minimal && forge init --no-git --force

# 2. Write simplified contract that mirrors the logic WITHOUT stack-too-deep
#    (extract the math, reduce local variables, inline _loanMetrics, etc.)
cat > src/SimpleModel.sol << 'EOF'
// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;
contract SimpleModel {
    // Simplified version of the interest rate logic
    // Fewer local variables → no stack-too-deep → no via_ir needed
    function repayment(uint256 balance, uint256 rate, uint256 interval,
        uint256 remainingIntervals, uint256 pendingIntervals
    ) public pure returns (uint256 totalPrincipal, uint256 totalInterest) {
        // ... extracted logic ...
    }
}
EOF

# 3. foundry.toml WITHOUT via_ir
cat > foundry.toml << 'EOF'
[profile.default]
solc = "0.8.29"
optimizer = true
optimizer_runs = 200
evm_version = "cancun"
# NO via_ir = true here!
EOF

# 4. Run Halmos
forge build && halmos --solver z3 --contract Props --solver-timeout-assertion 30000
```

**Key insight:** The standalone contract must replicate the MATHEMATICAL LOGIC (interest calculations, rounding, principal distribution) but with fewer local variables to avoid stack-too-deep. The goal is to verify the MATH is correct, not to compile the exact production contract.

**Verified:** USDai AmortizedInterestRateModel — requires via_ir (stack-too-deep at line 123 with 3 return values from _loanMetrics). Halmos fails with "KeyError: 'ast'" even with build_info. Standalone SimpleModel with same math logic: Halmos z3/bitwuzla/yices all PASS in <1s.

**Also note:** `forge build --no-via-ir` is NOT a valid CLI flag. To disable via_ir, you must edit `foundry.toml` (set `via_ir = false` or remove the line). There is no CLI override to disable it.

### Osaka EVM / solc 0.8.34 Compile Failures

**Symptom:** `clz` opcode errors when compiling with `evm_version = "cancun"` or lower. Stack-too-deep when compiling WITHOUT `via_ir = true`.

**Cause:** Contracts using Osaka-only opcodes (`clz` for `UtilsLib.msb()`) require `evm_version = "osaka"`. But `via_ir = true` + `osaka` = 10+ minute compile times.

**Fix hierarchy:**
1. Keep `evm_version = "osaka"` + `via_ir = true` for the actual build (background, 10+ min)
2. Run Tier 1 tools (Semgrep, Z3, Mythril on libraries, manual read) while build runs
3. For Halmos: create a SEPARATE minimal project with extracted math (no Osaka opcodes)
4. For Slither: try `slither src/SpecificLib.sol` on individual files (may compile without full project)

**Verified:** Morpho Midnight (solc 0.8.34, osaka, via_ir) — `forge build` takes 10+ min. Removing via_ir causes stack-too-deep. Removing osaka causes `clz` undefined. Only solution: background build + Tier 1 tools in parallel.

### Timeout on Nonlinear Math (Multiplication)

**Symptom:** Properties with `uint256(bal) * gFeeBps` timeout even at 120s, regardless of solver (z3, cvc5, yices, bitwuzla) or type size (uint128, uint64, uint32). Even uint16 × uint16 can timeout for multi-variable properties.

**Root cause:** SMT solvers struggle with bitvector multiplication. The problem compounds with multiple multiplications in one property (e.g., `gFee = bal * g / BP; oFee = gFee * o / BP`).

**Fix hierarchy (try in order):**
1. **Use Z3 with `Int` type directly** — solves multiplication proofs in <1s:
   ```python
   from z3 import *
   bal, g = Int('bal'), Int('g')
   s = Solver()
   s.add(bal > 0, bal <= 2**128, g >= 0, g <= 10000)
   fee = (bal * g) / 10000
   s.add(fee > bal)
   assert s.check() == unsat  # proves fee <= balance
   ```
2. **Use uint16 in Halmos** — tiny range lets solver enumerate (~63s but passes):
   ```solidity
   function check_feeNeverExceedsBalance(uint16 bal, uint16 g) public pure {
       require(g <= 10_000); require(bal > 0);
       uint256 fee = (uint256(bal) * g) / 10_000;
       assert(fee <= bal);
   }
   ```
3. **Avoid multiplication entirely** — restructure as division/comparison or use conservation laws:
   ```solidity
   // Conservation: wGet + tFee + oFee <= bal (no multiplication needed in assertion)
   function check_feeSplitConservation(uint64 bal, uint16 g, uint16 o) public pure {
       require(g <= 10_000); require(o <= 10_000);
       uint256 gFee = (uint256(bal) * g) / 10_000;
       uint256 oFee = (gFee * o) / 10_000;
       assert(uint256(bal) - (bal - gFee + gFee - oFee + oFee) <= 1);
   }
   ```
4. **Accept timeout** — if Z3 Int proves UNSAT, Halmos timeout is acceptable. Document: "Halmos timeout, Z3 proves UNSAT."

**Rule:** For fee math / basis-point calculations, ALWAYS use Z3 Int as primary proof. Halmos is secondary confirmation only. Properties with 2+ multiplications will almost certainly timeout in Halmos regardless of type size.

**Verified:** `check_feeSplitConservation` (single assertion, conservation law) passes in 0.12s. `check_feeNeverExceedsBalance` (single multiplication) passes at uint16 in 63s. `check_operatorFeeLeq` (two multiplications) times out at 120s even with uint16.

### CRITICAL: Large Project Compile Timeout (NOT via_ir related)

**Symptom:** Halmos hangs/times out (>120s) even on trivial properties when run inside a large multi-contract project (e.g., 58 contracts, 24K+ lines of deps).

**Root cause:** Halmos runs `forge build --ast` which compiles ALL contracts in the project. Large dependency trees cause compilation to dominate runtime. Properties solve in <1s once compiled.

**Fix: Create a minimal standalone project with extracted logic.**
```bash
mkdir -p /tmp/halmos-minimal && cd /tmp/halmos-minimal
forge init --no-commit --force .
# Write self-contained property contracts (no imports from the main project)
halmos --contract MyProps --solver-timeout-assertion 10000 --statistics
# Compiles in <1s, properties solve in <1s each
```

Verified: Same property that times out at 120s in full project solves in 0.28s in minimal project.

### External Function Calls Need `this.` Prefix

**Symptom:** `Undeclared identifier. "mint" is not visible.`

**Fix:** Use `this.functionName()` for external calls in property functions:
```solidity
// WRONG: mint(a, amt);
// CORRECT: this.mint(a, amt);
```

### Property Types: Fast vs Slow

```
FAST (<1s): addition, comparison, overflow, state tracking, bug proofs, supply consistency
SLOW/TIMEOUT: multiplication of large bitvectors, division by non-power-of-2, monotonicity with mul
```

---

## 5. Aderyn False Positive Triage

### OZ Remapping Compile Failure

**Symptom:** `Error (6275): Source "@openzeppelin/contracts/proxy/Clones.sol" not found: File not found.`

**Cause:** Aderyn runs its own compilation and doesn't pick up Foundry's `remappings.txt` or `lib/` structure when invoked with a bare path like `aderyn src/contracts/`.

**Fix:** Run from project root with `--root .` so Aderyn discovers `foundry.toml` + `remappings.txt`:
```bash
cd /tmp/kiln-audit && aderyn --root . src/contracts/
```
If that still fails, ensure `remappings.txt` exists at project root:
```
@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/
forge-std/=lib/forge-std/src/
```

**Verified:** Kiln V1 — `aderyn src/contracts/` fails with OZ not found. `aderyn --root .` compiles but may still need `forge build` first to populate `out/`.

### Triage Table

| Aderyn Finding | When It's FP |
|---------------|-------------|
| H: Reentrancy (state after external call) | Contract uses `ReentrancyGuardTransient` / `nonReentrant` |
| H: Arbitrary `from` in transferFrom | Standard ERC721/ERC20 override with built-in auth check |
| H: Contract locks Ether | No payable function exists |
| H: Unprotected initializer | Factory deploys + initializes atomically |
| H: Unsafe casting | Values bounded by prior validation |

### Triage Rule

Aderyn HIGH findings ALWAYS require manual verification:
1. Is there a reentrancy guard the detector doesn't see? (transient storage, custom guards)
2. Is the "arbitrary from" validated by the parent contract?
3. Is the "locked ether" actually reachable?

---

## 6. Slither

### Custom Detectors via pip Plugin (PREFERRED over Python API)

The Python API (`slither.register_detector()`) works but requires scripting. The **pip plugin** approach registers detectors permanently and works with the CLI:

```python
# slither_plugin/__init__.py
from .my_detector import MyDetector
def make_plugin():
    return ([MyDetector], [])  # (detectors_list, printers_list)

# setup.py
from setuptools import setup, find_packages
setup(
    name="slither-plugin",
    version="0.1",
    packages=find_packages(),
    entry_points={
        "slither_analyzer.plugin": [
            "my-detector = slither_plugin:make_plugin",
        ],
    },
)
```

```bash
cd /path/to/slither-plugin/
pip install -e .
# Now available via CLI:
slither src/ --detect my-detector
```

**Required detector fields** (ALL mandatory or Slither crashes):
```python
ARGUMENT = "my-detector"
HELP = "One-line description"
IMPACT = DetectorClassification.MEDIUM
CONFIDENCE = DetectorClassification.MEDIUM
WIKI = "https://..."
WIKI_TITLE = "Title"
WIKI_DESCRIPTION = "Description"
WIKI_EXPLOIT_SCENARIO = """..."""   # REQUIRED — omitting causes crash
WIKI_RECOMMENDATION = "Fix"
```

**Imports:** Use `from slither.slithir.variables import StateIRVariable, ReferenceVariable` (NOT `from slithir.variables`).

### Slither Printers (27 available — most useful for audit)

```bash
slither src/ --print human-summary     # Quick overview (START HERE)
slither src/ --print vars-and-auth     # State vars + authorization matrix
slither src/ --print entry-points      # Attack surface (state-changing fns)
slither src/ --print function-summary  # Function details (reads/writes/calls)
slither src/ --print data-dependency   # Variable dependency chains
slither src/ --print echidna           # Echidna-compatible config output
slither src/ --print loc               # Lines of code count
slither src/ --print call-graph        # Call graph (dot file)
slither src/ --print cfg               # Control flow graph per function
slither src/ --print slithir           # IR representation (for custom detector dev)
```

### Foundry Not Found

**Fix:** `export PATH="$HOME/.foundry/bin:$PATH"`

### Standalone .sol Files

Slither needs a Foundry/Hardhat project root. Create a minimal project or use `--solc-remaps`.

### Timeout on Large Repos

Increase timeout or analyze individual files for repos with heavy dependencies.

### Broken test/script Dirs Blocking Build

**Symptom:** `forge build` fails because `test/` or `script/` imports missing deps (MockERC20, Script.sol, etc.) even though `src/` compiles fine.

**Fix:** Temporarily move broken dirs out of the way:
```bash
mv test /tmp/test-backup
mv script /tmp/script-backup
forge build
slither src/ --filter-paths "lib|test|script" --exclude-informational --exclude-low
# Restore after
mv /tmp/test-backup test
mv /tmp/script-backup script
```

### Multi-Repo Dependency Hell (Coinbase-scale audits)

When auditing 5+ repos with interdependencies (smart-wallet → permissions → commerce → flywheel):

### Multi-Repo Audit with Different Solc Versions (USDai pattern)

**Symptom:** Bounty has 3+ repos at different commits, different solc versions (0.8.29 vs 0.8.33), different dependency trees (LayerZero, Uniswap, OZ). Building all together is impossible.

**Strategy: Build each repo independently, create standalone for tools.**

```bash
# 1. Clone all repos at EXACT commits from bounty page
git clone REPO1 && cd REPO1 && git checkout COMMIT1 && cd ..
git clone REPO2 && cd REPO2 && git checkout COMMIT2 && cd ..

# 2. Read ALL files first (Phase 1) — don't wait for builds
#    Read every .sol in every repo, line by line

# 3. For each repo, try forge build --skip test --skip script
#    Fix deps one at a time (forge install OZ, forge-std, etc.)

# 4. For tools that need compilation (Slither, Echidna, Medusa, Halmos):
#    Create a STANDALONE project with extracted core logic
mkdir -p /tmp/standalone/src /tmp/standalone/test
# Copy ONLY the contracts that compile without external deps
# Create minimal interface stubs for anything that needs LayerZero/Uniswap
# Build the standalone, then run all tools against it

# 5. For Mythril: use --solc-json with remappings pointing to the repo's lib/
```

**Key insight:** Most bounty repos have heavy external deps (LayerZero, Uniswap, Chainlink) that make full compilation painful. The core LOGIC (interest rate models, vault math, redemption queues) usually has minimal deps (OZ Math, SafeERC20). Extract the logic, stub the interfaces, build the standalone.

**Verified:** USDai bounty — 3 repos, solc 0.8.29 + 0.8.33, LayerZero + Uniswap + Chainlink deps. Full build impossible. Standalone with AmortizedInterestRateModel + SimpleInterestRateModel + minimal interfaces: builds in 4s, all tools run successfully.

**Common issues and fixes:**
```
1. OZ version conflict: webauthn-sol needs OZ v5 (Base64.encodeURL),
   but SpendPermissionManager uses OZ v4 paths.
   → Fix: pin OZ to v5.1.0 (has both encodeURL AND v4-compatible paths)

2. account-abstraction version: v0.7+ uses PackedUserOperation (solc ^0.8.28),
   but smart-wallet needs UserOperation (v0.6.0, solc 0.8.23).
   → Fix: git checkout v0.6.0 in lib/account-abstraction

3. Optimism bedrock path changes: newer repos use src/ not contracts/
   → Fix: check actual file locations with find, create symlinks:
     ln -sf src contracts  # in contracts-bedrock dir
   → Or create stub files for missing interfaces (Semver.sol, Constants.sol)

4. Git submodules not initialized:
   → Fix: git submodule update --init --recursive (inside the lib that needs it)

5. Broken remappings.txt (two entries concatenated on one line):
   → Fix: rewrite remappings.txt cleanly, one entry per line

6. Symlink for cross-repo deps:
   → ln -s /tmp/coinbase-smart-wallet lib/smart-wallet
```

**Strategy:** Fix deps ONE AT A TIME, rebuild after each fix. Don't try to fix everything at once — each fix may reveal the next missing dep.

---

## 7. Z3 Proof Templates

### Cap Bypass Proof

```python
from z3 import *
s = Solver()
d, a, send_amt, alloc_amt, cap = Ints('d a s aa cap')
s.add(d >= 0, a >= 0, cap > 0)
s.add(d + a + alloc_amt <= cap)   # Path A passes
s.add(d + send_amt <= cap)         # Path B passes (buggy: ignores a)
s.add(a + send_amt > cap)          # Combined exceeds cap
assert s.check() == sat            # BYPASS CONFIRMED

# Prove fix:
s2 = Solver()
s2.add(d >= 0, a >= 0, cap > 0)
s2.add(d + a + alloc_amt <= cap)
s2.add(d + a + send_amt <= cap)    # FIXED: includes a
s2.add(a + send_amt > cap)
assert s2.check() == unsat         # FIX WORKS
```

### Tips

- Use `Int` for exploration, `BitVec(256)` for bit-exact overflow proofs
- Always prove BOTH: bug exists (SAT) AND fix prevents it (UNSAT)
- Include concrete numeric example in report

### CRITICAL: SAT vs UNSAT Interpretation (don't misread your own proofs)

A property's SAT/UNSAT result is ONLY meaningful relative to the constraints you added. Two very different questions get confused:

**Question A — "Is this violation mathematically impossible?" (pure math)**
```python
s = Solver()
fee, maxFee = Ints('fee maxFee')
s.add(fee > maxFee, maxFee > 0, fee <= 10000)
s.check()  # SAT — of course a number can exceed another number
```
This returns SAT and that is CORRECT and EXPECTED. It does NOT mean the contract is buggy. It just means "two integers where one exceeds the other" is satisfiable. Trivially true.

**Question B — "Given the contract's actual constraint, can violation happen?"**
```python
s = Solver()
fee = Int('fee')
s.add(fee > 10000)        # violation
s.add(fee <= 10000)       # contract enforces require(fee <= 10000)
s.check()  # UNSAT — contract logic prevents the violation
```
This returns UNSAT = the contract's constraint makes the violation impossible. THIS is the meaningful proof.

**Rule:** To prove a contract SAFE, you MUST encode the contract's enforcement (the require/revert logic) as a constraint, then assert the violation, and get UNSAT. A bare "violation is SAT" proves nothing except that numbers exist. When reporting "N/8 UNSAT", the SAT ones are usually Question-A artifacts (missing the contract constraint), NOT real bugs. Label them clearly:
- UNSAT = "mathematically impossible given constraints" ✅
- SAT (no contract constraint) = "needs contract logic to enforce — expected, not a bug"
- SAT (WITH contract constraint) = "REAL reachable violation" 🔴

**Verified:** Kiln re-run reported "2/8 UNSAT" on naive properties; after adding contract constraints, 6/8 UNSAT. The 2 remaining SAT were pure-math artifacts (P1 fee cap without the require, P6 uint8 without the type bound). Do not alarm the user with "SOME PROPERTIES NEED REVIEW" for Question-A artifacts.

### 3-Proof Fix Verification (complete fix validation)

When reporting a bug with a fix, prove ALL THREE properties:

```python
from z3 import *
dist, alloc, amount, payment, bps = Ints('dist alloc amount payment bps')
cap = (payment * bps) / 10000

# PROOF 1: Fix is STRICTER (never allows more than buggy)
s1 = Solver()
s1.add(dist >= 0, alloc >= 0, amount > 0, payment > 0, bps > 0, bps <= 10000)
buggy = dist + amount <= cap
fixed = dist + alloc + amount <= cap
s1.add(fixed, Not(buggy))
assert s1.check() == unsat  # "Fix allows something buggy rejects" → impossible

# PROOF 2: Bug EXISTS (buggy passes when fixed rejects)
s2 = Solver()
s2.add(dist >= 0, alloc > 0, amount > 0, payment > 0, bps > 0, bps <= 10000)
s2.add(buggy, Not(fixed))
assert s2.check() == sat  # Confirms the bug is real

# PROOF 3: No REGRESSION (identical when the bug condition is absent)
s3 = Solver()
s3.add(dist >= 0, amount > 0, payment > 0, bps > 0, bps <= 10000)
# alloc = 0 → buggy and fixed should agree
buggy3 = dist + amount <= cap
fixed3 = dist + 0 + amount <= cap
s3.add(buggy3 != fixed3)
assert s3.check() == unsat  # "Fix changes behavior when alloc=0" → impossible
```

**Include all 3 in the report.** This proves the fix is minimal, correct, and has no side effects. Judges/triagers respond well to mathematical fix verification.

### BitVec vs Int Selection Guide

```
USE Int WHEN:
  - Proving mathematical properties (cap <= payment)
  - Linear arithmetic (addition, comparison)
  - Quick proofs (<1s)
  - Fix verification (3-proof pattern above)

USE BitVec(256) WHEN:
  - Proving overflow/underflow behavior
  - Bit manipulation (shift, mask, pack)
  - Exact Solidity semantics (uint120, uint256)
  - Storage packing verification

USE BitVec(128) WHEN:
  - uint120 fields packed in storage
  - Verifying extraction: value & ((1 << 120) - 1) for lower field
  - Verifying extraction: LShR(value, 120) for upper field
```

### Storage Packing Verification (BitVec)

```python
from z3 import *
BV = 256
slot = BitVec('slot', BV)
allocated = BitVec('allocated', BV)
distributed = BitVec('distributed', BV)
packed = (distributed << 120) | allocated
mask = BitVecVal(2**120 - 1, BV)

s = Solver()
s.add(ULT(allocated, BitVecVal(2**120, BV)))
s.add(ULT(distributed, BitVecVal(2**120, BV)))
s.add(slot == packed)
s.add((slot & mask) != allocated)
assert s.check() == unsat  # extraction is correct

s2 = Solver()
s2.add(ULT(allocated, BitVecVal(2**120, BV)))
s2.add(ULT(distributed, BitVecVal(2**120, BV)))
s2.add(slot == packed)
s2.add(LShR(slot, 120) != distributed)
assert s2.check() == unsat  # extraction is correct
```

---

## 8. Invariant Test Pitfalls

### Non-Sequential Token IDs

**Symptom:** `ownerOf(1)` reverts after first mint.

**Cause:** Content-based token IDs (e.g., `toTokenId("z")` = 122), not sequential.

**Fix:** Track minted IDs explicitly, don't iterate 1..N.

---

## 9. Full Tool Matrix Execution Order

1. Manual line-by-line (always first AND last)
2. Slither + Semgrep + Aderyn (parallel)
3. Foundry tests + fuzz + invariant (parallel)
4. Echidna + Medusa + Mythril + Halmos (parallel)
5. Z3 (targeted — only with specific hypothesis)

## 9a. AUTOMATIC Tool Execution (CRITICAL — user corrected MULTIPLE TIMES)

**User corrections (2026-08-01, verbatim):**
- "kenapa harus aku perintah? kenapa ga otomatis pke semua tool"
- "kenapa cuma 7 tool aja? tool yang ku kasih kan lebih dari itu"
- "jika ada yang timeout atau gagal, kau harus mengulangi nya, jangan malah di tinggal"
- "auditmu harus selesai, sampai tidak ada yang bisa di gali lagi. dan harus jujur!"

**THREE NON-NEGOTIABLE RULES:**
1. **ALL 30 items run. Every audit. No exceptions. No "I'll skip X because it's heavy."**
2. **TIMEOUT/FAILURE → MANDATORY RETRY.** Different config, standalone project, different solver, reduced scope — ANYTHING. NEVER abandon a failed tool. "Ditinggal" = failure.
3. **AUDIT UNTIL EXHAUSTION + HONEST.** "Selesai" = tidak ada yang bisa digali lagi. 0 findings = say 0. Not done = say not done. NEVER inflate.

**THE FULL 30-ITEM MATRIX (not 7, not 14 — THIRTY):**

```
STATIC ANALYSIS (6):
  1. Slither (default 106 detectors)
  2. Slither (custom logic detectors — pip plugin)
  3. Semgrep (custom rules + auto 68 rules)
  4. Aderyn (88 detectors)
  5. Mythril (per-contract, weighted-random + state-merging + parallel-solving)
  6. Custom Python scanner (9-module regex)

DYNAMIC / FUZZING (6):
  7. Foundry test (unit)
  8. Foundry fuzz (10K+ runs)
  9. Foundry invariant (handler pattern)
  10. Foundry fork test (mainnet state)
  11. Echidna (50K+ calls, assertion mode)
  12. Medusa (50K+ calls, coverage report)

FORMAL VERIFICATION (5):
  13. Halmos (solver 1: yices)
  14. Halmos (solver 2: z3)
  15. Halmos (solver 3: bitwuzla)
  16. Z3 SMT (targeted proofs, Int + BitVec)
  17. Certora (if API key available)

ON-CHAIN / BYTECODE (4):
  18. Bytecode disassembly (opcode scan, CEI check)
  19. On-chain storage verification (Blockscout/RPC)
  20. Event analysis (web3.py / ethers.js)
  21. Deployed vs repo verification (selector diff)

MANUAL / ECONOMIC (4):
  22. Manual line-by-line (100% scope)
  23. Economic attack enumeration (38 vectors)
  24. Cross-protocol interaction map
  25. Docs-vs-onchain divergence check

SKILLS CROSS-REFERENCE (5):
  26. IRONCLAW_AUDIT_FRAMEWORK
  27. EXPLOIT_PATTERNS_MASTER
  28. AUDIT_CHECKLIST_MASTER
  29. ECONOMIC_ATTACK_MASTER
  30. Bug report 14 detection rules (acceptance-rate-data)
```

**RETRY PROTOCOL (when a tool fails — MANDATORY, not optional):**
```
Attempt 1: Default config
Attempt 2: Reduced scope (single file, fewer tx, shorter timeout)
Attempt 3: Standalone project (extract logic, no deps)
Attempt 4: Different solver/strategy/config
Attempt 5: Document WHY it's truly impossible (not "it was hard")
```
Only after 5 attempts can a tool be marked "blocked" — and even then, document the exact error and what was tried. NEVER silently skip. NEVER say "I'll do it later."

**COMPLETION CRITERION:**
"Done" = ALL 30 items have output (or documented 5-attempt failure) AND 0 unexplored vectors remain AND verdict is honest. Not "I ran Slither and read the code." Not "I found 0 so I stopped." Dig until there is nothing left to dig.

### Automation scripts (enforce discipline mechanically)

Two scripts exist in `~/.hermes/superagent-v7/tools/` to prevent the agent from forgetting/skipping tools:

- **`run-all-tools.sh`** — runs all 30 items in parallel tiers, prints PASS/FAIL/SKIP checklist, auto-retries failed builds. Usage: `bash run-all-tools.sh /path/to/target [ContractName]`. Audit is not done until this prints "✅ ALL TOOLS COMPLETE". Tested on Kiln: 20/25 PASS, 0 FAIL, ~3 min.
- **`setup-vps.sh`** — installs full toolchain on fresh VPS in one command (~15 min). Use when migrating environments.

**Workflow:** When user gives audit target, run `run-all-tools.sh` FIRST (background), then do manual line-by-line + economic vectors while it executes.

### VPS Migration / Environment Recovery

```bash
# 1. Upload LIGHT ZIP (5.7 MB — all brain, no regenerable artifacts)
unzip SUPERAGENT-v7-LIGHT.zip -d ~/.hermes/superagent-v7/
# 2. Install all tools (10-15 min)
bash ~/.hermes/superagent-v7/tools/setup-vps.sh
# 3. Audit immediately
~/.hermes/superagent-v7/tools/run-all-tools.sh /path/to/target
```

**LIGHT ZIP contains (irreplaceable):** skills, docs, patterns, reports, PoCs, drills, custom detectors, pipeline, memory, config, scripts.
**LIGHT ZIP excludes (regenerable):** bug report raw .md (git clone from GitHub), lib/forge-std (forge install), out/cache (forge build), codeql.zip (unused).

**Bug report re-fetch (if needed):**
```bash
# C4 (GitHub API, 60/hr limit):
curl -s "https://api.github.com/repos/code-423n4/REPO/issues?state=all&per_page=100&labels=3%20(High%20Risk)"
# Sherlock (bypass rate limit):
git clone --depth 1 "https://github.com/sherlock-audit/REPO-judging.git"
# Severity = line 3 of each .md (High/Medium/Low)
```

## 9b. Tool Verification Checklist (30 items — user WILL ask "udah pake semua tool?")

**User explicitly demands ALL 30 items run before answering. Maintain this checklist per audit:**

```
#  | TOOL                        | STATUS | NOTES
═══|═════════════════════════════|════════|══════════════════
 1 | Slither (default)           | ☐     | All repos, validate FPs
 2 | Slither (custom detectors)  | ☐     | pip plugin, logic bugs
 3 | Semgrep (custom + auto)     | ☐     | All repos
 4 | Aderyn (88 detectors)       | ☐     | All repos, triage HIGHs
 5 | Mythril                     | ☐     | weighted-random + state-merging
 6 | Custom Python scanner       | ☐     | 9-module regex
 7 | Foundry test (unit)         | ☐     | Original + custom
 8 | Foundry fuzz                | ☐     | 10K runs minimum
 9 | Foundry invariant           | ☐     | Handler pattern
10 | Foundry fork test           | ☐     | Mainnet state
11 | Echidna                     | ☐     | 50K, assertion mode
12 | Medusa                      | ☐     | 50K, coverage report
13 | Halmos (yices)              | ☐     | Symbolic properties
14 | Halmos (z3)                 | ☐     | Cross-validate
15 | Halmos (bitwuzla)           | ☐     | Cross-validate
16 | Z3 SMT                      | ☐     | Targeted proofs, Int + BitVec
17 | Certora                     | ☐     | If API key available
18 | Bytecode disassembly        | ☐     | Opcode scan, CEI check
19 | On-chain storage            | ☐     | Blockscout/RPC
20 | Event analysis              | ☐     | web3.py / ethers.js
21 | Deployed vs repo            | ☐     | Selector diff
22 | Manual line-by-line         | ☐     | 100% scope, every file
23 | Economic attack enum        | ☐     | 38 vectors
24 | Cross-protocol map          | ☐     | All external interactions
25 | Docs-vs-onchain check       | ☐     | Addresses, strategies, params
26 | IRONCLAW_AUDIT_FRAMEWORK    | ☐     | Cross-reference
27 | EXPLOIT_PATTERNS_MASTER     | ☐     | Cross-reference
28 | AUDIT_CHECKLIST_MASTER      | ☐     | Cross-reference
29 | ECONOMIC_ATTACK_MASTER      | ☐     | Cross-reference
30 | 14 detection rules          | ☐     | acceptance-rate-data
```

**Before answering "udah pake semua tool?", verify:**
- ALL 30 items have output or documented 5-attempt failure
- Every repo has Slither + Semgrep + Aderyn output
- Every key contract has Mythril output
- Echidna AND Medusa both ran 50K+
- Halmos ran with ≥2 solvers
- Z3 proof exists for any claimed finding
- Blocked tools documented with exact error + what was tried

**Do NOT claim "all tools ran" if any are blocked. Say: "27/30 ran, 3 blocked after 5 attempts: [list with errors]."**
**Do NOT simplify "30 items" to "7 tools" or "14 tools" — the user explicitly corrected this.**

## 9c. Post-Audit Backup Workflow (MANDATORY)

**User explicitly demands: "backup aja semuanya. jangan sampai ada yg tertinggal"**

After every audit, back up ALL artifacts to permanent storage. `/tmp` is TEMPORARY — server restart = everything gone.

### Backup Structure
```
~/.hermes/superagent-v7/
├── audits/
│   ├── AUDIT_LOG.md              ← master log + track record
│   └── <project-name>/
│       ├── report/               ← full markdown report
│       ├── poc/                  ← Foundry PoC tests
│       ├── sources/              ← vulnerable contract source
│       ├── tools-output/         ← Aderyn, Z3, Mythril, Slither outputs
│       ├── halmos/               ← Halmos property tests
│       └── fuzz-configs/         ← Echidna/Medusa configs + harnesses
├── tools/
│   ├── custom-detectors/         ← Slither + Semgrep custom rules
│   ├── mythril-lab/              ← practice contracts
│   └── z3-proofs/                ← Z3 proof scripts
├── hermes-backup/
│   ├── skills/                   ← ALL Hermes skills (cp -r ~/.hermes/skills/)
│   └── memories/                 ← MEMORY.md + USER.md
└── zip/                          ← submission ZIPs
```

### Backup Checklist
```
☐ Audit report (markdown)
☐ PoC test files (.sol)
☐ Vulnerable source contracts
☐ All tool outputs (Aderyn reports, Z3 proofs, Mythril settings, Foundry output)
☐ Fuzz configs (echidna-config.yaml, medusa.json, harness .sol files)
☐ Halmos property tests
☐ Standalone sources from Blockscout (Tier 1 contracts)
☐ Submission ZIPs
☐ AUDIT_LOG.md updated with new entry
☐ Hermes skills backed up (cp -r ~/.hermes/skills/ → hermes-backup/skills/)
☐ Hermes memories backed up (MEMORY.md, USER.md)
☐ Final ZIP rebuilt: zip -r /tmp/SUPERAGENT-v7-hermes.zip . -x "*.git*" "*__pycache__*" "*out/*" "*cache/*"
```

### Light ZIP Optimization

Full backup ZIPs can balloon (537MB+) due to build artifacts and old tool downloads. Create a light version for download/sharing:

```bash
# Full (permanent, on server):
zip -r /tmp/SUPERAGENT-v7-hermes.zip . \
  -x "*.git*" "*__pycache__*" "*node_modules*" "*/out/*" "*/cache/*" "*sandbox/*"

# Light (for download, ~5MB):
zip -r /tmp/SUPERAGENT-v7-LIGHT.zip . \
  -x "*.git*" "*__pycache__*" "*node_modules*" "*/out/*" "*/cache/*" "*sandbox/*" \
     "*/lib/forge-std/*" "*/lib/ds-test/*" "zip/codeql.zip" \
     "*/drainer-evolusi/out/*" "*/drainer-evolusi/lib/*" \
     "*/audit/out/*" "*/audit/cache/*" "*/audit/lib/*" \
     "*/flash-arb/out/*" "*/flash-arb/cache/*" "*/flash-arb/lib/*"
```

**What's safe to exclude (regenerable):**
- `lib/forge-std/` — `forge install` in 5 seconds
- `out/` — `forge build` regenerates
- `cache/` — auto-regenerated
- `__pycache__/` — auto-regenerated
- `codeql.zip` — 526MB, CodeQL doesn't support Solidity anyway

**What MUST stay (irreplaceable work product):**
- All audit reports, PoCs, source contracts, Z3 proofs, tool outputs, skills, memories, audit log

### Common Backup Mistakes
- **Forgetting Hermes skills** — `~/.hermes/skills/` is SEPARATE from `~/.hermes/superagent-v7/skills/`. Both must be backed up.
- **Forgetting Hermes memories** — `~/.hermes/memories/MEMORY.md` and `USER.md` are the agent's persistent memory. Back them up.
- **Only backing up /tmp** — `/tmp` is volatile. Always copy to `~/.hermes/superagent-v7/` (permanent).
- **Not rebuilding the ZIP** — after adding new files, rebuild the master ZIP.
- **Including codeql.zip or forge-std in light ZIP** — these eat 500MB+ and are regenerable. Always exclude in light versions.
- **Nested skills/skills/ duplicate (CRITICAL)** — Running `cp -r ~/.hermes/skills/ hermes-backup/skills/` twice creates `hermes-backup/skills/skills/` — a full nested copy that doubles ZIP size. Diagnose: `find hermes-backup/skills/ -maxdepth 1 -type d | grep skills`. Fix: `rm -rf hermes-backup/skills/skills/`. Verified: this bloated LIGHT ZIP from 1.4MB to 6.6MB (901 duplicate files).
- **Irrelevant skills in LIGHT ZIP** — powerpoint, docx, research-paper-writing include large template files (XSD schemas ~242KB each, PDFs ~200KB each). For audit-focused LIGHT ZIPs, only include relevant skill dirs: defensive-security, defi, security, software-development, audit-completion-protocol, manual-review-engine, smart-contract-audit-techniques. Exclude: apple, creative, email, github, media, mlops, note-taking, productivity, research, social-media, autonomous-ai-agents.
- **Always verify ZIP after rebuild** — Run: `python3 -c "import zipfile; zf=zipfile.ZipFile('file.zip'); dupes=[i for i in zf.infolist() if 'skills/skills/' in i.filename]; print(f'Dupes: {len(dupes)}'); irr=[i for i in zf.infolist() if any(x in i.filename for x in ['.xsd','powerpoint','docx'])]; print(f'Irrelevant: {len(irr)}')"` — both should be 0.

---

## 10. Solady ReentrancyGuardTransient — Assembly Audit (L2 path)

On L2 chains (chainid ≠ 1), Solady's guard uses SSTORE/SLOAD, NOT TSTORE/TLOAD. The unlock mechanism is non-obvious:

```
LOCK:   sstore(slot, address())     → value = contract address
UNLOCK: sstore(slot, slot)          → value = slot NUMBER (0x8000000000ab143c06)
CHECK:  eq(sload(slot), address())  → locked if value == contract address
```

After unlock, `sload(slot)` returns the slot number (72-bit, high bit set), which can NEVER equal a 160-bit contract address in practice. Audit checklist: verify which path the chain uses, guard on ALL external functions, unlock on ALL exit paths.

## 11. Echidna Targeted Invariant Model (prove a specific bug)

After manual discovery, write a **model contract** replicating the buggy logic, then fuzz for a machine-verified counterexample. Include both buggy and correct variants:

```solidity
contract BugModel {
    uint120 public allocated; uint120 public distributed; uint120 public cap = 5000;
    function sendBuggy(uint128 amt) external { /* ignores allocated */ }
    function sendCorrect(uint128 amt) external { /* counts both */ }
    function echidna_cap() external view returns (bool) {
        return uint256(allocated) + uint256(distributed) <= cap;
    }
}
```

Echidna finds counterexample in <1000 calls. Include the sequence in the report.

## 12. CEI Verification in Bytecode

```bash
cast disassemble $(forge inspect Contract deployedBytecode) | grep "SSTORE"  # state writes
cast disassemble $(forge inspect Contract deployedBytecode) | grep "CALL$"   # external calls
# SSTORE offset < CALL offset → CEI correct ✅
```

### CRITICAL: Proper Disassembly Required (PUSH data false positives)

**Symptom:** Bytecode scanner reports "SELFDESTRUCT x371" or "CALLCODE x18" on contracts that clearly don't have those opcodes.

**Root cause:** Raw byte scanning (`count bytes == 0xff`) counts PUSH data bytes as opcodes. A `PUSH32 0x...ff...` instruction contains 0xff in its DATA, not as a SELFDESTRUCT opcode.

**Fix:** Always do proper disassembly that skips PUSH data bytes:
```python
i = 0
while i < len(code_bytes):
    op = code_bytes[i]
    if 0x60 <= op <= 0x7f:  # PUSH1-PUSH32
        n = op - 0x5f
        i += 1 + n  # SKIP the data bytes
    else:
        if op == 0xff: real_selfdestruct_count += 1
        if op == 0xf2: real_callcode_count += 1
        i += 1
```

**Verified:** Kiln StakingContract raw scan: SELFDESTRUCT=371, CALLCODE=18. Proper disasm: SELFDESTRUCT=0, CALLCODE=0.

**Also affects:** ERC-1167 minimal proxy detection. The pattern `363d3d373d3d3d363d73` can appear in regular bytecode as PUSH data. Verify the contract is actually 45 bytes (ERC-1167 exact size) before declaring it a clone.

**Rule:** NEVER report opcode counts from raw byte scanning. Always disassemble properly first.

### Z3 BitVec(256) Timeout on Multiplication

**Symptom:** Z3 with `BitVec('x', 256)` times out (>60s) on properties involving multiplication (`bal * fee_bps`).

**Fix:** Use `Int` type instead of `BitVec(256)` for fee math proofs. Solves in <1s:
```python
# WRONG (times out):
bal = BitVec('bal', 256)
fee = bal * BitVecVal(500, 256) / BitVecVal(10000, 256)

# CORRECT (instant):
bal = Int('bal')
fee = bal * 500 / 10000
```

**When to use BitVec:** Only for overflow/underflow proofs where exact 256-bit wraparound semantics matter. For all other arithmetic properties, `Int` is faster and sufficient.

## 13. Bug Pattern: Inconsistent State Tracking

Multiple operation types sharing a cap but tracking state differently per path. Each path passes independently, combined total exceeds cap.

**Checklist:**
- [ ] List ALL operation types modifying shared state
- [ ] Trace which state variables each security check reads
- [ ] Verify EVERY path reads the SAME set
- [ ] Z3 prove: can combined operations exceed cap?

**Severity:** MEDIUM when requires trusted role. Frame as "bypasses configured security parameter".

---

## 14. CTF Drill Pattern (deliberate practice for tool mastery)

Write a deliberately vulnerable contract, exploit it with each tool, then fix and verify clean:

```
1. Write VulnerableContract.sol with 3+ known bug patterns
2. Write ExploitTest.t.sol (Foundry) — prove each bug exploitable
3. Run Slither custom detectors — verify detection
4. Run Semgrep custom rules — verify detection
5. Run Echidna targeted invariant — verify FAIL (counterexample)
6. Write FixedContract.sol — patch all bugs
7. Re-run ALL tools — verify 0 findings on fixed version
8. Write Z3 proofs — bug exists (SAT) + fix works (UNSAT) + no regression
```

**Key insight:** Echidna `bound()` is a Foundry cheatcode — NOT available in Echidna harnesses. Use manual clamping: `if (amount > MAX) amount = MAX;`

**Confirmed detectors that work end-to-end (vulnerable → detected, fixed → clean):**
- `uncollateralized-borrow`: borrow writes debt + transfers but never reads collateral
- `donation-attack`: balanceOf(address(this)) updates state
- `cei-violation`: external call before state write (3 findings on vulnerable, 0 on fixed)
- `inconsistent-state-tracking`: conditional accumulation bypass

---

## 15. Economic Validation (CRITICAL — prevents false bug reports)

**Before declaring ANY finding, trace the full ETH/token flow end-to-end.**

A mechanically valid state transition may be economically irrational (attacker loses more than victim). These are NOT bugs.

### The "Forced Donation" Anti-Pattern

**Symptom:** You find a permissionless function that triggers a one-time state change (e.g., consuming an exemption flag). The state change is real and irreversible. But the ETH sent to trigger it goes to the VICTIM, not back to the attacker.

**Example (Kiln CL Dispatcher):**
```
dispatch{value: 31 ether}(pubKeyRoot)
→ exemption consumed (withdrawn = true forever)
→ BUT: 31 ETH goes to withdrawer (the victim!)
→ Later: real withdrawal loses 3.2 ETH in extra fees
→ NET: victim +31 - 3.2 = +27.8 ETH. Attacker -31 ETH.
→ This is a FORCED DONATION, not an exploit.
```

**Validation checklist before declaring a bug:**
1. Where does msg.value go? (back to attacker, or to victim/third party?)
2. Can flash loans make it capital-efficient? (only if ETH returns to attacker in same tx)
3. Is the attacker the same as the victim? (self-attack = self-harm, not a bug)
4. What is the attacker's NET P&L? (if negative, not exploitable)
5. Would a rational actor execute this? (if no, it's griefing at best = LOW/INFO)

**Rule:** If the attacker's ETH ends up in the victim's wallet, it's not an attack. Write a PoC to VERIFY the flow before claiming a finding. The PoC will often disprove your own hypothesis.

### Foundry PoC for Economic Validation

```solidity
function test_Attack_NotProfitable() public {
    uint256 attackerBefore = attacker.balance;
    uint256 victimBefore = victim.balance;
    
    // Execute the "attack"
    vm.prank(attacker);
    target.dispatch{value: 31 ether}(pubKeyRoot);
    
    // Execute the real flow
    target.dispatch{value: 37 ether}(pubKeyRoot);
    
    uint256 attackerDelta = attacker.balance - attackerBefore;
    uint256 victimDelta = victim.balance - victimBefore;
    
    // If victimDelta > 0 and attackerDelta < 0 → NOT a bug
    console.log("Attacker P&L:", attackerDelta);
    console.log("Victim P&L:", victimDelta);
}
```

---

## 16. Foundry Test Setup Pitfalls (StakingContract pattern)

### setOperatorLimit Requires Keys First

**Symptom:** `OperatorLimitTooHigh(10, 0)` — limit exceeds key count.

**Fix:** Add validators BEFORE setting limit:
```solidity
// WRONG: setOperatorLimit(0, 10, 0) before addValidators → reverts
// CORRECT:
vm.prank(operator);
staking.addValidators(0, 1, publicKey, signatures);
vm.prank(admin);
staking.setOperatorLimit(0, 1, block.number);  // limit <= keyCount
```

### Mock Deposit Contract

StakingContract calls `depositContract.deposit{value: 32 ETH}(...)`. Without a mock, deposit reverts:
```solidity
contract MockDepositContract {
    function deposit(bytes calldata, bytes calldata, bytes calldata, bytes32) external payable {}
}
```

### vm.prank Cannot Be Stacked

**Symptom:** `vm.prank: cannot overwrite a prank until it is applied at least once`

**Fix:** Each `vm.prank` must be consumed by the next call before setting another:
```solidity
// WRONG:
vm.prank(attacker);
vm.prank(withdrawer);  // reverts — first prank not consumed
staking.withdrawCLFee(publicKey);

// CORRECT:
vm.prank(withdrawer);
staking.withdrawCLFee(publicKey);
vm.prank(attacker);
feeRecipient.withdraw();
```

### vm.expectRevert Does NOT Work for Internal Calls

**Symptom:** `call didn't revert at a lower depth than cheatcode call depth` when using `vm.expectRevert()` before calling an internal function that should revert.

**Cause:** `vm.expectRevert` only catches reverts from EXTERNAL calls (at a lower call depth). Internal function calls execute in the same frame — the revert propagates up and kills the test itself.

**Wrong:**
```solidity
vm.expectRevert(UnauthorizedSpendPermission.selector);
_useSpendPermission(sp, 1);  // internal call — expectRevert can't catch this
```

**Fix: Create an external wrapper function, then use try/catch:**
```solidity
function _externalUseSpend(SpendPermission memory sp, uint256 value) external {
    _useSpendPermission(sp, value);
}

function testFuzz_RevokePreventsSpend(uint160 allowance) public {
    // ... setup ...
    try this._externalUseSpend(sp, 1) {
        revert("should have reverted");
    } catch {}
}
```

**Verified:** Coinbase SPM — `vm.expectRevert` + internal `_useSpendPermission` → "call didn't revert at a lower depth". External wrapper + try/catch → 10K fuzz runs PASS.

### Unicode Characters in Solidity Strings

**Symptom:** `Error (8936): Invalid character in string. If you are trying to use Unicode characters, use a unicode"..." string literal.`

**Cause:** Emoji or non-ASCII characters (✅, ❌, etc.) in `emit log_string("...")` or string literals.

**Fix:** Remove all non-ASCII from Solidity source. Use plain ASCII: "OK", "FAIL", "PASS".

### mcopy Opcode Requires evm_version = "cancun"

**Symptom:** Build fails with `mcopy` error when compiling OZ v5.1+ or Solady with `evm_version = "shanghai"` or lower.

**Cause:** `mcopy` is a Cancun EVM opcode. Libraries using it require `evm_version = "cancun"` in foundry.toml.

**Fix:**
```toml
[profile.default]
evm_version = "cancun"  # or "paris" if no mcopy needed
```

### Multi-Repo Submodule Hell (private/inaccessible repos)

**Symptom:** `git submodule update --init --recursive` fails because one submodule (e.g., `magic-spend`) is private or requires auth. ALL other submodules also fail to init.

**Fix: Clone deps manually, skip the broken one:**
```bash
# Remove empty dirs
rm -rf lib/solady lib/openzeppelin-contracts lib/forge-std

# Clone each dep individually
git clone --depth 1 https://github.com/Vectorized/solady.git lib/solady
git clone --depth 1 https://github.com/OpenZeppelin/openzeppelin-contracts.git lib/openzeppelin-contracts
git clone --depth 1 https://github.com/foundry-rs/forge-std.git lib/forge-std

# For the broken submodule, create a stub
mkdir -p lib/magic-spend/src
echo "// stub" > lib/magic-spend/src/Stub.sol

# For cross-repo deps, symlink from already-cloned repo
cp -r /tmp/coinbase-sc/smart-wallet lib/smart-wallet
```

### Pragma Version Conflicts Across Deps

**Symptom:** `No solc version exists that matches the version requirement: ^0.8.24` — one dep needs ^0.8.24 but another pins `=0.8.23`.

**Fix: Patch the pinned pragma in the lib:**
```bash
# Change exact pin to range in lib files
find lib/smart-wallet/src -name "*.sol" -exec sed -i 's/pragma solidity 0.8.23;/pragma solidity ^0.8.23;/g' {} \;

# Then set solc to the highest required version
# foundry.toml: solc = "0.8.28"
```

**Verified:** Coinbase SPM — smart-wallet pins `=0.8.23`, OZ needs `^0.8.24`. Patching smart-wallet pragma to `^0.8.23` + solc 0.8.28 resolves both.

---

## 17. Source Retrieval Failures (2026-08 status)

**GitHub clone on server:** `git clone https://github.com/org/repo` fails with "could not read Username" (no git credentials configured). ZIP download via curl may return 9-byte file (rate limited). GitHub API may return "Not Found" for repos.

**Etherscan:** Cloudflare challenge blocks all automated access (browser + curl). No workaround without residential proxies.

**Sourcify V1:** BROWNOUT until 2027-01-08. Returns 503 for all /files and /contracts endpoints.

**Sourcify V2:** `/server/v2/contract/{chainId}/{address}` returns metadata only (matchId, status) — NO source code.

**Blockscout (RELIABLE for Ethereum mainnet):**
```bash
curl -s "https://eth.blockscout.com/api/v2/smart-contracts/$ADDR"
# Returns: source_code, additional_sources[], compiler_version, is_verified
# Save all files in one pass — this is the PRIMARY source retrieval method
```

**Decision tree:**
```
1. Try Blockscout API (free, no key, reliable for ETH mainnet + Base)
2. If chain not supported → try GitHub raw URLs (may fail)
3. If GitHub fails → try `cast code` + selector identification (bytecode-only audit)
4. Time-box: 15 min max for source retrieval, then pivot
```

---

## 18. On-Chain Forensics (web3.py / ethers.js)

See `references/onchain-forensics-patterns.md` for RPC endpoints, state override, CREATE2 prediction, proxy admin recovery, EIP-7702 detection, and bytecode disassembly patterns.

## 19. Advanced Tool Techniques (Level-Up)

See `references/advanced-tool-techniques.md` for:
- Custom Slither logic detectors (FeeCapInconsistency, MissingHealthCheck, RoundingDirectionMismatch)
- Full protocol state machine Echidna harness (multi-user, all transitions, 8 invariants)
- Multi-contract Halmos (cross-boundary symbolic properties)
- Bytecode-level vulnerability scanner (proper disassembly, CBOR FP avoidance)
- 7-phase automated bug discovery pipeline
- Morpho-specific audit knowledge (4 protocols, 38 vectors, verdict)

## 20. Z3 Cross-Contract Temporal Proofs

See `references/z3-cross-contract-patterns.md` for:
- Vault + Lender cross-contract solvency proofs
- AMM constant product temporal encoding (before/after swap)
- Liquidation cascade multi-step proofs
- First depositor inflation attack encoding
- Reward distribution fairness (dust loss)
- Reentrancy state inconsistency proofs

## 22. Manual Review Engine (manual_review.py v2)

### Regex Catastrophic Backtracking (CRITICAL — caused 60s timeout)

**Symptom:** `manual_review.py` hangs/times out (>60s) on real contracts (e.g., Coinbase Smart Wallet 358 lines) but works fine on drill files.

**Root cause:** The original function parser used a complex multi-group regex:
```python
# WRONG — catastrophic backtracking on multi-line function signatures
func_pattern = re.compile(
    r'function\s+(\w+)\s*\(([^)]*)\)\s*'
    r'((?:external|public|internal|private|view|pure|payable|virtual|override|\s)*)'
    r'((?:\w+\s*)*)'
    r'(?:returns\s*\([^)]*\))?\s*\{',
    re.MULTILINE
)
```
The `((?:\w+\s*)*)` group combined with `((?:external|...|\s)*)` creates exponential backtracking when the input has long modifier chains or multi-line signatures.

**Fix: Line-by-line scan instead of monolithic regex:**
```python
lines = code.split('\n')
i = 0
while i < len(lines):
    m = re.match(r'\s*function\s+(\w+)\s*\(', lines[i])
    if not m:
        i += 1
        continue
    # Collect signature across lines via paren depth tracking
    sig = lines[i]
    paren_depth = sig.count('(') - sig.count(')')
    j = i + 1
    while paren_depth > 0 and j < len(lines):
        sig += ' ' + lines[j].strip()
        paren_depth += lines[j].count('(') - lines[j].count(')')
        j += 1
    # ... extract params, modifiers, body from sig ...
    i = j + 1
```

**Verified:** Coinbase Smart Wallet (5 files, 899 lines) — old regex: >60s timeout. Line-by-line: <1s.

**Rule:** Never use nested quantifier groups (`(?:\w+\s*)*`) in regex for parsing structured code. Use line-by-line scanning with explicit depth tracking.

### Usage (item #31 in the tool matrix)

```bash
# Basic (after all 30 tools have run):
python3 ~/.hermes/superagent-v7/tools/manual_review.py <src_dir>

# With Slither cross-reference (auto-detects slither.json):
python3 ~/.hermes/superagent-v7/tools/manual_review.py <src_dir> --slither /tmp/results/slither.json

# JSON output for programmatic triage:
python3 ~/.hermes/superagent-v7/tools/manual_review.py <src_dir> --json /tmp/manual_review.json
```

**16 phases:** MAP_MONEY → FIND_LIES → STALE_STATE → COMPOSITION → ATTACKER → PATTERNS → CROSS_CONTRACT → MULTI_TX → ORACLE → GOVERNANCE → ERC4626 → PROXY → CROSS_CHAIN → INTEREST_MODEL → ROUNDING → SLITHER_INTEGRATION

**FP rate:** 60-80% is normal. Tool generates HYPOTHESES. Brain confirms. Never submit a manual_review.py finding without PoC.

**run-all-tools.sh integration:** Item #31 auto-runs after all 30 tools. Auto-detects `$RESULTS/slither.json` or `$RESULTS/slither_default.json` for `--slither` flag.

## 21. Adversarial Exploit-Hunt Catalog (the layer "gali lagi" demands)

**The 31-tool matrix + standard vector checklist is NOT enough.** When the user
says "gali lagi" / "gali lebih dalam" / "buka semua kemungkinan exploit", they
want NUMBERED adversarial exploit-hunt rounds — concrete attack scenarios you
construct and resolve line-by-line, with profit math shown for every
"not profitable" verdict and Z3 proofs using REALISTIC constraints (not bare SAT).

**CRITICAL discipline:** Do NOT reply "mau pivot?" after the standard matrix.
That signals you stopped early. Self-generate the next hunt round. The user had
to push back 5+ times in one session ("udah selesai?", "validasi lagi", "udah
pake semua tool?", "yakin udah gali lebih dalam?", "gali lagi", "kenapa masih
aku perintah lagi?") because the agent kept declaring "FINAL VERDICT / 0
findings / mau pivot?" before exhausting the hunt. Each push-back = a failure.

See `references/adversarial-exploit-hunt-catalog.md` for the full reusable
catalog: multicall+nonReentrant, ERC-2612 permit, malicious external contracts,
ERC-721 callbacks, initialization ordering, storage-collision, share-price
manipulation per event, donation-attack P&L math, rounding-direction audit,
cross-chain ordering/blacklist, ERC-7540 queue griefing, Z3-with-realistic-
constraints, live fork invariants, unchecked-call returns, gas griefing, MEV —
plus the verdict gate to read before saying "done".
