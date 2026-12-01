# Advanced Tool Techniques (Level-Up Session)

Techniques for moving from "tool as validator" to "tool as discoverer."

## 1. Custom Slither Logic Detectors (beyond pattern matching)

Standard Slither detectors find patterns (reentrancy, unchecked calls). Logic detectors find SEMANTIC inconsistencies.

### Architecture

```python
# Package structure for pip-installable Slither plugin:
# custom_detectors/
#   __init__.py          ← contains detector classes
# setup.py               ← entry_points for slither_analyzer.detector

# setup.py entry_points format:
entry_points={
    "slither_analyzer.detector": [
        "FeeCapInconsistency=custom_detectors:FeeCapInconsistency",
        "MissingHealthCheck=custom_detectors:MissingHealthCheck",
        "RoundingDirectionMismatch=custom_detectors:RoundingDirectionMismatch",
    ],
}
```

### Detector Constructor (Slither 1.x API)

```python
# AbstractDetector.__init__ signature:
def __init__(self, compilation_unit: SlitherCompilationUnit, slither: Slither, logger: Logger)

# Running via Python API (CLI may not discover plugins immediately):
from slither import Slither
slither = Slither('src/')
for cu in slither.compilation_units:
    detector = FeeCapInconsistency(cu, slither, logger)
    results = detector._detect()
```

### Three Logic Detectors That Work

1. **FeeCapInconsistency**: Find state vars named cap/limit/max/fee. Find functions that `require` against them. Compare the require expressions — if two functions check the same var with different arithmetic, flag it. (Catches CashbackRewards-style bugs.)

2. **MissingHealthCheck**: Find state vars named debt/borrow/collateral/credit. Find functions that WRITE to them. Check if any call to isHealthy/checkHealth/collateral exists in the function body. Flag if missing.

3. **RoundingDirectionMismatch**: Find mulDivDown/mulDivUp/toSharesDown/toSharesUp calls. For deposit/withdraw pairs, verify deposit rounds DOWN for shares and withdraw rounds UP. Flag mismatches.

### Validation

Test detectors against deliberately vulnerable contracts BEFORE using on real targets:
```solidity
contract FeeBug {
    uint256 public cap = 1000;
    uint256 public distributed;
    uint256 public allocated;
    function allocate(uint256 a) external {
        require(distributed + allocated + a <= cap); // checks both
        allocated += a;
    }
    function distribute(uint256 a) external {
        require(distributed + a <= cap); // BUG: ignores allocated
        distributed += a;
    }
}
```
Expected: FeeCapInconsistency catches 1 finding. Verified: 3/3 detectors catch their target bugs.

## 2. Full Protocol State Machine Echidna Harness

NOT isolated math. Model the ENTIRE protocol with multiple users, all state transitions, and invariants checked after every tx.

### Template

```solidity
contract LendingHarness {
    // Protocol state (mirrors real contract)
    uint256 public totalSupplyAssets;
    uint256 public totalSupplyShares;
    uint256 public totalBorrowAssets;
    uint256 public totalBorrowShares;
    uint256 public protocolTokenBalance;
    
    // Multiple users
    mapping(address => uint256) public supplyShares;
    mapping(address => uint256) public borrowShares;
    mapping(address => uint256) public collateral;
    address[] public users; // 3+ users
    
    // State transitions (mirror real contract logic exactly)
    function supply(uint256 userIdx, uint256 assets) external { ... }
    function withdraw(uint256 userIdx, uint256 assets) external { ... }
    function borrow(uint256 userIdx, uint256 assets) external { ... }
    function repay(uint256 userIdx, uint256 assets) external { ... }
    function liquidate(uint256 liqIdx, uint256 borrowIdx, uint256 amt) external { ... }
    
    // INVARIANTS (checked after EVERY tx sequence)
    function echidna_solvency() public view returns (bool) {
        return totalSupplyAssets >= totalBorrowAssets;
    }
    function echidna_tokenConservation() public view returns (bool) {
        uint256 expected = totalSupplyAssets - totalBorrowAssets;
        uint256 tolerance = 100; // rounding accumulation
        return protocolTokenBalance >= expected - tolerance 
            && protocolTokenBalance <= expected + tolerance;
    }
    function echidna_supplyShareConsistency() public view returns (bool) {
        uint256 sum; for (uint i; i < users.length; i++) sum += supplyShares[users[i]];
        return sum <= totalSupplyShares;
    }
}
```

### Key Insight: Echidna Found a Bug I Wouldn't Have

Echidna fuzzed 100K state transitions and violated `echidna_tokenConservation`. Root cause: `toAssetsUp` in repay path rounds UP, creating 1 wei excess per repay when last borrower exits. Over 100K calls, excess accumulates past tolerance.

This is the SAME rounding artifact documented in Morpho Blue ("assets may be greater than totalBorrowAssets by 1"). The tool FOUND it; I just analyzed severity (INFORMATIONAL — dust, protocol absorbs).

**This is the level-up: tool as DISCOVERER, not confirmer.**

### Tolerance Tuning

- Start with tolerance = 0 (strictest)
- If invariant fails, analyze root cause BEFORE increasing tolerance
- If root cause is known rounding (1 wei per op), set tolerance = max_operations
- Document: "Tolerance N accounts for N wei rounding accumulation over N operations"

## 3. Multi-Contract Halmos (cross-boundary properties)

Model two interacting contracts. Prove properties that span the boundary.

```solidity
contract MiniPool { /* lending pool */ }
contract MiniVault {
    MiniPool public immutable pool;
    function deposit(uint256 assets, address receiver) external {
        pool.supply(assets); // cross-contract call
        // ...
    }
}

// Halmos test:
contract MultiContractProps {
    MiniPool pool;
    MiniVault vault;
    constructor() {
        pool = new MiniPool();
        vault = new MiniVault(address(pool));
    }
    function check_vaultBacked(uint64 amt) public {
        // Property spanning both contracts
    }
}
```

**Pitfall:** Multi-contract Halmos creates more paths → solver timeout. Use Z3 Int cross-check for timed-out properties.

## 4. Bytecode-Level Vulnerability Scanner

Proper EVM disassembler that detects vulnerabilities from raw bytecode (no source needed):

### Detection Patterns

| Pattern | Severity | Detection |
|---------|----------|-----------|
| CALL → SSTORE without ISZERO | MEDIUM | CALL/DELEGATECALL followed by SSTORE within 20 instructions, no ISZERO/JUMPI between |
| SELFBALANCE in arithmetic | LOW | SELFBALANCE/BALANCE followed by SUB/ADD/MUL/DIV within 10 instructions |
| ORIGIN → EQ | HIGH | ORIGIN followed by EQ within 10 instructions (tx.origin auth) |
| SELFDESTRUCT after JUMPDEST | CRITICAL | SELFDESTRUCT preceded by JUMPDEST within 5 instructions (reachable) |
| CALLDATALOAD → DELEGATECALL | CRITICAL | DELEGATECALL with address derived from CALLDATALOAD within 15 instructions (user-controlled proxy) |

### CRITICAL: CBOR Metadata False Positives

Deployed bytecode ends with CBOR metadata (IPFS hash). The metadata contains `0x6970667358221220...` which includes bytes like 0xff, 0xf4, 0xf5. These are DATA, not opcodes.

**Fix:** Proper disassembly MUST skip PUSH data bytes. Raw byte counting produces false positives:
- VaultV2 deployed: raw scan shows SELFDESTRUCT=2. Proper disasm: SELFDESTRUCT=0 (both in CBOR metadata at positions 4452 and 4530, inside IPFS hash `6970667358221220de25ff8dd5708a...`).

## 5. Automated Bug Discovery Pipeline (7 phases)

Combines all tools into a single pipeline that GENERATES hypotheses:

```
Phase 1: RECON     — identify scope, count lines, classify contracts
Phase 2: STATIC    — custom logic detectors (fee inconsistency, missing checks, rounding)
Phase 3: HARNESS   — auto-generate Echidna invariants from accounting variable pairs
Phase 4: Z3        — auto-generate properties from mulDiv pairs and require bounds
Phase 5: ECONOMIC  — enumerate attack vectors from code patterns (flash loan, oracle, donation, etc.)
Phase 6: TRIAGE    — deduplicate, rank by severity, filter known FPs
Phase 7: REPORT    — generate findings with next steps
```

### Recon Classification Pitfall

**Bug found:** `'interface' in content[:200]` matches import paths like `import "./interfaces/IFoo.sol"`, causing real contracts (StakingContract, Dispatchers) to be classified as interfaces and skipped.

**Fix:** Use regex for actual interface declarations:
```python
'is_interface': re.search(r'^\s*(abstract\s+)?interface\s+', content, re.MULTILINE) is not None
'is_library': re.search(r'^\s*library\s+', content, re.MULTILINE) is not None
```

### Auto-Generated Invariants

From accounting variable pairs:
- `totalSupply*Assets` + `totalBorrow*Assets` → solvency invariant
- `total*Shares` → share consistency (sum of user shares <= total)
- `*cap*` / `*limit*` → bound enforcement

### Auto-Generated Z3 Properties

From code patterns:
- `mulDivDown` + `mulDivUp` in same file → ordering property
- `require(x <= bound)` → bounded property
- `toSharesDown` / `toAssetsDown` → roundtrip property

## 6. Morpho-Specific Audit Knowledge

### Protocol Architecture (4 protocols, 12 repos)
- **Morpho Blue**: variable-rate lending (555 lines, heavily audited)
- **Midnight**: fixed-rate lending (1018 lines, pragma 0.8.34, Osaka EVM, NOT deployed yet)
- **Vault V2**: ERC4626 vault with adapters (938 lines)
- **MetaMorpho V1.1**: vault allocating to Blue markets (950 lines)
- **Bundler3**: batch operations with transient storage reentrancy control
- **Bundles**: Midnight/Blue/Vault bundle contracts

### Key Design Patterns
- `consumed[maker][group]` is uint128 but `maxAssets` is uint256 — direct cast truncation possible if maxAssets > type(uint128).max (theoretical, no token has supply > 10^38)
- `firstTotalAssets` is transient — prevents flash loan cap bypass but relative caps are "soft" (documented)
- `try/catch {}` in MetaMorpho supply/withdraw — silent skip on market revert (liveness risk, documented)
- `lostAssets` smoothing — prevents sudden share price drops from bad debt (documented)
- AdaptiveCurveIrm: rateAtTarget stored, adjusted per accrueInterest. Multi-block manipulation requires 2.3 years + capital lock (not profitable)

### Verdict: 0 HIGH | 0 MEDIUM | 0 LOW submittable
38 attack vectors analyzed. 27 tools/skills executed. ~12,000 lines read.
1,559 findings already submitted by other researchers.
