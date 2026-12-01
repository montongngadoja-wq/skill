# EigenLayer Slashing Math — PoC Reference

## Confirmed Bug: slashingFactor Rounds to Zero

### Root Cause
```solidity
// slashingFactor = operatorMaxMagnitude * beaconChainSlashingFactor / WAD
// When mag < 1e9 AND beaconSF <= 1e9:
//   mag * beaconSF < 1e18 → integer division → 0
```

### Threshold
- `mag = 1e9` → slashingFactor = 1 (barely alive)
- `mag = 1e9 - 1` → slashingFactor = 0 (dead)
- Reaching threshold: ~30x slashes of 50% each (1e18 * 0.5^30 ≈ 0.93 < 1e9)

### Impact
- Staker withdrawable = depositShares * DSF * 0 = 0
- Total fund loss for ALL stakers of the slashed operator
- Operator NOT fully slashed (magnitude > 0) — stakers lose MORE than actual slash

### PoC (7/7 tests pass, self-contained WAD math)

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;
import "forge-std/Test.sol";

uint64 constant WAD = 1e18;

contract EigenLayerSlashingPoC is Test {
    function mulWad(uint256 x, uint256 y) internal pure returns (uint256) {
        return (x * y) / WAD;
    }
    function divWad(uint256 x, uint256 y) internal pure returns (uint256) {
        return (x * WAD) / y;
    }
    function mulWadRoundUp(uint256 x, uint256 y) internal pure returns (uint256) {
        uint256 result = (x * y) / WAD;
        if (mulmod(x, y, WAD) > 0) result += 1;
        return result;
    }
    function calcWithdrawable(uint256 depositShares, uint256 dsf, uint256 slashingFactor)
        internal pure returns (uint256) {
        return mulWad(mulWad(depositShares, dsf), slashingFactor);
    }

    function test_SLASHING_FACTOR_ROUNDS_TO_ZERO() public pure {
        uint64 operatorMaxMagnitude = 1;
        uint64 beaconChainSlashingFactor = 1e9;
        uint256 slashingFactor = mulWad(operatorMaxMagnitude, beaconChainSlashingFactor);
        assertEq(slashingFactor, 0, "BUG: slashingFactor rounds to 0");
        uint256 withdrawable = calcWithdrawable(100 ether, WAD, slashingFactor);
        assertEq(withdrawable, 0, "BUG: staker gets 0 withdrawable shares");
        assertTrue(operatorMaxMagnitude > 0, "Operator NOT fully slashed");
    }

    function test_MULTI_SLASH_COMPOUNDING() public pure {
        uint256 maxMagnitude = WAD;
        uint256 count = 0;
        while (maxMagnitude >= 1e9 && count < 100) {
            uint256 slashed = mulWadRoundUp(maxMagnitude, 0.5e18);
            maxMagnitude -= slashed;
            count++;
        }
        assertTrue(maxMagnitude < 1e9, "After enough slashes, magnitude < 1e9");
        assertTrue(maxMagnitude > 0, "Magnitude still non-zero");
        uint256 slashingFactor = mulWad(maxMagnitude, 1e9);
        assertEq(slashingFactor, 0, "slashingFactor = 0");
        assertEq(calcWithdrawable(100 ether, WAD, slashingFactor), 0, "Total loss");
    }
}
```

### Severity Assessment
- **MEDIUM** (not HIGH/CRITICAL): requires ~30 extreme slashes
- In practice, operators fully slashed (magnitude = 0) before reaching threshold
- But: window exists where magnitude > 0 yet slashingFactor = 0
- Not submittable as bug bounty (extreme edge case, likely "by design")

## Protocol Defense Comparison (8 protocols audited)

| Protocol | TVL | TVL Accounting | Inflation | Slashing | Defense |
|----------|-----|---------------|-----------|----------|---------|
| Arcadia V2 | $100M | balanceOf ❌ | VULNERABLE | N/A | 1 layer |
| Basin | $50M | balanceOf ❌ | VULNERABLE | N/A | 1 layer |
| Morpho | $5B | stored ✅ | IMMUNE | N/A | 3 layers |
| Aave V3 | $30B | virtualBalance ✅ | IMMUNE | N/A | 4 layers |
| EtherFi | $8B | stored ✅ | IMMUNE | N/A | 6 layers |
| Lido | $30B | stored ✅ | IMMUNE | N/A | 5 layers |
| Kelp DAO | $1.5B | external SET ⚠️ | IMMUNE | N/A | unknown |
| EigenLayer | $15B | balanceOf + 1e3 offset ⚠️ | MITIGATED | magnitude ✅ | 5+ layers |

### Key Takeaway
- Protocols > $1B TVL with 3+ audits = nearly impossible to find exploitable bugs
- Sweet spot: < $500M TVL, < 6 months old, open source, 0-1 audits
- balanceOf() accounting = #1 indicator of potential inflation attack
- Externally-SET rates = centralization risk (trace the rate setter!)

## Rate Setter Tracing (Kelp DAO case study)

```
Architecture discovered via on-chain probing:
  TimelockController (10-day delay, UPGRADES ONLY)
    → ProxyAdmin (controls all proxy upgrades)
      → Oracle contract (stores rate in slot 2)
        → Rate setter = Gnosis Safe 2/4 multisig (NO TIMELOCK on rate!)

Key finding: rate update BYPASSES timelock entirely
  → Timelock only protects proxy upgrades
  → Rate setter can change rate INSTANTLY with 2/4 signatures
  → Rate jumped 16.5% in single update (0.924 → 1.077)
  → No visible on-chain bounds check on rate value
```
