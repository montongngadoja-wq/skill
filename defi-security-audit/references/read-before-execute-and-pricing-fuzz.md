# Read-Before-Execute + Echidna Pricing Fuzz

## Read-Before-Execute Workflow (User Correction)

**Context:** User explicitly corrected the agent for jumping to code analysis before reading
the bounty page and linked docs. The correction was: "lebih baik dibaca dulu deh link yg aku
kasih baru eksekusi" (better to read the links I gave first, then execute).

**Mandatory sequence for any bounty/audit target:**
1. Read bounty page (scope, severity criteria, payout tiers, known issues list)
2. Read ALL linked docs pages (use Web Archive if behind Cloudflare/Vercel)
3. Read KNOWN_ISSUES.md / previous audit reports
4. Identify ALL chains in scope
5. Map contract addresses to names/roles
6. ONLY THEN: clone source, run tools, write PoCs

**"Use ALL resources" checklist (user demands exhaustive coverage):**
- [ ] Every chain in scope gets a fork test
- [ ] Every deployed contract gets read (not just "interesting" ones)
- [ ] Slither + custom detectors + Semgrep all run
- [ ] Echidna/Foundry fuzz on critical math (pricing, share calculations)
- [ ] Cross-chain invariants verified (supply caps, state consistency)
- [ ] Oracle bounds checked on-chain (minPrice/maxPrice per token per chain)
- [ ] Don't conclude until every tool and every chain exercised

## Echidna Pricing Math Fuzz Pattern

Proven pattern for verifying DeFi pricing/conversion math (from Flying Tulip audit).

### Key Insight: Bound inputs to REALISTIC ranges
Unbounded fuzz finds "counterexamples" that are impossible in production:
- `strike = 1` ($0.00000001) — real prices are 1e6+ (Aave oracle 1e8 scale)
- `ftPerUSD = 4669` — real is 1e9 (10 FT per $1)
- `collateral = 2e54` — exceeds total token supply of any real asset

### Template:
```solidity
contract PricingFuzz is Test {
    function testFuzz_roundtrip_realistic(uint256 collateral, uint256 strike, uint8 decimals, uint64 ftPerUSD) public pure {
        // BOUND TO REALISTIC RANGES
        decimals = uint8(bound(decimals, 6, 18));
        strike = bound(strike, 1e6, 1e13);           // $0.01 to $100,000
        ftPerUSD = uint64(bound(uint256(ftPerUSD), 1e8, 1e11)); // 1 to 1000 FT/$
        collateral = bound(collateral, 1e6, 1e30);   // min 1 unit

        uint256 ft = ftFromCollateral(collateral, strike, decimals, ftPerUSD);
        vm.assume(ft > 0); // skip if rounds to zero

        uint256 back = collateralFromFT(ft, strike, decimals, ftPerUSD);
        assertLe(back, collateral, "Roundtrip gained!");
        assertLe(collateral - back, 1, "Loss > 1 unit!");
    }

    function testFuzz_uint96_bounds(uint256 collateral, ...) public pure {
        // Verify output fits in storage struct
        uint256 ft = ftFromCollateral(...);
        assertLe(ft, type(uint96).max, "Overflows uint96!");
    }
}
```

### Echidna property mode (50K+ runs):
```solidity
contract PricingHandler {
    uint256 public maxRoundtripLoss;
    bool public overflowDetected;

    function roundtrip(uint256 collateral, uint256 strike, uint8 decimals, uint64 ftPerUSD) public {
        // bound inputs...
        uint256 ft = ftFromCollateral(collateral, strike, decimals, ftPerUSD);
        if (ft == 0) return;
        uint256 back = collateralFromFT(ft, strike, decimals, ftPerUSD);
        if (collateral > back && collateral - back > maxRoundtripLoss)
            maxRoundtripLoss = collateral - back;
    }

    function echidna_roundtrip_loss_bounded() public view returns (bool) {
        return maxRoundtripLoss <= 1;
    }
    function echidna_no_overflow() public view returns (bool) {
        return !overflowDetected;
    }
}
```

### Interpreting counterexamples:
1. Check if parameters are REALISTIC (within production bounds)
2. Check if protocol has GUARDS (e.g., `if (ft > type(uint96).max) revert`)
3. Calculate RELATIVE loss (88 units on 2e54 deposit = 4e-53 = negligible)
4. If unrealistic + guarded + negligible → NOT A BUG (document and move on)
