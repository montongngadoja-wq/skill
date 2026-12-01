# Multichain Fork Testing Workflow

Proven workflow from Flying Tulip bounty #248 audit (5 chains, 19 fork tests, all passing).

## When to Use
Any bounty/audit that spans multiple chains (OFT tokens, cross-chain bridges, multichain DeFi).

## Step 1: Identify All Chains + RPCs
```bash
# Test RPCs before writing tests
for chain_rpc in \
  "ETH:https://ethereum-rpc.publicnode.com" \
  "BSC:https://bsc-dataseed.binance.org" \
  "AVAX:https://api.avax.network/ext/bc/C/rpc" \
  "BASE:https://mainnet.base.org" \
  "SONIC:https://rpc.soniclabs.com"; do
  CHAIN="${chain_rpc%%:*}"; RPC="${chain_rpc#*:}"
  echo "=== $CHAIN ==="
  curl -sL --max-time 5 -X POST "$RPC" -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' | head -1
done
```

**RPC reliability (Jul 2026):**
- `eth.llamarpc.com` — UNRELIABLE (Cloudflare 521 errors)
- `ethereum-rpc.publicnode.com` — RELIABLE
- `bsc-dataseed.binance.org` — RELIABLE
- `api.avax.network/ext/bc/C/rpc` — RELIABLE
- `mainnet.base.org` — RELIABLE
- `rpc.soniclabs.com` — RELIABLE

## Step 2: State Dump Per Chain
```solidity
function _dumpState(string memory chain) internal {
    // Check code size first (some chains may not have all contracts)
    uint256 codeSize;
    address target = CONTRACT_ADDR;
    assembly { codeSize := extcodesize(target) }
    if (codeSize > 0) {
        // Read state...
    }
}
```

## Step 3: Cross-Chain Invariants
```solidity
function test_cross_chain_supply_consistency() public {
    uint256 ethFork = vm.createFork("https://ethereum-rpc.publicnode.com");
    uint256 bscFork = vm.createFork("https://bsc-dataseed.binance.org");
    // ... create all forks

    vm.selectFork(ethFork);
    uint256 ethSupply = IFT(FT_ADDR).totalSupply();
    // ... repeat per chain

    uint256 total = ethSupply + bscSupply + avaxSupply + baseSupply + sonicSupply;
    assertLe(total, maxSupply, "Total exceeds cap!");
}
```

## Step 4: Identify Active vs Dormant Chains
Key indicators of dormant chains:
- `saleEnabled = false` AND `transferable = false`
- `totalSupply = 0` or very small
- `nextIndex = 0` (no NFTs minted)
- All wrapper `totalSupply = 0`
- PutManager `ftOfferingSupply = 0`

**Focus audit effort on ACTIVE chains** (where user funds exist) but still verify dormant chains for:
- Incorrect access control (could be activated later)
- Missing price bounds on oracles
- Deployment misconfigurations

## Step 5: On-Chain Invariant Tests (per active chain)
```solidity
// Solvency: wrapper valueOfCapital >= totalSupply
// Balance: PutManager FT balance >= ftOfferingSupply - ftAllocated
// Tracking: collateralSupply == wrapper totalSupply (per token)
// Pricing: roundtrip collateral -> FT -> collateral loses <= 1 unit
```

## Pitfalls
- `view` functions can't `emit` in Foundry tests — remove `view` keyword
- Unicode arrows (→) in Solidity strings cause compile errors — use ASCII `->`
- Some RPCs rate-limit fork creation — use `publicnode.com` as fallback
- Same address on different chains may have DIFFERENT implementations (OFT pattern)
- `vm.createFork()` (no select) + `vm.selectFork()` for multi-fork tests
