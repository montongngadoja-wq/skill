# Protocol Scanning Workflow

## Step 1: Find Targets

```bash
# Get all protocols from DefiLlama
curl -s "https://api.llama.fi/protocols" | python3 -c "
import json, sys
data = json.load(sys.stdin)
# Filter by chain and TVL range
for p in data:
    chains = p.get('chains', [])
    if 'Base' in chains:
        name = p.get('name','')
        cat = p.get('category','')
        tvl_data = p.get('tvl', [])
        tvl = tvl_data[-1].get('totalLiquidityUSD', 0) if tvl_data else 0
        print(f'{name:<30} ${tvl:<12,.0f} {cat}')
"
```

## Step 2: Check Bug Bounty Program

```bash
# Check Immunefi
curl -sI "https://immunefi.com/bug-bounty/$SLUG/" | head -1

# Check if program is active
curl -s "https://immunefi.com/bug-bounty/$SLUG/" | grep -c "active"
```

## Step 3: Verify Contract Exists On-Chain

```bash
# Check bytecode
cast code $ADDRESS --rpc-url $RPC | wc -c

# Check for proxy
cast storage $ADDRESS 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url $RPC

# Extract function selectors
cast 4byte-bytecode $ADDRESS --rpc-url $RPC
```

## Step 4: Clone & Analyze Source

```bash
git clone --depth 1 $REPO_URL
cd $REPO

# Run Slither
slither . --detect all

# Check for known vulnerable patterns
grep -rn "sync\|skim\|balanceOf(address(this))\|roundUpDiv" contracts/ --include="*.sol"
```

## Step 5: Write PoC

```solidity
function setUp() public {
    vm.createSelectFork("base", $BLOCK);
}

function test_Attack() public {
    // 1. Setup
    // 2. Execute attack
    // 3. Verify profit
}
```

## Step 6: Submit

Only after confirming:
- [ ] Protocol has real TVL (>$100k)
- [ ] Bug is not in audit reports (check PDFs)
- [ ] PoC produces measurable profit
- [ ] Bug bounty program is active
