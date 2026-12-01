# Cross-EVM Chain Protocol Scanning for Bug Bounties

## Overview

Protocols with active bug bounties are distributed across EVM chains. Limiting to one chain (e.g., Base) misses most targets. This workflow scans **all EVM chains** to find vulnerable protocols.

## Target Profile

### Ideal candidate
- TVL: **$1M - $50M** (not too mature, not too small)
- Category: DEX, Lending, Yield, Derivatives, CDP, Stablecoin
- Source code: **open source** (GitHub verified)
- Bug bounty: exists (Immunefi, own program, or no program = direct report)
- Age: **< 6 months** (first-week = best window)

### Protocol types that DON'T have exploitable oracles
| Type | Oracle mechanism | Vulnerable? |
|------|-----------------|-------------|
| Auto-compounder (yearn fork) | Inherits underlying pool pricing | No — no oracle of own |
| Bonding-curve (metronome) | Price from supply/reserve formula | No — math-based, not feed |
| TWAP-based DEX (Uniswap V3) | Time-weighted avg over N periods | Hard — needs multi-block attack |
| Chainlink-based lending (Aave) | Decentralized oracle network | No — proven secure |

### Protocol types that MIGHT be vulnerable
| Type | Risk |
|------|------|
| Pool that uses **spot price** (slot0) directly | High — flash loan = instant manipulation |
| New fork with custom modifications | High — fork differences often introduce bugs |
| Single-token governance with low quorum | Medium — flash loan governance (rare since 2022) |

## Scanning Script

```python
import urllib.request, json

EVM_CHAINS = ['Ethereum', 'Arbitrum', 'Optimism', 'Polygon', 'BSC', 
              'Avalanche', 'Linea', 'Blast', 'Mantle', 'Scroll', 'Mode']
TARGET_CATS = ['Dexs', 'Lending', 'Yield', 'Yield Aggregator', 
               'Derivatives', 'CDP', 'Stablecoin']

req = urllib.request.Request('https://api.llama.fi/protocols', 
    headers={'User-Agent':'Mozilla/5.0'})
data = json.loads(urllib.request.urlopen(req, timeout=30).read())

found = []
for p in data:
    cat = p.get('category', '')
    if cat not in TARGET_CATS:
        continue
    
    chain_tvls = p.get('chainTvls', {})
    if not isinstance(chain_tvls, dict):
        continue
    
    total_tvl = 0
    active_chains = []
    for evm in EVM_CHAINS:
        tvl = chain_tvls.get(evm, 0)
        if isinstance(tvl, (int, float)) and tvl > 0:
            total_tvl += tvl
            active_chains.append(evm)
    
    # Filter: $500k - $50M
    if 500_000 < total_tvl < 50_000_000 and active_chains:
        found.append((p['name'], total_tvl, cat, active_chains[0]))

found.sort(key=lambda x: x[1], reverse=True)
for n, t, c, ch in found[:40]:
    print(f"{n:<25} ${t:<9,.0f} {c:<20} {ch}")
```

## Fork Comparison Technique

When a protocol is a known fork (e.g., Solidly forks like Aerodrome/Velodrome):

```bash
# Clone both
git clone --depth 1 https://github.com/velodrome-finance/contracts.git velodrome
git clone --depth 1 https://github.com/aerodrome-finance/contracts.git aerodrome

# Compare key files
diff -r velodrome/contracts aerodrome/contracts | head -100

# Differences often hide bugs:
# - Changed fee calculation
# - Modified sync()/skim() behavior  
# - Removed MINIMUM_LIQUIDITY
# - Different oracle implementation
```

## Source Code Discovery

When DefiLlama has no GitHub:
```bash
# Check website for GitHub link
curl -sL "https://<protocol>.com" | grep -oiP 'github[^"'"'"'\s<>]*'

# Check docs
curl -sL "https://docs.<protocol>.com" | grep -oiP 'https?://github[^"'"'"'\s<>]+'

# Search GitHub API
curl -s "https://api.github.com/search/repositories?q=<protocol>+contract"
```

## When to Skip a Target

- No source code found (private repo) → skip
- All contracts = 0 bytes on expected chains → skip (dead/different chain)
- Protocol is auto-compounder / bonding-curve → skip (no oracle to manipulate)
- Protocol has 50+ audits → skip (too mature, low probability)
- No bug bounty program → skip (unless you want to report directly)
