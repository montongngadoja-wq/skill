# Stablecoin Yield Vault — Audit Pattern Reference

Extracted from USDai Cantina bounty audit (Aug 2026). $100K bounty, 27 contracts, 3 repos, 14K lines.

## Architecture Pattern

```
Stablecoin (ERC20 upgradeable, PYUSD-backed)
├── StakedVault (ERC4626-like, yield-bearing)
│   ├── BasePositionManager (yield from base token)
│   ├── LoanRouterPositionManager (yield from loans)
│   └── RedemptionLogic (queue-based withdrawal)
├── LoanRouter (ERC721 positions, EIP-712 signatures)
│   ├── DepositTimelock (time-locked deposits)
│   ├── InterestRateModels (Amortized + Simple)
│   └── BundleCollateralWrapper (NFT bundling)
├── Omnichain (LayerZero OFT)
│   ├── OAdapter (mint/burn bridge)
│   ├── OUSDaiUtility (compose actions)
│   └── QueuedDepositor (batched deposits)
└── Governance (Chip token, Governor, TimelockController)
```

## Key Invariants to Check

1. **Share price**: depositSharePrice (optimistic) >= redemptionSharePrice (conservative)
2. **Solvency**: totalAssets == nav (no hidden losses)
3. **Anti-inflation**: LOCKED_SHARES minted to 0xdead on first deposit
4. **Internal accounting**: Uses _depositBalance() not balanceOf() → donation-resistant
5. **Redemption queue**: pending + balance <= deposits.balance (enforced by serviceRedemptions check)
6. **Tranche distribution**: sum of tranche payments == total payment (dust to tranche[0])
7. **Last interval**: always pays full remaining balance (no residual dust)

## Common False Positives in This Pattern

| Tool Finding | Why FP |
|---|---|
| divide-before-multiply in interest models | Intentional: mulDiv handles precision, last interval covers dust |
| uninitialized-local (Slither) | Solidity initializes to 0, loop accumulates — correct pattern |
| arbitrary-send (Slither) | SafeERC20 + role-gated, not permissionless |
| PUSH0 opcode (Aderyn) | Deployed on chains supporting Shanghai+ |

## Attack Vectors Specific to This Pattern

1. **_accrue underflow**: `accrued + new_rate*dt - old_rate*dt_since_last` can underflow if loan not repaid for long time while others update timestamp. Mitigated by try/catch on hooks.
2. **Interest model overflow**: `balance * rate * interval` overflows at extreme rates (>1e16 per-second ≈ 31M% annual). Not exploitable — both parties must agree to terms.
3. **Oracle staleness**: No `updatedAt` check on Chainlink feeds. Usually out-of-scope per bounty rules.
4. **Redemption timing**: Conservative price protects remaining depositors. Front-running the service tx doesn't help attacker.
5. **QueuedDepositor rounding**: mulDiv rounds down → dust stays in contract. Not exploitable (attacker loses more than gains).

## Prior Audit Patterns (What Was Found Before)

- **Quantstamp**: Blacklisted accounts could delegate votes (Chip.sol) → Fixed by overriding _delegate()
- **KTL**: Mint/burn bridging pattern caused artificially low quorum → Fixed with lock/unlock

## Deployment Notes

- Arbitrum One mainnet
- sUSDai: 0x0B2b2B2076d95dda7817e785989fE353fe955ef9
- Version deployed may differ from bounty commit (upgradeable)
- Public RPC: https://arbitrum-one-rpc.publicnode.com (rate limited, 403 on getLogs)
