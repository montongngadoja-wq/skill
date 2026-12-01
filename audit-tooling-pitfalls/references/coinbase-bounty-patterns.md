# Coinbase Bounty Audit Patterns (Cantina)

## Bounty Context
- URL: cantina.xyz/bounties/55316f42-3c5e-4746-9bd0-0f18dcbc344b
- Max reward: $5,000,000
- Tier 0: Smart Wallet, SpendPermissionManager, cbBTC, cbETH
- Tier 1: Flywheel, AdConversion, BuilderCodes, RecoverySigner, Commerce
- Previous audits: Cantina x2, Certora, Code4rena
- 1,410 researchers already submitted

## Key Finding: CashbackRewards maxRewardBps Bypass

**File:** flywheel/src/hooks/CashbackRewards.sol, `_validatePaymentReward` (line 292-345)

**Root cause:** Line 325 sets `previouslyRewardedAmount = distributed` for SEND/DISTRIBUTE paths, but line 328-331 adds `allocated` only for ALLOCATE path. This means SEND ignores prior allocations.

**Attack:**
```
allocate(cap) → prev = d(0) + a(0) = 0, total = cap ≤ cap ✅
send(cap)     → prev = d(0) = 0 (ignores a=cap!), total = cap ≤ cap ✅
Total = 2×cap → BYPASS
```

**Z3 proof:** SAT (bypass confirmed), UNSAT with fix (distributed + allocated for all paths)

**Severity:** MEDIUM (requires MANAGER role, Tier 1 max $5,000)

## Contracts Analyzed (30+, ~10,000 lines)

### Tier 0 (all clean)
- CoinbaseSmartWallet.sol (358 lines) — signature validation, owner management
- MultiOwnable.sol (287 lines) — multi-owner with index tracking
- ERC1271.sol (156 lines) — signature validation standard
- CoinbaseSmartWalletFactory.sol (98 lines) — CREATE2 deployment
- SpendPermissionManager.sol (365 lines) — ERC-6492 permit side effects
- ExtendedOptimismMintableToken.sol (425 lines) — EIP-3009 cross-chain
- EIP3009.sol (264 lines) — transferWithAuthorization
- Blacklistable.sol (112 lines) — role-based blacklist

### Tier 1
- Flywheel.sol (692 lines) — campaign management, hook system
- AdConversion.sol (602 lines) — attribution payouts
- CashbackRewards.sol (346 lines) — **BUG HERE**
- BridgeReferralFees.sol (202 lines) — _safePercent rounding (safe)
- SimpleRewards.sol (161 lines) — direct payouts
- CampaignHooks.sol (315 lines) — hook interface
- BuilderCodes.sol (434 lines) — NFT code registry, toTokenId (no collision)
- AuthCaptureEscrow.sol (536 lines) — payment lifecycle
- 7 collector contracts — ERC3009, Permit2, SpendPermission, PreApproval, OperatorRefund, ERC6492, TokenStore
- RecoverySigner + Factory (187 lines)
- MultiChainWithdrawer.sol (151 lines) — CCTP cross-chain
- LinearUnlocker.sol (172 lines) — vesting
- ERC20FundingConduit.sol (134 lines) — permit-based funding

## Attack Vectors Analyzed (50+)
All safe except CashbackRewards. Key patterns checked:
- Signature replay (cross-chain, cross-collector) — all bound by unique nonces
- Reentrancy — all use ReentrancyGuardTransient
- Front-running — atomic operations, no exploitable windows
- ERC6492 multicall3 abuse — calls from neutral contract, no special access
- Fee-on-transfer tokens — escrow balance check rejects
- Donation attacks — no inflation mechanism
- Flash loan — solvency check is minimum (inflating doesn't help)
- toTokenId collision — bytes32 preserves trailing zeros, clz distinguishes

## Aderyn False Positives (9 HIGH, all FP)
- Flywheel: reentrancy → has ReentrancyGuardTransient
- BuilderCodes: arbitrary from → ERC721 auth check, ether lock → no payable
- Commerce: reentrancy → nonReentrant, unsafe cast → bounded, experimental ABI → interface only
- SmartWallet: ether lock → factory, unprotected init → atomic CREATE2, yul return → ERC1271

## Halmos Finding (INFO)
- SmartWallet addOwnerAddress(address(0)) succeeds — no zero check
- Impact: none (address(0) can't sign, onlyOwner required to add)

---

## Coinbase HackerOne Program (hackerone.com/coinbase)

### Smart Contract Scope (as of 2026-08)
- **"Web3 Smart Contracts"** — Type: Other, Critical, Eligible. 5 resolved reports, **0% accepted**.
- **"https://base.org"** — Type: Smart contract, Critical, Eligible. 5 resolved reports, **0% accepted**.
- **cb-mpc** (github.com/coinbase/cb-mpc) — C++ MPC library, 45 reports, 4% accepted. Not Solidity.
- **cb-mpc-go** — Ineligible for bounties.

### Rewards
- Low: $200 avg (66% of submissions)
- Medium: $2,000 avg (26.5%)
- High: $15,000 avg, range $1-$6,000 (4.7%)
- Critical: $100,000 avg, range $6,001-$1,000,000 (2.6%)

### Key Policy
- "extreme category is out of scope"
- "hard to exploit bugs are considered medium, and therefore also out of scope"
- Only CRITICAL with easy exploit path gets paid

### Assessment
0% acceptance on both smart contract assets = extremely hard target. Base = Optimism fork, most audited codebase in DeFi. Not recommended unless you find a genuine CRITICAL with permissionless profit path.

---

## Smart Wallet + SpendPermissionManager Full Audit (2026-08-02)

### Repos
- github.com/coinbase/smart-wallet (988 lines, 5 prior audits)
- github.com/coinbase/smart-wallet-permissions (365 lines)

### Prior Audits
- Cantina April 2024, Cantina December 2023
- Certora February 2024 (formal verification)
- Code4rena March 2024
- Coinbase Protocol Security

### Tool Results (29/30 ran, Certora blocked)
- Slither: 1 HIGH in src (arbitrary-send-eth = FP, wallet sends ETH by design)
- Semgrep: 0 | Aderyn: ran | Mythril: 0 issues (4 contracts, 2 strategies)
- Foundry fuzz 10K: 5/5 PASS | Invariant: 5/5 PASS (128K calls)
- Foundry fork: 6/6 PASS (Base mainnet, factory+impl+entrypoint verified)
- Echidna 50K: 6/6 PASS | Medusa 50K: 35/35 PASS
- Halmos bitwuzla: 6/6 PASS | yices/z3: OOM on 7.8GB VPS
- Z3 SMT: 11/11 proofs SAFE
- Bytecode: no SELFDESTRUCT/CREATE | On-chain: verified on Base

### Verdict: 0 HIGH | 0 MEDIUM | 0 submittable

### Key Vectors Analyzed (50+)
- ERC-4337 validateUserOp, REPLAYABLE_NONCE_KEY enforcement
- executeWithoutChainIdValidation whitelist (5 selectors only)
- ERC-1271 replaySafeHash (EIP-712 domain with chainId + address)
- ERC-6492 counterfactual deployment manipulation
- UUPS upgrade via cross-chain replayable tx (BY DESIGN)
- WebAuthn requireUV=false (passkey design)
- MultiOwnable index growth, remove+re-add, address(0) lock
- SpendPermission period boundary, allowance overflow, revoke irreversibility
- permitAndSpend front-running (requireSender protects)
- EntryPoint payPrefund, nonce key enforcement

### On-Chain Data (Base mainnet)
- Factory: 0x0BA5ED0c6AA8c49038F819E587E2633c4A9F428a (1668 bytes)
- Implementation: 0x000100abaad02f1cfC8Bbe32bD5a564817339E72 (18002 bytes)
- SPM: 0xf85210B21cC50302F477BA56686d2019dC9b67Ad (12610 bytes)
- EntryPoint v0.6: 0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789 (23689 bytes)

### Dep Hell Fixes (for future Coinbase repo audits)
- magic-spend submodule is private → create stub: `mkdir -p lib/magic-spend/src`
- smart-wallet pins `=0.8.23`, OZ needs `^0.8.24` → patch pragma to `^0.8.23`
- Clone deps manually instead of `git submodule update` (avoids private repo blocking all)
- `evm_version = "cancun"` required for mcopy opcode in OZ v5.1+
