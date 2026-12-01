---
name: substrate-pallet-audit
description: >-
  Substrate / Polkadot FRAME pallet + runtime security audit playbook. Use when
  auditing a Substrate-based chain (Polkadot/ink! or a custom L1 fork) for
  fund-loss and consensus bugs — scheduled/reversible transfers, holds vs
  reserves, signed-origin checks, scheduler task lifecycle, fee rounding vs
  on-chain mint, ZK private-transfer (wormhole) circuits, PoW consensus. This is
  the SUBSTRATE counterpart to solana-anchor-program-audit (Solana/Anchor) and
  smart-contract-vulnerabilities (EVM/Solidity) — those do NOT cover FRAME
  storage/origin/pallet models. Also covers bug-bounty triage of a pre-hardened
  target (in-code "audit finding" comments as attack map) and honest ROI.
---

# SKILL: Substrate / FRAME Pallet Audit

> **AI LOAD INSTRUCTION**: The EVM playbooks (`smart-contract-vulnerabilities`,
> `defi-attack-patterns`) and the Solana playbook (`solana-anchor-program-audit`)
> do NOT map to Substrate. Substrate bugs live in the **FRAME model**: pallet
> extrinsics, `OriginFor`/`ensure_signed` checks, storage maps and their
> invariants, holds vs reserves, and the scheduler's task lifecycle. Load THIS
> skill for any Substrate/Polkadot/ink!-adjacent runtime audit or bounty.

## 0. RELATED ROUTING

- `hack` — P0 router for offensive-sec category selection.
- `smart-contract-vulnerabilities` — EVM/Solidity only. Do not apply to Substrate.
- `solana-anchor-program-audit` — Solana account-model bugs. Do not apply to Substrate.
- `lattice-crypto-attacks` — for post-quantum signature (Dilithium/ML-DSA) audit inside the runtime/crypto libs.
- `crypto-bounty-hunting` — for the surrounding "find & vet a bounty" workflow (this skill is for *executing* the audit).
- See `references/quantus-wormhole-leads.md` for a worked ZK private-transfer target and concrete leads.
- See `references/no-sudo-scout-install.md` for the tooling install path when apt/sudo is unavailable.

## 1. FIRST MOVES (recon before reading a single extrinsic)

1. Clone the repo(s). An Immunefi/audit-comp target is usually a **workspace of several repos** (chain node, crypto libs, zk-circuits). Map them: `find . -name Cargo.toml` and count `.rs` per repo.
2. **Identify the CUSTOM code.** A Substrate chain is mostly upstream (`frame/`, `client/`, `primitives/`). The money bugs are in the bespoke pallets. `ls pallets/` and diff against the standard set (balances, treasury, staking, session, aura, babe, grandpa, utility, multisig, proxy, preimage, sudo, timestamp, transaction-payment, vesting, democracy, collective, membership, treasury, bounties, tips...). Whatever is LEFT is your target.
3. **Read the custom pallet docs FIRST.** A well-documented target ships `docs/*.md` (e.g. `wormhole-zk.md`, `zk-trie-architecture.md`) that spell out invariants, data flow, and often the exact spot to look. These are an attack map — each stated invariant is a hypothesis to falsify.
4. Enumerate the dispatch surface of each custom pallet: `grep -nE "pub fn " pallets/<name>/src/lib.rs`.
5. Check for pre-hardening: grep the codebase for `audit finding`. In-code comments that reference prior fixes tell you (a) the code is NOT low-hanging fruit, and (b) which bug classes were already found — verify each fix is live on every path, not just the one patched.

## 2. SUBSTRATE FUND-LOSS / CONSENSUS BUG CLASSES

### 2.1 Origin / signed-account confusion
- Extrinsics must `ensure_signed(origin)` AND bind the actor to the stored authority. A dispatch that acts on `account` but only checks that *someone* signed (not the *right* someone) is a steal.
- Watch for **pallet-account origins**: scheduler-dispatched calls run with `RawOrigin::Signed(pallet_account)`. Enforce `who == Self::account_id()` (an `InvalidSchedulerOrigin`-style check) or any user can directly invoke the "auto" extrinsic.

### 2.2 Scheduler task lifecycle (reversible/delayed transfers)
- `schedule_named` + `cancel_named` pairs must be kept in sync with on-chain state. A cancel that removes storage but leaves the scheduled task armed re-executes the transfer later.
- Release/burn ordering matters: **release held funds BEFORE mutating metadata** so a failed release leaves the pending transfer intact and retryable. Propagating an error after funds released but metadata not removed = funds frozen or double-move.
- Best-effort vs hard-fail: a `cancel` that fails to cancel the scheduler task MUST NOT propagate (it would roll back the whole extrinsic and re-arm the transfer). Mirror this reasoning when auditing any cancel path.

### 2.3 Holds vs reserves (held funds release)
- `pallet_balances::hold(HoldReason, who, amount)` then later `release(...)` / `burn_held(...)` / `transfer_on_hold(...)` must be balanced: released + burned + transferred == held, else funds leak or freeze.
- Fee-on-cancel (volume fee) computed as `Permill * amount` **floors to zero for small amounts**. If the fee is meant as an anti-spam/anti-DoS lever, flag whether a zero-fee path is exploitable.
- `Precision::Exact` on release/burn: a mismatch between held amount and release amount reverts — check the paths agree on the amount.

### 2.4 Nullifier marked before mint success (private-transfer / ZK exit)
- If the chain marks a nullifier as spent (`UsedNullifiers::insert`) BEFORE attempting the mint, and the mint can fail (e.g. exit amount below existential deposit), the input is permanently locked: nullifier consumed, value never minted, user cannot retry.
- This is a **griefing / fund-lock** (not a double-mint) — severity Low/Medium depending on whether the exit amount is attacker-controllable.

### 2.5 Fee rounding: circuit floor vs chain ceil
- ZK circuits typically enforce an integer floor relation: `(out1+out2) * 10000 <= input * (10000 - fee_bps)`.
- The on-chain settlement may use a DIFFERENT rounding (`div_ceil`, quantized `SCALE_DOWN_FACTOR`). The gap between floor (circuit) and ceil (chain) is a candidate over-mint / under-burn. Compute the max per-leaf over-mint concretely before claiming it's exploitable.

### 2.6 Dummy-leaf / padding sentinel mismatch (ZK batch)
- A leaf circuit and its batch wrapper must agree on the "dummy" predicate. Common mismatch: leaf uses `block_hash==0 AND outputs==0`, wrapper uses `block_hash==0` only. Verify the on-chain verifier independently rejects the edge (`block_hash == default` → reject), which neutralizes the gap — otherwise a forged "real" leaf with zero block hash mints.

### 2.7 PoW consensus (custom QPoW)
- Difficulty manipulation, block-reorg forgiveness, and whether the block author reward (mined fee) can be self-minted or gamed by header crafting. Check `extract_author_from_digest` and the pre-runtime digest path.

## 3. TRUST-BOUNDARY CLASSIFICATION (mandatory)

Label every finding:
- **Unconditional on-chain flaw** — provable from tracked source alone (storage/origin/fee logic). Highest value.
- **Contingent on circuit soundness** — depends on the ZK circuit enforcing value conservation. If the circuit source IS in the repo, you can reason about it; if only verifier bytes are embedded (circuits out of repo), solvency findings cannot be cleared from source — say so.

## 4. BUG-BOUNTY ROI JUDGMENT (do not fabricate findings)

- A target whose code is full of in-code "audit finding" fix comments is **pre-hardened** — budget accordingly. The remaining bugs are circuit-level depth, not low-hanging fruit.
- Lead with what you *proved* in code (file:line), label what you couldn't. Never invent a finding to look productive; the operator hates unverified claims.

## 5. TOOLS & COMMANDS

| Task | Command |
|---|---|
| Map workspace | `find . -name Cargo.toml \| head -20` ; `find <repo> -name '*.rs' \| wc -l` |
| List pallets | `ls pallets/` |
| Enumerate extrinsics | `grep -nE "pub fn " pallets/<name>/src/lib.rs` |
| Find pre-hardening | `grep -rn "audit finding" <repo>/` |
| Find value movement | `grep -rn "hold\|release\|burn_held\|transfer_on_hold\|increase_balance\|set_total_issuance" pallets/<name>/src/` |
| Static scan (Substrate/ink!) | `cargo scout-audit` (install: see `references/no-sudo-scout-install.md`) |

## 6. DECISION TREE

```
Auditing a Substrate/FRAME chain?
├── Map repos → identify CUSTOM pallets (diff vs standard set)
├── Read custom pallet docs → build attack map from stated invariants
├── grep "audit finding" → pre-hardened? verify fixes are live on every path
├── For EACH value-moving extrinsic:
│   ├── ensure_signed + actor==stored-authority? (2.1)
│   ├── pallet-account origin enforced? (2.1)
│   ├── scheduler task + storage kept in sync on cancel? (2.2)
│   ├── holds balanced (release+burn+transfer==held)? (2.3)
│   ├── nullifier marked AFTER mint success? (2.4)
│   ├── circuit floor vs chain ceil fee rounding gap? (2.5)
│   ├── dummy sentinel consistent leaf vs wrapper? (2.6)
│   └── PoW author reward gameable? (2.7)
├── Classify each candidate: unconditional vs circuit-contingent (Section 3)
├── Circuits out of repo? → solvency findings cannot be cleared here
└── ROI honest call (Section 4) → depth vs pre-hardened, report proved file:line leads
```
