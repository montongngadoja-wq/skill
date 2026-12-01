# Worked target: Quantus Audit Competition (Immunefi, Aug 2026)

Post-quantum L1 on Substrate. Scope = 4 repos (all public, `immunefi-team/audit-comp-quantus-*`):

- `quantus-chain` (~716 .rs) — Substrate node. Custom pallets: `reversible-transfers`, `wormhole`, `zk-tree`, `qpow`, `mining-rewards`.
- `qp-rusty-crystals` (~93 .rs) — Dilithium/ML-DSA signature + HD-wallet.
- `qp-zk-circuits` (~77 .rs) — Plonky2 leaf circuit + private/public batch aggregator.
- `qp-poseidon` (~11 .rs) — Poseidon2 hash.

Pool: $20,000 USDC. Launch→end ≈ 13 days (time-boxed audit comp, not a perpetual bounty).

## Custom pallet attack surface (highest value → lowest)

1. `reversible-transfers` — scheduled transfer with guardian + delay + volume fee. Fund-loss surface: `schedule_transfer`, `cancel`, `execute_transfer`, `recover_funds`, `release_held_funds_with_fee`.
2. `wormhole` — zk private transfer. Mint-on-verify: `verify_private_batch` → `process_exit_bundle` → `increase_balance` per exit + fee burn via `set_total_issuance`.
3. `zk-tree` — 4-ary Poseidon merkle.
4. `qpow` + `mining-rewards` — PoW consensus + block-author fee mint.

## Pre-hardening confirmed

Code is NOT low-hanging. In-code comments reference prior fixes already applied:
- dummy sentinel mask in private_batch grouping (`circuit_logic.rs` ~L300-307)
- nullifier canonical sorting (`circuit_logic.rs` ~L410-423)
- real-nullifier pairwise uniqueness (`circuit_logic.rs` ~L379-408)

Each is an "audit finding" that was already closed → do not re-report; verify fixes are live on all paths.

## Concrete leads (as of 2026-08-13, unconfirmed)

- **LEAD 1 — fee rounding gap.** Circuit (`zk_merkle_proof.rs` L491-499): `(out1+out2)*10000 <= input*(10000-fee_bps)` with `diff` range-checked 48-bit → floor. Chain (`pallets/wormhole/src/lib.rs` `volume_fee_for_exit`, `SCALE_DOWN_FACTOR = 10_000_000_000`): `fee = ceil(minted_exit/SCALE * fee_bps / (10000-fee_bps)) * SCALE`. Gap between circuit-floor and chain-ceil is a candidate over-mint/under-burn — compute max per-leaf before claiming.
- **LEAD 2 — nullifier marked before mint success.** `process_exit_bundle` inserts `UsedNullifiers` (L763-774) BEFORE the mint loop (L818+). If `increase_balance` fails (exit below existential deposit), exit is skipped but nullifier stays consumed → input permanently locked, no retry. Griefing/fund-lock, not double-mint. Confirm ED behavior + amount controllability.
- **LEAD 3 — dummy sentinel mismatch.** Leaf circuit (`circuit.rs` L257-282): `is_dummy = block_hash==0 AND outputs==0`. Wrapper (`circuit_logic.rs` L214): `is_dummy = block_hash==0` only. Neutralized on-chain by `validate_exit_bundle_common` rejecting `block_hash == default(0)`. Document as defense-in-depth gap, low priority.
- **LEAD 4 — volume fee floor to zero.** `release_held_funds_with_fee` L925-931: `fee = VolumeFee * amount` (Permill, floors). Small amounts → zero fee burned on guardian cancel. Note only if fee is an anti-spam lever.
- **LEAD 5 — `recover_funds` sweeps entire free balance** (`transfer_all`, keep_alive=false) to guardian. This is documented "seize-the-account" design, NOT a bug — but high-impact by design if guardian is malicious/compromised.

## Not-yet-covered (worth diving)

- Dilithium/ML-DSA impl in `qp-rusty-crystals`: signature malleability, nonce/randomness reuse, rejection-sampling bias, timing side-channels. Load `lattice-crypto-attacks`.
- `qpow` PoW consensus: difficulty manipulation, reorg forgiveness, block-author reward gamed via header crafting.
