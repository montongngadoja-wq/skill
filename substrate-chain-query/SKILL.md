---
name: substrate-chain-query
description: Query Substrate chain storage for audits.
---

# Substrate Chain Query (audit)

## Setup
```bash
uv venv .venv
uv pip install --python .venv/Scripts/python.exe substrate-interface
```

## Connect & query (WINDOWS venv path)
```python
from substrateinterface import SubstrateInterface
sub = SubstrateInterface(url="wss://rpc.dbcwallet.io", ss58_format=42, type_registry_preset="polkadot")
sub.init_runtime()
v = sub.query("PalletName", "StorageItem", params=[key])   # map dengan key
m = list(sub.query_map("PalletName", "StorageItem"))        # semua entries
# kunci: int(str(k)) untuk U32/U64/U128
head = sub.get_chain_head(); blk = sub.get_block_number(head)
```

## Pitfalls (penting!)
1. **Python lib `xxhash` SALAH untuk seed != 0** (XXH64 "abc" seed1: bea9ca81 padahal spec f4478eb9). Jangan hitung twox128 manual dengan lib itu — `substrate-interface` handle hashing otomatis. Implementasi murni Python xxh64 yang benar: urutan tail = `rotl(h ^ (byte*PRIME5), 11) * PRIME1` (XOR dulu, baru rotl).
2. Metadata punya magic "meta" (4B) + version u8 (14) sebelum payload; jangan parse manual kalau substrate-interface bisa.
3. `sub.query(pallet, item)` untuk key yang TIDAK ADA return objek dengan field None (BUKAN None) — cek `v['field']` bisa TypeError; guard try/except.
4. `query_map` pakai get_keys prefix — lebih andal daripada query dengan hasher manual.
5. Pallet bisa terdaftar di runtime tapi storage KOSONG (belum aktif): cek `NextRentId`/`StorageVersion`/`LiveMachines` sebelum klaim "bug aktif di produksi".
6. Block number berubah antar query (multi-node head) — capture block di tiap script.

## Verifikasi produksi (pola)
- Order yang tampak "stuck" bisa settle TELAT via jalur lain (misal confirm-expired di start+150 block). Cek SEMUA jalur remove sebelum klaim fund freeze.
- Reserved balance: `sub.query("System","Account",[addr])['data']['reserved']` — cocokkan dengan stake order untuk identifikasi sumber.

## DBC MainChain (2026-09)
- RPC publik: wss://rpc.dbcwallet.io (DBC Mainnet)
- Pallet aktif rental: RentMachine (NextRentId ~316K). TerminatingRental (pallet 113) TERDAFTAR tapi BELUM AKTIF (NextRentId=0).
- 1 block = 6 detik; HALF_HOUR=300 block (pallets/support/src/primitives.rs).
- Repo: Temp/dbc-mainchain (git clone DBC).
