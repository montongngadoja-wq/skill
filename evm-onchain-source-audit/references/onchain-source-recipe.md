# Resep: dump source on-chain + invariant live (contoh PrismPerp, chain 46630)

## 1. Dump seluruh source (Blockscout)
```bash
B=https://explorer.testnet.chain.robinhood.com
curl -s "$B/api/v2/smart-contracts/<addr>" -o c1.json                 # metadata + compiler_settings
curl -s "$B/api?module=contract&action=getsourcecode&address=<addr>" -o c2.json
```
`result[0].SourceCode` = file utama; `result[0].AdditionalSources[]` = **semua file lain** (`src/*.sol`).
Skrip dump: tulis tiap `Filename`/`SourceCode` ke `contracts/<path>`. Hasil nyata: 8 file / 2.9k baris
(Settlement 825, manager 324, oracle 553, vault 399, types 208, skew 159, registry 147, liquidation 84).
`compiler_settings` memberi solc (0.8.28), optimizer (400 runs), `evmVersion` (prague), remappings.
Cek dependensi eksternal: `grep -rh "^import" . --include=*.sol` — kalau semua relatif (`./X.sol`) berarti
proyek Foundry bisa langsung dibangun tanpa `forge install` apa pun.

Alamat kontrak lain (vault/oracle/manager/registry): dari snapshot/venue JSON milik proyek (mis.
`/api/snapshot` → blok `venue`) — lalu dump dengan skrip yang sama.

## 2. Provenance: deployed == diverifikasi
```bash
diff contracts/vaultlive/PrismPerpVault.sol contracts/src/PrismPerpVault.sol   # identik => bukti
```
Kalau beda → itu temuan sendiri (kode yang jalan ≠ kode yang diaudit).

## 3. Cloudflare di explorer → RPC + cast
```bash
cast call <addr> "getter()(type)" --rpc-url <RPC>
cast code <addr> --rpc-url <RPC>
cast receipt <txhash> --rpc-url <RPC>
cast storage <proxy> 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url <RPC>
```
Uji kandidat RPC cepat (jangan bypass captcha):
```bash
curl -s -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' https://rpc.testnet.chain.robinhood.com
# -> {"result":"0xb626"} = 46630
```

## 4. Loop invariant akuntansi live (pola yang terbukti)
```python
def call(addr, sig, *args):           # cast call -> list nilai (ambil token pertama tiap baris)
    out = subprocess.run(["cast","call",addr,sig,*map(str,args),"--rpc-url",RPC],
                         capture_output=True, text=True).stdout.strip().splitlines()
    return [l.split()[0] for l in out]

n = int(call(S, "nextPositionId()(uint256)")[0])
for i in range(1, n):
    r = call(S, "positions(uint256)(address,uint8,bool,bool,uint64,address,uint256,uint256,int256,uint256,int256,int256)", i)
    trader, market, isLong, open_, openedAt, coll, size, margin, entry, escrow, bio, cio = r
    if open_ == "true":
        tot_escrow += int(escrow); oi[(trader.lower(), market)] = oi.get(...) + int(size); ...
```
Yang dibandingkan (semua MATCH di PrismPerp = tidak ada temuan):
Σ escrow == `totalEscrowed(USDG)`; Σ size per market/sisi == `skew.oiLong/oiShort`; Σ size per
(trader, market) == `accountOi`; `isSolvent=true`; `isBacked=true`; `USDG.balanceOf(vault)` vs
`totalDeposits+insurance+feesPending` (selisih wajar = dust `scale` 1e12 → catat sebagai dust milik vault).

## 5. Config live yang diperiksa
`quorum` (PrismPerp live = 3 ✓ sesuai klaim docs "median of 3"), `maxAge` (default kode 120s, **live 600s** —
konfigurasi owner, masih dalam kalimat dokumentasi), `maxSpreadStep` (5 bps), `mark` (fresh, tidak dampened),
`openingPaused=false`, `liquidationBounty=5%`, manager == alamat resmi ✓.

## 6. Checklist hipotesis yang semuanya DITUTUP di PrismPerp (jangan ulangi tanpa bukti baru)
`settleFromBatch` tanpa `onlyRelayer` (aman: guard `NotSelf`); simetri OI/`accountOi` di semua jalur close;
nonce/`used[digest]`/typehash lengkap; jalur quorum memakai `_settleMark`/`_settleSpread` (step-cap diwarisi,
anchor per blok); `reducePosition` = `onlyManager`; `closePosition` cek pemilik; `_level` revert saat `!fresh`;
`openingPaused` hanya di `_open`; id posisi `nextPositionId++`; `dampened` hanya untuk UI.
