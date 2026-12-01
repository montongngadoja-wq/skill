---
name: evm-onchain-source-audit
description: "Use when an EVM target's source is only on-chain."
version: 1.0.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [web3, audit, recon, evm, blockscout, foundry, cast, invariants]
---

# Audit EVM tanpa repo publik (source on-chain + invariant LIVE)

## When to Use
- Scope menyebut **alamat kontrak**, bukan repo GitHub (proyek baru / pre-mainnet / testnet venue).
- Perlu membuktikan **kode yang jalan == kode yang diaudit** (proxy, upgrade, tag rilis).
- Sebelum melapor: bandingkan **config live vs klaim docs**, dan uji **invariant akuntansi pada state nyata**.
- Setelah audit statis: mau menguji hipotesis lewat `cast` / fork sebelum menyusun PoC.

## Prosedur
1. **Dump seluruh source dari explorer** (Blockscout):
   `GET /api/v2/smart-contracts/<addr>` (metadata, `compiler_settings`, `implementations`) dan
   `GET /api?module=contract&action=getsourcecode&address=<addr>` (main `SourceCode` +
   `AdditionalSources[]` = SEMUA file lain). Satu kontrak utama biasanya membawa seluruh paket (src/*.sol).
2. **Provenance dulu**: dump source tiap alamat live (vault/oracle/manager), `diff` dengan bundle.
   Beda = temuan sendiri; sama = bukti provenance untuk laporan.
3. **Config live vs docs**: `quorum`, `maxAge`, `reportWindow`, cap per market/akun, flag `paused`,
   `nextPositionId`, daftar relayer/keeper, impl proxy (slot EIP-1967).
   Mismatch klaim docs vs deployment = kelas temuan sendiri.
4. **Invariant akuntansi pada state live** (loop `cast call` atas posisi hidup):
   Σ `p.escrow` == `totalEscrowed(token)`; Σ `p.size` per market/sisi == `skew.oiLong/oiShort`
   == `accountOi(trader, market)`; `isSolvent`/`isBacked`; `balanceOf(vault)` ==
   `totalDeposits + insurance + feesPending`; id posisi tidak dipakai ulang (`nextPositionId++`).
   Mismatch = jalur Critical ("pool reserve for open positions broken") → kejar penyebabnya di kode.
   **Sebelum menyebut "gap", buktikan `totalAssets()` tidak di-override:**
   `grep -rn "function totalAssets" --include=*.sol .` — kalau hit hanya di `@openzeppelin/…ERC4626Upgradeable.sol`,
   kontrak memakai `asset().balanceOf(address(this))`. Selisih `totalAssets` vs Σ `totalAssets()` strategi lalu
   = **modal yang sudah ter-deploy + idle**, bukan kebocoran; selisih `totalSupply` token vs saldo = dust/bridging.
   Bandingkan juga `asset()` vault vs `asset()` tiap strategi: kalau beda token (vault pakai OFT wrapper,
   strategi pakai underlying), kedua angka **tidak boleh dijumlahkan** — itu sumber false positive paling sering.
5. **Uji "funds frozen"**: apakah flag pause / market `open` ikut memblokir jalur **keluar**
   (close/reduce/withdraw/trigger)? Kontrol yang hanya dicek di jalur masuk = aman.
6. **Baru** PoC fork (`anvil --fork-url <RPC>`) untuk hipotesis yang lolos — bukan untuk hipotesis yang
   kodenya belum dibaca.

## Pitfalls
- **Verifikasi lead "sibling tanpa modifier" SEBELUM klaim.** Baca badan fungsi: guard inline sering
  menggantikan modifier (`if (msg.sender != address(this)) revert NotSelf();` = self-call by design).
  Nyata: `settleFromBatch` tanpa `onlyRelayer` ternyata aman karena guard itu.
- **EIP-712 typehash wajib dicek field-per-field vs struct.** Field absen = tanda tangan tidak mengikat
  nilainya → kelas Critical "signature forged/bypassed". Sekalian: `nonceUsed`, `used[digest]`, epoch revoke,
  TTL, scope bit, domain (`chainId` + `verifyingContract`).
- **Urutan accrual vs perubahan state**: `_open` harus meng-accrue SEBELUM mengubah OI/skew; `_close` harus
  lewat helper yang meng-accrue (`_valueFresh`) sebelum `_release`. Kalau tidak, interval terakhir dibebankan
  dengan rate/skew baru (kebocoran nilai, biasanya terbatas 1 step accrual).
- **Harga basi**: pastikan jalur likuidasi/close memakai level yang **revert saat `!fresh`** (cek `maxAge` LIVE,
  bukan hanya default di kode).
- **Explorer diblok Cloudflare ("Just a moment...")** → jangan bypass captcha; verifikasi lewat RPC + `cast`.
- **Jangan lapor hasil scanner tanpa impact yang bisa dieksekusi** — banyak program menaruh itu di OOS.
- Perintah inline panjang dengan kutip bersarang mudah rusak di bash MSYS: tulis skrip ke file
  (`write_file` kecil lalu `patch` untuk menyambung) daripada one-liner/heredoc besar.
- **Klaim "guard/check hilang" wajib dibaca dulu di base class.** Yang tampak absen di `_lzReceive`/`_credit`
  sering sudah dipasang di parent: LayerZero `OAppReceiver*.sol` melakukan
  `if (_getPeerOrRevert(_origin.srcEid) != _origin.sender) revert OnlyPeer(...)` di `lzReceive` sebelum
  memanggil override app. Grep `@layerzerolabs/`/`@openzeppelin/` untuk simbolnya (`peer`, `_getPeerOrRevert`,
  `initializer`, `nonReentrant`) SEBELUM menulis temuan "forged message → mint gratis": tanpa bukti itu,
  temuannya hanya asumsi yang akan dibantah triager dalam satu balasan.
- **Peta access-control satu perintah per kontrak:**
  `grep -n "function \|modifier \|onlyRole" <Kontrak>.sol` lalu cocokkan tiap state-changing function dengan
  modifier-nya. Ini menutup seluruh permukaan otorisasi dalam satu langkah dan mencegah pengulangan
  "cari fungsi tanpa guard" di kontrak yang sama.
- **Fork dari stack yang sudah diaudit: belanjakan waktu HANYA di file yang tidak ada di upstream.**
  Kalau struktur (vault/manager/composer/OFT/strategy base) identik dengan Superform/Yearn v3/OZ+LZ,
  kelas bug di situ sudah tertutup; hasil biasanya hanya Low/Info. Prioritas = glue kustom (mis. lender
  institusional: reserve/pending/excess/unreconciled) dan sesuaikan ekspektasi severity dari situ.
- **Anomali akuntansi harus diuji dua arah (mint DAN burn).** Sebelum melapor "NAV/supply salah", hitung
  ulang dengan angka on-chain dan cari penjelasan yang membuatnya konsisten; kalau ketemu, tulis di
  dead-end beserta angkanya supaya sesi berikutnya tidak mengulang perhitungan yang sama.
- **Sebelum fork-diff, buktikan upstream-nya publik lewat GitHub API (bukan tebakan nama repo).**
  Urutan: `GET /search/repositories?q=<nama>` → `GET /orgs/<org>/repos?per_page=100` →
  `GET /repos/<org>/<repo>/git/trees/<default_branch>?recursive=1`, lalu filter path untuk file khas
  target (nama kontrak/path direktori), bukan sekadar jumlah file. Repo dengan nama yang cocok bisa
  berisi produk lain sama sekali; 0 path yang cocok di seluruh kandidat = teknik fork-diff ditutup,
  catat sebagai dead-end dan jangan diulang dengan nama repo lain yang ditebak.
- **Skew akuntansi keeper-only: buktikan invariant-nya secara aljabar sebelum menulis Low.** Kalau
  `releaseReservedIdle = reservedIdle − excess − unreconciled − pending`, substitusikan delta dari
  setiap fungsi yang mengubah komponennya; kalau selisih yang tercipta persis sama dengan yang bisa
  dilepas fungsi rilis, skew itu self-heal dan underflow mustahil → non-isu, bukan temuan. Fungsi
  yang hanya bisa dipanggil keeper/oracle dan selalu bersifat konservatif (under-invest, bukan
  over-invest) tidak menghasilkan kehilangan dana.

## Referensi
- `references/onchain-source-recipe.md` — perintah lengkap (endpoint, `cast`, skrip loop invariant) +
  contoh nyata PrismPerp chain 46630.
