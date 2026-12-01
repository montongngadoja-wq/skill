# Kasus: StockVault burn-shortfall (priors, 2026-09-30)

Temuan: deposit saham baru (`open`/`addCollateral`) ke vault yang sudah short akibat issuer-burn
mengangkat rasio pemulihan posisi lama → depositor baru membayar shortfall posisi lama, tanpa default.
PoC Foundry 10/10 PASS (`test/audit-sv-mine/`). Kode: `_payout` 983-987, `open` 400-401,
`addCollateral` 419-427; proxy live `0xbEcd…`, impl `0xF781b2…`, chain 4663.

## Sebaran verdict (temuan yang sama, 5 run)
| run | isi brief | hasil |
|---|---|---|
| 1 | klaim Critical | APPROVED — Critical |
| 2 | diperkuat, klaim High | APPROVED — High |
| 3 | netral (klaim dikosongkan) | APPROVED — High |
| 4 | netral + bukti SDK (`--force`) | **REJECTED — Low** (dibaca "residual SV-4") |
| 5 | **adjudikasi** (teks primer + 2 bacaan + pertanyaan either/or) | APPROVED — **High** |

Pelajaran: run 1-3 sebagian "dibimbing" framing kita sendiri; run 4 = netral penuh tapi tanpa teks primer
→ jatuh ke "residual"; run 5 (netral + teks primer + dua bacaan) = putusan yang paling bisa dipertanggungjawabkan.
Run 4 → 5 harus memakai `--force` karena brief mirip (>0.93) akan mengambil verdict ber-cache.

## Teks primer yang menentukan
- **Rubrik tier program** (`BOUNTY.md:22-25`):
  - Low/Informational = *"Wrong behaviour with no path to loss: a misleading view, a revert that should not
    happen, a documented rule the code does not implement."* → **"no path to loss"** tidak terpenuhi.
  - Medium = *"…or a griefing path that costs others money without profiting you."* → di kasus ini lama
    depositor **untung** → tidak terpenuhi.
  - High = *"…or accounting can be corrupted…"* / *"a stock line can be drawn beyond its loan-to-value of
    the collateral's value now"* → cocok.
  - Critical = *"…or stock deposited in the stock vault can be taken other than by a default of its own
    position's loan."* → cocok secara literal (argumen, bukan klaim).
- **Policy yang mendahului kasus** (`BOUNTY.md:138`, bagian Stock lines):
  *"Drawing past that, or moving a depositor's tokens without a default, is a finding."*
- **Baris isu terdokumentasi** (`docs/SECURITY-v2.md`, SV-4 = Low): vuln = *"An issuer burn from the vault
  left its last depositor short…"*; fix = *"a burn is shared pro rata across every position of that token"*.
- **Komentar intent kode** (`src/StockVault.sol` 981-982): *"…the same share for every position of that
  token, **so the last one out can still end**"*; implementasi 986:
  `return bal >= owed ? amount : Math.mulDiv(amount, bal, owed);`
- **Cakupan test vendor**: `test_adminBurn_isSharedProRata_andTheLastCloserEnds`
  (`test/StockVaultAuditFixes.t.sol` baris 283 & 298) membuka **kedua** posisi SEBELUM burn → deposit
  **setelah** burn tidak pernah diuji. Ini celah nyata, bukan bukti "sengaja dianggap aman".

## Resep brief
**Brief netral (tier):** konteks program → fakta temuan + bukti (test, output mentah) → baris
*"Klaim severity SENGAJA DIKOSONGKAN. Tentukan tier menurut rubrik BOUNTY.md."* → jalankan `--force`.
**Brief adjudikasi:** brief netral + bagian berisi: (i) teks primer verbatim (rubrik, baris isu, komentar
kode, cakupan test); (ii) "Bacaan pelapor" dan "Bacaan pemilik program" ditulis sejajar; (iii) pertanyaan
eksplisit: *"(a) perilaku SV-4 terdokumentasi → Low tidak dibayar, atau (b) jalur/akibat yang tidak
tercakup ('a larger bound than the one stated there') → tier berapa? Sebutkan teks yang jadi dasarnya."*

## Hasil akhir & framing ke laporan
- Klaim: **High**, dengan **paragraf argumen Critical** (klausa pengambilan saham tanpa default).
- Kutipan penentu (`BOUNTY.md:138` + definisi rubrik) **dimasukkan ke laporan** supaya vendor mengadili
  dengan teksnya sendiri; ditambah angka pembagian beban (3 posisi @100 dengan burn 60 → beban 30/15/15,
  bukan 20/20/20 "pro rata").
- Sisa risiko disebut jujur: vendor bisa membacanya sebagai batas SV-4 → kredit informasi.

## Cek kondisi naik-tier (bukan asumsi)
Validator menyebut High bisa naik Critical bila "sudah ada deposit saham live". Diukur, bukan diasumsikan:
untuk **semua** aset di `deployments/stock-assets.4663.json` → `held(token)` di vault vs
`balanceOf(vault)` = **35/35 `held=0 bal=0`** → kondisi tidak terpenuhi → klaim tetap High. Perintahnya
memakai loop `cast call` (lihat pitfall MSYS di `supabase-postgrest-audit`: buffer CRLF & PATH di shell latar).

## Jawaban vendor (final, 2026-10) — dikonfirmasi, Medium, $250 (SUDAH DIBAYAR/diminta alamatnya)
Diterima dan **diperbaiki lebih dulu**, bukan REJECTED. Kutipan penentu balasan vendor:
- Reproduksi dengan angka: *"We reproduced it with your tests and on a fork of Robinhood Chain, against the
  live proxy and with the token's real adminBurn: A deposits 0.2 SPY, the issuer burns 0.12 from the vault,
  B deposits 0.2, and A closes with 0.14 where its fair share is 0.08. That moves 0.06 SPY (about $46) from
  B to A; if A defaults instead, the seizure takes the same 0.06 of B's."*
- **Gating yang menentukan tier**: *"Severity: Medium. The impact is the Critical row's (a depositor's stock
  taken without a default of its own position), but it exists only after the token's issuer burns tokens
  held by the vault, a privileged key no user holds, **and that row requires 'no privileged key'**."*
- **Anchor known-issue**: *"SV-4, the same trigger …, is rated Low in docs/SECURITY-v2.md; yours goes
  further, since the depositor who pays was not in the vault at the burn, so we rate it above SV-4, at Medium."*
- Advokasi kita diakui & publik: *"We know you argued High; this reasoning is what we will publish with your credit."*
- **Hipotesis cadangan diadili satu-per-satu dan ditolak sebagai temuan terpisah**: epoch-cap refund pada
  clean close = *"intended"*; dua kasus jump-hold = *"fail closed (the hold outlasts 14 days, or never lifts
  on a feed with more than 4,096 rounds in the window … the busiest live feed publishes about 650). They lend
  less, never more, so they are not a separate finding."*
- Fix live: `open` & `addCollateral` kini revert `Shortfall(token)`, upgrade ke impl
  `0x8Be04c08De0158c88F84875DAe181054c30734fA` (tx `0x13a387dc…`), **sebelum** ada saham didepositkan;
  kredit di `docs/SECURITY-v2.md`. **Award: $250 USDG di chain 4663** (vendor minta alamat payout).

### Kalibrasi untuk ke depan
- Medium pada program ini ≈ **$250** — hasil nyata untuk temuan dengan trigger ber-kunci istimewa (prasyarat gagal).
- Strategi "kutip teks primer → vendor mengadili dengan teksnya sendiri" **terbukti**: alasan mereka diterbitkan
  dengan kredit ke pelapor.
- Alur nyata: temuan diterima → **fix ship dulu** → vendor minta alamat → pembayaran. Siapkan PoC/test rapi
  (kita: test 10/10 PASS) sebelum balasan datang, karena vendor langsung minta reproduksi.
- Payout: kirim **hanya alamat publik** (0x…); kunci/seed tidak pernah, ke siapa pun.
