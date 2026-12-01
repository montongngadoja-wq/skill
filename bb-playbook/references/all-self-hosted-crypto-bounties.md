# Self-hosted crypto bounty programs (lapor langsung, bukan platform)

Cara menemukan (terbukti 2026-09-30):
```
gh search code "bounty" --filename BOUNTY.md --limit 40
gh api "search/code?q=%22security%40%22+%22%24%22+filename%3ABOUNTY.md&per_page=25" --jq '.items[] | .repository.full_name + " :: " + .path'
gh api "search/code?q=filename%3ABUG_BOUNTY.md+%22up+to%22&per_page=25" --jq '.items[] | .repository.full_name + " :: " + .path'
# verifikasi kanal/kontak live:
curl -sS https://<domain>/.well-known/security.txt
```
Filter wajib: (a) ada angka bayaran, (b) kanal = email/GitHub private advisory (BUKAN Immunefi/HackerOne/HackenProof/Sherlock/Cantina), (c) repo aktif (`gh api repos/<r> --jq .pushed_at`).

## Terverifikasi 2026-09-30
| Target | Kanal | Bayaran | Status |
|---|---|---|---|
| superearn-io/superearn-core-public | ? (dok tanpa email; situs -> Contact) | $100-$30.000 | aktif 2026-07, in-scope vault+bridge, butuh PoC Foundry fork, OOS terkurasi SE-P1..P32 |
| paraloom-labs/paraloom-core | security@paraloom.network (Crit/High), GitHub issue (Med/Low) | pool $3.000 USDC (High <=$400) | repo 2026-09-29, devnet, domain .network tidak resolve |
| HeyPuter/puter | security@puter.com | $50-$2.000 (PayPal) | aktif, 43k stars, non-web3 |
| ithacaxyz/account (Porto) | security@ithaca.xyz | Critical = keep the funds | aktif 2026-01, butuh exploit on-chain |
| Balmy/Mean Finance | security@mean.finance | up to $5.000 | STALE (repo 2021) |
| RageTrade | security@rage.trade | up to $50.000 | STALE (repo 2022) |

## Terverifikasi 2026-10-04 (refresh via gh code search + security.txt)
| Target | Kanal | Bayaran | Status |
|---|---|---|---|
| superearn-io/superearn-core-public | contact@superearn.io (security.txt live) / "designated channel" | $100-$30.000 (Crit $5k-30k, High $2k-10k, Med $300-2k, Low $100-500) | AKTIF, superearn.io live, 3x CertiK audit, vault+bridge (Base/Kaia), WAJIB Foundry PoC, exclusion SE-P1..P32 (panjang, baca dulu) |
| ithacaxyz/account (Porto) | security@ithaca.xyz | Critical = "keep the funds" | ★326, repo 2026-01, butuh exploit on-chain |
| deso-protocol/docs | node.admin+security@protonmail.com | Crit up to $50.000, High up to $25.000 | blockchain DeSo, docs 2025-06 |
| paraloom-labs/paraloom-core | security@paraloom.network | pool $3.000 USDC (High <=$400) | domain .network TIDAK resolve -> email mungkin bounce |
| Ridera-Rwa/Ridera-core | contact.ridera@gmail.com | up to $2.000 atau RDRT | ★1598, RWA di Base, repo 2025-12, ridera.io live |
| teamgram/tginternals (Telegram) | security@telegram.org | $100 - $100.000+ | AKTIF; eksplisit TIDAK pakai platform pihak ketiga; non-web3 |
| MNX (docs.mnx.fi/security/bug-bounty) | bounty@mnx.fi | Crit 10% dana (min $25k max $100k), High $5k-25k | AKTIF; source PRIVAT -> minta akses repo exchange-contracts |

Jebakan yang ketemu saat refresh (jangan buang waktu):
- shrec/UltrafastSecp256k1: doc menyebut $2k-$10k TAPI tegas "no monetary bounty budget at this time" / "aspirational" -> BUKAN paid.
- Willow7737/omnia-protocol: tabel reward $10k-$50k tapi website tidak resolve, ★11, self-declared CC0 -> kemungkinan repo hobi/AI, JANGAN dipercaya tanpa konfirmasi.
- Balmy-protocol/*, antefinance/*, RageTrade/*, blockworks-foundation/mango-docs: semua mengarah ke Immunefi (bukan self-hosted); mango.markets sudah mati (http 000).
- Sebagian besar hasil `filename:BOUNTY.md` adalah mirror dokumentasi, template, atau repo latihan -> wajib filter: (a) angka bayaran nyata, (b) kontak email/GitHub advisory, (c) `pushed_at` < 1 tahun, (d) proyeknya benar-benar ada (cek situs).
