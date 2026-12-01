# Kasus nava-social.app (2026-09-29) — transkrip & koreksi

Target: Netlify SPA + Supabase `bkoqxpgangyeudmfdyzt.supabase.co`, app 1,67 juta karakter
inline JS (1 file), auth Web3 Solana. Temuan: F1 paywall bypass, F2 PII profil, F3 LOW;
realtime/write/storage/auth terbukti solid. Artefak sesi: `~/sectools/_nava/`.

## F1 — paywall bypass (temuan kunci kelas ini)
Peta niat vendor dari kode app:
```js
// komentar app: "locked bodies live gated in research_bodies", dikembalikan oleh
// Edge Function "unlock-research" setelah verifikasi txSig + signature wallet:
await supabase.functions.invoke('unlock-research', { body: { postId, txSig, buyer, message, signature } })
// klien menyembunyikan body tanpa unlock — client-side only:
body: locked ? '' : ...
```
Realita (GET anon langsung ke tabel):
```
GET /rest/v1/research_bodies?post_id=in.(r_30794478f3ef_mu6wffebfjvl,r_30794478f3ef_mu6wfg1g0phv)
[{"post_id":"r_30794478f3ef_mu6wffebfjvl","body":"Btc is going up"},
 {"post_id":"r_30794478f3ef_mu6wfg1g0phv","body":"Btc is going up"}]

GET /rest/v1/research_posts?select=id,title,alpha_locked,unlock_fee,unlocks
[{"id":"r_30794478f3ef_mu6wffebfjvl","title":"Btc","alpha_locked":true,"unlock_fee":"2000","unlocks":0}, ...]
```
Kedua post itu `alpha_locked: true`. Desain gate-nya benar (Edge Function), tabelnya tidak.
Severity MEDIUM karena konten berbayar baru 2 post uji (`unlocks=0`) — dampak aktual nihil,
kelas bug HIGH (monetisasi inti produk gratis begitu konten nyata ada).
Fix: RLS SELECT `research_bodies` khusus service role; Edge Function satu-satunya jalur.

## F2 — PII profil
```
GET /rest/v1/profiles?select=*&limit=2  (anon)
[{"handle":"mengiepelongo",...,"birth":"1982-11-12","location":"Indonesia",
  "privacy":{"privateAccount":false,...},"banned":false,"ban_reason":null,...}]

Prefer: count=exact → Content-Range: 0-0/92   (total profil)
?select=id&birth=not.is.null → 0-0/71          (77% isi tanggal lahir)
?privacy->>privateAccount=eq.true → 3 baris profil privat TETAP terbaca penuh
```
`privateAccount` hanya diberlakukan UI. Fix: RLS hanya ekspos kolom publik; PII owner-only;
kebijakan privat dievaluasi di policy layer.

## Matriks realtime (bukti lengkap)
Join anon diterima: `phx_reply status ok` + `postgres_changes:[{...messages filter korban}]`
+ system "Subscribed to PostgreSQL". Lalu DM A→B (HTTP 201):
- Socket B (token B): **terima** event INSERT + record penuh (kontrol positif — harness benar).
- Socket ANON: 0 byte setelah DM.
- Socket C (akun ke-3, non-partisipan): 0 byte.
→ per-event RLS bekerja; join ok bukan otorisasi.
Salah desain uji pertama: "penyerang" = akun A = PENGIRIM DM (partisipan sah, kebijakan
`sender OR recipient` wajar menerimanya) → matriks tidak berlaku; wajib akun ke-3.

## Matriks tulis (zero-impact)
- INSERT anon `follows`/`comment_likes`/`rekt_reactions` → 401 `42501`.
- PATCH same-value (`Prefer: return=representation`) baris nyata oleh anon & C:
  `posts`, `comments`, `messages`, `profiles`, `research_posts`, `rekt_posts`,
  `protected_handles` → semua `200` + `[]` = RLS memfilter, AMAN.
- INSERT `messages` gagal-FK dengan UUID salah format = lewat RLS tapi FK menolak (uji
  dengan UUID valid utk membedakan).
- Storage: `GET /storage/v1/bucket` (anon) → 400 butuh authorization; (C) → `[]`;
  list `media-private` (C) → `[]`.

## Sweep ter-autentikasi (C, user biasa)
`messages`, `group_messages`, `mfa_backup_codes`, `push_device_tokens`, `push_subscriptions`,
`notifications`, `reports`, `group_reports`, `referrals`, `waitlist`, `dm_chat_settings`,
`chat_nicknames`, `blocks`, `muted_threads`, `hidden_threads`, `price_alerts`,
`post_subscriptions`, `research_unlocks` → 200/0 baris. Hanya `follows` terbaca (2 baris)
— graf sosial by design. `mfa_backup_codes` 401 untuk anon tapi 200/[] untuk C → dua peran
harus dites terpisah (anon ≠ authenticated).

## Auth Web3 (replikasi Python)
- `cryptography` Ed25519: seed 32 byte acak → `from_private_bytes` → `public_bytes_raw`.
- base58 (alphabet bitcoin) untuk ADDRESS; signature dikode **base64** (server: "signature
  must be 64 bytes encoded as base64 with or without padding").
- Pesan SIWS persis format app (host, address, statement, Version/URI/Issued At).
- `POST {SB}/auth/v1/token?grant_type=web3` body `{chain:"solana", message, signature}` →
  `{access_token, refresh_token, user}`. Tanpa email, tanpa captcha.
- `identity_data.custom_claims` memuat address/domain/statement — berguna untuk konfirmasi.

## Salah-baca yang dikoreksi sesi ini (jangan diulang)
1. PATCH `200`+`[]` sempat diflag 🔴 "vuln" — padahal array kosong = nol baris tersentuh.
2. `206` sempat dibaca sebagai jumlah baris (itu kode HTTP; total di `Content-Range`).
3. Loop baca socket caps 2MB → file 2,37MB terpotong → diagnosa "multi-dokumen/script tak
   ketutup" palsu; unduh ulang tanpa cap menyelesaikannya.
4. `in.(eq.a,eq.b)` → 0 baris senyap; sintaks benar `in.(a,b)`.
5. WS pertama "0 respons" = bug reader non-blocking sendiri, bukan server; tulis ulang
   blocking + timeout = phx_reply normal.
