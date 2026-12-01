---
name: supabase-postgrest-audit
description: "Audit Supabase apps: PostgREST RLS, realtime, Web3 auth."
version: 1.0.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [bug-bounty, supabase, postgrest, rls, realtime, web3]
---

# Audit Aplikasi Ber-backend Supabase (PostgREST / RLS / Realtime / Web3)

## When to Use
- Target SPA/web app yang bundle-nya memuat `SUPABASE_URL` / `*.supabase.co` / JWT `eyJ...`
  dengan payload `{"role":"anon",...}` (anon key — publik by design, dipakai = status visitor biasa).
- Audit tanpa browser: semua bisa dari Python (`urllib` + raw socket untuk WS).
- Pasca-recon generik (lihat `bb-pipeline-recon-validasi`): skill ini adalah teknik lanjutan
  kelas-target Supabase, bukan pipeline lengkap.

## Fase 1 — Ekstraksi config & enumerasi permukaan dari bundle
1. Simpan halaman/bundle utuh. **Verifikasi `len(body) == Content-Length`** — cap baca 2MB
   diam-diam memotong halaman 2,37MB → diagnosa struktural palsu ("script tak pernah ketutup").
2. Grep bundle: `.from('X')` → tabel; `.rpc('X')` → RPC; `.channel('X')` → kanal realtime;
   `supabase.functions.invoke('X')` → Edge Function; `STORAGE={bucket:...}` → bucket;
   `createClient` → URL + anon key. SPA catch-all membuat `/robots.txt` balik HTML — jangan
   simpulkan ada/tidaknya security.txt dari itu.
2b. **Kalau `.from()` NOL hasil, app-nya pakai RPC DISPATCHER** — semua data lewat beberapa fungsi
   `ps_*` dengan nama aksi dari client (pola terlihat 2026-09-30: `rpcRequest('ps_action',
   {p_action,p_payload})`, plus `ps_public/ps_profile/ps_missions/ps_review/ps_social`). Di pola ini
   grep gagal karena bundle minified = satu baris raksasa → pakai Python
   (`scripts/mine_rpc_calls.py`) untuk memulihkan wrapper + call site + kosakata aksi. Lalu, TANPA akun:
   - **signature**: POST `/rest/v1/rpc/<fn>` body `{"p_bogus":1}` → `PGRST202` + hint
     `Perhaps you meant to call the function public.<fn>(p_week)` (hint hanya muncul untuk fungsi
     ber-parameter tunggal; dispatcher multi-param dibaca dari bundle);
   - **grant**: POST body `{}` → `401 42501 permission denied for function` = fungsi ada dan hanya
     untuk `authenticated` (postur bagus, butuh akun uji) · `404 PGRST202` = nama/signature tak cocok ·
     `200` = callable anon (periksa apakah datanya memang publik);
   - **validasi** ada di server: arg di luar rentang balas error APLIKASI (`P0001 Invalid week.`),
     bukan error Postgres mentah.
   Urutan probe read-only lengkap + 5 pola bug dispatcher (authz per aksi, IDOR dari payload, klaim
   reward, cek kepemilikan hanya di client, gacha) → `references/postgrest-signature-oracle.md`.
3. Perhatikan komentar vendor: frasa seperti "gated in <table>" / "returned by the Edge Function"
   = tabel yang SEHARUSNYA tak terbaca publik → target utama Fase 2.

## Fase 2 — Matriks baca ANON (GET seluruh tabel)
`GET {SB}/rest/v1/<tabel>?select=*&limit=2` + header `apikey: <anon>`:

| Respons | Arti |
|---|---|
| 200 + baris nyata | terekspos anon — kandidat temuan |
| 200 + `[]` | RLS memfilter utk anon ATAU kosong (sinyal bagus utk tabel sensitif) |
| 401 `42501` | GRANT menolak — bagus |
| 404 | kolom/filter salah — bukan sinyal keamanan |

- Hitung: header `Prefer: count=exact` → status **206** + `Content-Range: 0-0/N`; N = total.
  **206 = kode HTTP Partial Content, BUKAN jumlah baris** (salah baca nyata).
- Filter jsonb: `?privacy->>privateAccount=eq.true`; `in.()`: `post_id=in.(v1,v2)` TANPA `eq.`.
- Tabel wajib-cek kelas ini: profil (kolom PII: `birth`, `location`, objek `privacy`,
  `ban_reason`), tabel konten berbayar, `protected_*`/reservasi handle, `follows` (boleh terbaca
  — graf sosial by design). `GET /rest/v1/` biasanya ditolak anon — jangan simpulkan aman dari itu.
- Cek profil yang menyetel privat (`privateAccount=true`) TETAP terbaca anon → kebijakan hanya UI.
- **Sebelum menaikkan "baca terbuka anon" jadi temuan, buktikan dulu datanya NYATA dan sensitif.**
  Kuantifikasi: `Prefer: count=exact` per tabel, lalu hitung subset yang seharusnya terlindungi
  (mis. `?visibility=neq.public&limit=0` → `Content-Range: */0`). Tanda data seed/demo — UUID
  berpolа (`1111…`), nama contoh ("Meadow Neighbours", `invite_code: "MEADOW"`), handle pseudonim
  auto (`farmer_9dd6ae`), kolom PII absen — artinya paparan itu **bukan temuan** walau statusnya 200.
  Yang tetap layak dilaporkan: kolom rahasia yang memang dipakai sebagai kredensial (invite code,
  token) bila ada penerima nyata, atau ketidakcocokan antara intent UI (visibility=private) dan
  kebijakan RLS (0 baris privat = kebijakan benar).

## Fase 3 — Probe TULIS zero-impact (tanpa mengubah data)
- **INSERT** payload fake: `42501` = RLS menolak (aman); **error FK `23503` = lolos RLS, gagal
  di FK saja** (buruk); `201` = terbuka.
- **UPDATE same-value** di baris NYATA: `PATCH ?id=eq.<real>` body `{"kolom":<nilai_sekarang>}`
  + `Prefer: return=representation` →
  - **200 + `[]` = NOL baris tersentuh = RLS MEMFILTER → AMAN.** (Salah baca klasik: `200`/`204`
    di id FAKE ambigu — GRANT ada, RLS belum teruji; hanya tes di baris nyata yang menentukan.)
  - Baris ke-echo balik = writable lintas-user → temuan.
- DELETE jangan dites di baris nyata orang lain — laporkan sebagai "GRANT terekspos, delivery
  tak diuji" atau pakai akun uji sendiri.
- **`400` pada INSERT/PATCH BUKAN sinyal RLS (salah-baca nyata 2026-10).** PostgREST memvalidasi
  payload terhadap schema cache **sebelum** RLS dievaluasi: `{"day":0}` pada kolom `date` balas
  `400 {"code":"22008","message":"date/time field value out of range"}`, dan kolom asing balas
  `400 PGRST204 "Could not find the 'x' column"`. Keduanya terjadi tanpa pernah menyentuh RLS →
  tidak membuktikan apa pun. Untuk memisahkan: ulangi dengan payload **tipe-valid tapi mustahil
  commit** (langgar FK: `{"coop_id":"000…000","user_id":"000…000"}`; baris tak mungkin dibuat) →
  `401 42501 new row violates row-level security policy` = RLS menahan (aman) vs
  `409/23503` FK = **lolos RLS, hanya gagal di constraint** (temuan). Payload ini aman: tipe-valid
  + FK-invalid tak bisa menghasilkan baris.

## Fase 4 — Realtime: join ≠ otorisasi (3 socket + kontrol positif)
WS: `wss://<ref>.supabase.co/realtime/v1/websocket?apikey=<anon>&vsn=1.0.0`, frame Phoenix.
postgres_changes WAJIB dideklarasikan di payload `phx_join` (topic bebas, mis.
`realtime:msgs:<victim>`):
```json
{"config":{"postgres_changes":[{"event":"INSERT","schema":"public","table":"messages",
 "filter":"recipient_id=eq.<victim>"}]},"access_token":"<token>"}
```
- `phx_reply status: ok` + "Subscribed to PostgreSQL" = **registrasi saja**; pengiriman
  per-event tetap dicek RLS. Jangan klaim intersepsi dari join ok.
- **Matriks WAJIB: (1) korban/penerima dengan token-nya sendiri — HARUS menerima (validasi
  harness; tanpa kontrol ini, 0-byte di socket lain tak bisa ditafsirkan); (2) ANON; (3)
  ter-autentikasi NON-PARTISIPAN (akun ke-3) — bukan pengirim!** ("Penyerang" = pengirim DM =
  partisipan sah → tes tidak berlaku; kesalahan desain nyata.)
- Sehat = kontrol terima, anon & non-partisipan 0 event. Error sistem `invalid column for
  filter` = validasi server jalan (bukan temuan).

## Fase 5 — Akun uji TANPA email via Web3 (Solana)
Kalau `GET /auth/v1/settings` menunjukkan provider Web3 aktif (dan `mailer_autoconfirm=false`
menghalangi email): keypair Ed25519 segar + pesan SIWS format app + tanda tangan →
`POST /auth/v1/token?grant_type=web3` → session. Pakai
`scripts/supabase_web3_account.py` (teruji live, 3 akun).
- **Signature dikode base64, BUKAN base58** (server menolak base58; pesan errornya jelas).
- Akun Web3 baru TIDAK punya row `profiles` (onboarding klien) — INSERT ke `messages` tetap jalan.
- Pesan SIWS rakitan klien tanpa nonce server = observasi, bukan temuan (kebijakan freshness
  server tak bisa diverifikasi dari luar).

## Fase 6 — Sweep ter-autentikasi lintas-user (matriks TERPISAH, jangan dilewat)
RLS bisa `anon`-ketat tapi `authenticated`-permissive. Ulangi sweep GET Fase 2 dengan token
akun uji: tabel `mfa_backup_codes`, `push_device_tokens`, `reports`, `notifications`, DM,
`group_messages` harus 0 baris untuk user asing. Storage: `GET /storage/v1/bucket` +
`POST /storage/v1/object/list/<bucket-private>` → `[]`/401 = benar.

## Fase 5b — Akun uji via EMAIL OTP + mailbox sementara (DMA/game app, teruji 2026-09-30)
Bila `/auth/v1/settings` menunjukkan `external.email=true` (dan TIDAK ada provider Web3), akun uji bisa
dibuat sendiri tanpa inbox pribadi:
1. Mailbox sekali-pakai via API `mail.tm` (tanpa akun, tanpa kunci):
   `GET https://api.mail.tm/domains` → pilih domain → `POST /accounts {address,password}` →
   `POST /token {address,password}` → bearer token mailbox.
2. Tandai alamat uji (`secresearch...@<domain>`) supaya vendor bisa mengenali akun uji.
3. Trigger OTP aplikasi: `POST {SB}/auth/v1/otp` `{"email":<address>,"create_user":true}` + `apikey`.
4. Baca pesan: `GET https://api.mail.tm/messages` (bearer mailbox) → `GET /messages/<id>` → ambil kode.
   **Formatnya bisa DUA macam**: kode numerik 6-8 digit ATAU magic-link `?token=...&type=signup`.
   Baca `intro`/`text`/`html` utuh sebelum menyimpulkan "email kosong" (body balik 148 char = link, bukan bug).
5. Tukar jadi session: `POST {SB}/auth/v1/verify` `{"type":"email","email":<address>,"token":<kode>}`
   → `access_token` (JWT user) + `user.id`. Simpan ke berkas lokal, **jangan cetak JWT ke chat/laporan**.

Pitfall nyata:
- **`mail.tm` menolak alamat bertitik di bagian lokal** (`secresearch.abc@…`) — `POST /accounts` gagal
  senyap lalu `POST /token` balas `401`. Pakai alamat alfanumerik polos (`secresearchabc@…`).
- Mailbox sekali-pakai itu **bukan** kredensial target; tetap tandai akun uji dan jangan pakai untuk
  aksi destruktif. Aksi tulis tetap dihindari di Fase awal.

## Fase 5c — Probe gerbang otorisasi (murah, non-destruktif, WAJIB sebelum menyimpulkan "aman")
Dengan JWT akun uji, probe tiap dispatcher memakai **aksi bogus + UUID nol** — tidak mengubah state:
```json
POST /rest/v1/rpc/<fn>   {"p_action":"__bogus__","p_payload":{}}      // bentuk error?
POST /rest/v1/rpc/ps_review  {"p_action":"approve","p_payload":{"id":"00000000-0000-0000-0000-000000000000"}}
```
Yang dibaca: pesan error **level aplikasi** = gerbang ditegakkan server. Hasil nyata (pullstreet.io
2026-09-30, semuanya POSTUR BAGUS → catat sebagai coverage/negatif, bukan temuan):
- `ps_review approve` akun biasa → **`403 Reviewer access required.`** (role dicek server, bukan di client)
- dispatch apa pun sebelum join → `400 "Redeem an invitation to join."` (gate invite server-side)
- aksi tak dikenal → `400 "Unknown operation."` / `"Invalid mission request."` / `"Invalid request."`
- `join` dengan kode invite salah → `400 "Invitation is invalid, expired or already used."`
  (satu pesan seragam untuk semua kode salah = **tanpa oracle**; jangan brute-force kode — itu spam).
Konsekuensi: bila gerbangnya solid, **jangan paksa** — pindah ke kandidat berikutnya dan tulis di laporan
apa yang sudah tertutup (laporan coverage bernilai di mata vendor).
Kandidat lanjutan saat gerbang butuh prasyarat (mis. kode invite): minta 1 kode uji ke vendor, dan
sebelum itu inventarisasi dari bundle: field `userId`/`owner` yang dikirim client (IDOR), idempotency key
dari client (`requestId`) untuk uji double-submit, serta field payout (`wallet`) yang guard-nya hanya client.

## Fase 7 — Target yang kelihatan keras / gate butuh prasyarat: baterai "apa yang sudah tertutup"
Jangan berhenti di "gerbang solid". Jalankan baterai read-only di
`references/hardened-target-sweep.md` — semuanya bisa tanpa akun member:
schema switch (`Accept-Profile` → `PGRST106`), tabel non-exposed (`PGRST205`), GraphQL/edge
function/storage, **eskalasi metadata user** (`PUT /auth/v1/user` dengan `member/reviewer:true`,
lalu retest gerbang — kelas bug Supabase paling umum), enumerasi user + throttle OTP, kosakata aksi
dari wrapper client, tool agentik `document.modelContext.registerTool`, dan temuan higienitas yang
tetap nyata walau gerbang tertutup (DMARC `p=none` + SPF domain pengirim OTP absen → email sign-in
bisa dipalsukan). Juga: **GoTrue cek `exp`, PostgREST tidak** — JWT kedaluwarsa masih menjalankan RPC
sebagai `authenticated`; refresh sesi dulu sebelum menyimpulkan "sesi mati".

## Etika jejak (tetap)
PoC tulis bertanda "SECURITY TEST"; akun uji dari keypair segar + didisklusikan di laporan;
DM uji hanya antar akun sendiri; GET read-only untuk data nyata (sample profil ≤3 baris untuk
verifikasi kolom, jangan dump); laporkan juga hasil NEGATIF — coverage table bernilai di mata
vendor (lihat `bug-bounty-reporting`: "a report that shows coverage reads as an audit").

## Pitfalls (semua salah-baca nyata, 2026-09-29, target nava-social.app)
1. `200`+`[]` di PATCH → sempat diflag "vuln" padahal itu RLS sedang MELINDUNGI. Selalu baca
   array-nya, bukan statusnya.
2. `206` adalah status HTTP, bukan total baris; total ada di header `Content-Range`.
3. Cap 2MB di loop baca socket → file terpotong senyap; selalu cocokkan `Content-Length`.
4. `in.()` dengan `eq.` prefix di dalam kurung → filter gagal senyap (0 baris, bukan error).
5. Kontrol positif wajib sebelum menyimpulkan "tidak bisa intersepsi" — 0 byte bisa berarti
   harness rusak, bukan proteksi jalan.
6. Verifikasi supabase (`/rest/v1/` root) ditolak anon itu normal; bukan bukti tabel aman.
7. **Lingkungan Windows/MSYS (biaya nyata 2026-09-30):** `/tmp` TIDAK ada → tulis ke `~/<dir>` (`mkdir -p`).
   Berkas yang ditulis lewat alat tulis Windows ber-CRLF; bila isinya dipakai sebagai argumen CLI
   (alamat/hash untuk `cast`, pola `grep`, daftar tabel) argumen jadi rusak — gejala khas
   `odd number of digits`. Normalkan dulu (`tr -d '\r'`). Di loop shell latar, `export PATH` bisa tidak
   terbawa → resolusi biner sekali di awal (`CAST=$(which cast)`) dan **jangan** sembunyikan stderr
   (`2>/dev/null`) di dalam loop: output kosong tanpa error jadi mustahil didiagnosa (loop 35 aset pernah
   balik semua kosong karena ini, bukan karena RPC mati).
8. Helper Python bernama `enum.py` di cwd **membayangi modul stdlib `enum`** → `import enum` gagal
   seolah bug kode sendiri; beri nama lain (`otpchk.py`).
9. Berkas panjang bisa ditulis **terpotong di tengah** (skrip jadi tak lengkap, SyntaxError yang
   menyesatkan). Tulis dalam potongan kecil lalu gabung: `cat a1.py a2.py a3.py > run.py`;
   perlakuan yang sama untuk catatan/report panjang.

## Referensi & skrip
- `references/nava-2026-09-case.md` — transkrip kasus lengkap (raw request/response temuan
  paywall bypass + PII, matriks realtime, salah-baca yang dikoreksi).
- `scripts/supabase_web3_account.py` — generator akun uji Web3 (deterministik, teruji).
- `references/postgrest-signature-oracle.md` — backend **RPC-only** (tanpa `.from()`): oracle
  signature/grant tanpa akun, postur yang BUKAN temuan, dan 5 pola bug dispatcher.
- `scripts/mine_rpc_calls.py` — mining bundle minified (wrapper RPC + nama aksi + endpoint) via Python,
  pengganti grep yang meleset di file satu-baris.
- `references/hardened-target-sweep.md` — baterai sweep read-only saat gate butuh prasyarat
  (schema switch, `PGRST205`, eskalasi metadata user, enumerasi/throttle OTP, kosakata aksi dari
  wrapper client, tool agentik, temuan higienitas DMARC/SPF) + aturan pelaporannya.

## Catatan tumpang tindih
Pipeline recon→validasi user ada di `bb-pipeline-recon-validasi` (user-owned) — skill ini
teknik kelas-target yang bisa jadi fase lanjutannya bila di-adopt.
