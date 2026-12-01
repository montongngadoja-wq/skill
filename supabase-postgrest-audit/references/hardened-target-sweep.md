# Sweep target yang kelihatan "sudah keras" (tetap harus diuji + cara melaporkannya)

Konteks: app Supabase RPC-gateway dengan gate invite/closed-signup, semua aksi member tertutup.
Semua probe di bawah read-only dan bisa dijalankan TANPA akun member. Hasilnya matriks
"apa yang sudah tertutup" (nilai tinggi di mata vendor: "a report that shows coverage reads as an
audit") + kadang temuan nyata. Teruji live pullstreet.io 2026-09-30.

## A. Enumerasi permukaan (anon / publishable key)
| probe | perintah | arti |
|---|---|---|
| schema switch | `GET /rest/v1/<tbl>?select=*&limit=1` + header `Accept-Profile: street` | `PGRST106` + "The schema must be one of the following: public, graphql_public" → daftar schema yang diekspos; data app di schema privat = tak ada jalur tabel |
| tabel non-exposed | `GET /rest/v1/profiles`, `members`, `pulls`, `invites`, `wallets`, `transactions`, … (25-30 nama) | `404 PGRST205 Could not find the table 'public.<x>'` untuk SEMUA nama = tabel di schema non-exposed → IDOR lewat tabel langsung tertutup |
| GraphQL | `POST /graphql/v1` `{"query":"{__schema{types{name}}}"}` | `pg_graphql extension is not enabled` = tertutup |
| Edge Function | `POST /functions/v1/<nama>` (`ps_action`, `open`, `hello`, `email`, `join`, `invite`, `admin`) | 404 semua = tidak ada yang ter-deploy |
| storage | `GET /storage/v1/bucket`; `POST /storage/v1/object/list/<bucket>` `{"prefix":"","limit":5}` | `200 []` untuk anon DAN untuk user ber-JWT = RLS benar; `GET /storage/v1/object/public/<bucket>/` 400 = bukan bucket publik |
| RPC publik lain | `POST /rest/v1/rpc/<tebakan>` `{}` (`ps_leaderboard`, `ps_admin`, `ps_invite`, `ps_stats`, …) | hanya yang balas 200 yang eksis; sisanya PGRST202 |

## B. Eskalasi lewat metadata user (kelas bug Supabase paling umum — WAJIB dites)
`PUT {SB}/auth/v1/user` body `{"data":{"member":true,"is_member":true,"role":"reviewer","joined":true}}`
+ JWT user sendiri → **200** (Supabase memang mengizinkan user menulis `user_metadata`-nya sendiri).
Lalu ULANG tes gerbang (`ps_profile`, `ps_social me`, `ps_review`, `ps_action open`).
- Gerbang tetap menolak → membership/role dibaca dari tabel/claim server-side, bukan
  `raw_user_meta_data` → kelas ini TUTUP. Catat sebagai coverage: ini probe bernilai tinggi yang
  sering dilewat orang.
- Gerbang terbuka → **privilege escalation** = temuan; lanjut ke PoC terverifikasi.

## C. Enumerasi user & throttle (batas spam — jangan dilewati, jangan berlebihan)
- `POST {SB}/auth/v1/otp {"email":"<email ada>","create_user":false}` vs email tak dikenal →
  keduanya identik (`422 otp_disabled`) = **tanpa oracle enumerasi**.
- 3x `create_user:true` berturut-turut → `429` = throttle ada → tidak bisa mail-bombing.
- Kode invite/undangan: uji **maksimal 5 bentuk** (`""`, `PULL-`, `zzzz`, `PULL-000000`, `PULL-AAAAAA`).
  Semua balas pesan generik yang sama = tanpa kebocoran format. **BERHENTI di 5** — lebih dari itu
  brute force (di luar batas). Tulis apa adanya: "tidak terlihat throttle pada 5 percobaan; tidak
  diuji lebih jauh" — jangan klaim "rentan brute force" tanpa dasar.

## D. Jebakan sesi (hemat 1 jam debugging)
- **GoTrue mengecek `exp`, PostgREST tidak.** Dengan JWT user kedaluwarsa: `GET /auth/v1/user` →
  `token is expired`, tapi `POST /rest/v1/rpc/*` TETAP dieksekusi dengan role `authenticated`.
  Jadi (a) jangan simpulkan "sesi mati" dari error GoTrue — refresh dulu; (b) catat asimetri ini
  sebagai **observasi untuk vendor, bukan temuan** (perilaku platform Supabase, bukan bug app).
- Pembeda role yang murah: TANPA header `Authorization` → `401 42501 permission denied for function`
  (role `anon`); error level APLIKASI (`P0001` / pesan gate) → fungsi benar-benar jalan (role
  `authenticated`). Inilah yang membuat probe `{}` vs `{"p_bogus":1}` bisa dibaca.
- JWT user umumnya `exp-iat = 3600s`; decode segmen ke-2 (base64url) untuk memastikan.

## E. Kosakata aksi: dari mana kalau bundle minified (nol `.from()`)
Cari wrapper generic-nya, lalu nama wrapper itu di modul lain:
```
grep -oE "function (\w+)\(action, ?payload" js/*.js     # mis. socialApi(action, payload)
grep -oE "socialApi\('([a-z-]+)'" js/*.js               # -> me, report, favorite
```
Daftar route/aksi pra-member biasanya tampak di konfigurasi form client, mis.
`[['email-form','email'],['verify-form','verify'],['join-form','join'],['profile-form','profile']]`
plus `p_action === 'open'` → permukaan yang bisa dites SEBELUM gate = `email, verify, join, profile, open`.
Field payload yang dikirim client = kandidat uji lanjut: `{pack, requestId (idempotency dari CLIENT),
userId}` dan `{wallet}` di form profil (alamat payout) — guard `if(owner!==authUser?.id)` hanya di client.

## F. Tool agentik di halaman (2026)
`document.modelContext.registerTool({...})` = situs menyediakan tool untuk browser-agent. Baca
deskripsinya: contoh nyata `open_demo_pack_details` = "View pack details **without opening a pack or
making a transaction**" → read-only, bukan celah. Kalau tool agentik menulis state dan bisa dipanggil
tanpa auth, itu temuan.

## G. Temuan yang tetap nyata walau gerbang tertutup (higienitas, Low/Info)
- `nslookup -type=TXT _dmarc.<domain>` → `v=DMARC1; p=none` = tanpa enforcement.
- **SPF domain PENGIRIM**: email OTP/sign-in datang dari `login@auth.<domain>`; bila `auth.<domain>`
  tidak punya TXT SPF sementara parent DMARC `p=none` → email sign-in bisa dipalsukan → phishing ke
  member lewat domain yang paling dipercaya user. Terverifikasi lewat DNS, layak dilaporkan sebagai
  courtesy + pembuka hubungan vendor.
- HSTS `max-age=86400` (idealnya ≥15552000); CSP lemah di host staging/testnet lama
  (mis. hanya `upgrade-insecure-requests`); `/.well-known/security.txt` 404 = fakta, bukan temuan.
- Higienitas path: `.env`, `package.json`, `backup.zip`, `.git/HEAD` + varian bypass
  (`/.env.`, `/%2e%2e/.env`, `//.env`, `/.env/`, `/.env~`) → 403 (WAF) / 404 = bersih. 16 varian cukup.
- Aset ber-versi (`config-v6.16.js`) → probe versi lama (`config-v6.10.js`, `testnet.<domain>`) =
  generasi kode lebih tua: sumber secret/RPC sisa/mode debug. (Di kasus nyata: bersih, tapi murah.)

## H. Aturan pelaporan sweep seperti ini (untuk user ini)
- Beri label rencana tes `a/b/c` dan simpan di berkas notes target — user menunjuk pekerjaan lewat
  label (mis. balasan "coba B" = item `b`).
- Tutup dengan kalimat eksplisit: "N probe, 0 temuan, temboknya = <gate>" + daftar apa yang tertutup.
- Sertakan pesan siap-kirim ke vendor (minta akses/kode uji + lapor temuan higienitas) dan tawarkan
  pivot ke kandidat PAID yang sedang parkir.
