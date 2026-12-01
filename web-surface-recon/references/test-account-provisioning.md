# Test-account provisioning + uji authz lintas-tenant

Dipakai saat: permukaan berbayar target hanya bisa dijangkau setelah login, dan policy program
MENGIZINKAN akun uji (biasanya: "use test accounts, tandai dengan plus-address `+secresearch`").
Resep ini teruji pada target SaaS Belanda (Laravel + Vue SPA + React Native mobile app), 2026-09.

## 0. Aturan aman (WAJIB dibaca sebelum daftar)
- Baca policy dulu. Kalau policy tidak menyebut akun uji → **tanya user**, jangan asumsi.
- Tandai identitas: plus-address (`nama+secresearch@domain`) atau inbox bertanda `secresearch`.
- **JANGAN** masukkan metode pembayaran (IBAN/kartu), kredensial nyata, atau data entitas pihak
  ketiga (KvK/VAT/alamat milik perusahaan nyata). Kalau form registrasi menuntut itu → STOP.
- Fitur uang yang menuntut "active membership + payment method" → **BLOCKED**, jangan bayar.
  Alternatif sah: minta akun uji ber-membership ke tim keamanan target (email program).
- Uji lintas-tenant HANYA antar dua akun uji milik sendiri (A vs B). Data tenant lain = larangan.

## 1. Temukan endpoint registrasi dari lazy-loaded chunk (SPA webpack)
1. Ambil HTML SPA → daftar `<script src>`; `app.js` memuat map route→chunk id (mis. `n.e(613)`).
2. Cari templat URL chunk di `app.js`: pola `"js/"+e+"."+{...}[e]+".js"` ⇒ nama file =
   `<chunkid>.<hash>.js`.
   PITFALL: meminta `<chunkid>.js` tanpa hash → CDN **403 AccessDenied**. Ambil hash dari map.
3. Grep chunk registrasi untuk: path aksi form, nama field, endpoint lookup (CoC/VAT), flag step.
   Contoh nyata: `POST /auth/register` dengan field
   `{name,email,password,locale,city,zip,street,house_number,country_id,coc,vat,collaboration,step}`.

## 2. Pelajari field wajib dari error validasi (tanpa membuat data)
- Laravel memandu: kirim body minimal → `422 {"message":"The country_id field is required.","errors":{...}}`
  → tambah field → ulangi (2–3 iterasi cukup). POST yang GAGAL validasi tidak membuat objek apa pun.
- Sebelum POST: `GET /sanctum/csrf-cookie`, lalu kirim header `X-XSRF-TOKEN` (nilai cookie
  `XSRF-TOKEN`, `urllib.parse.unquote` dulu).
- Di contoh target, `country_id=1` (NL) lolos tanpa coc/vat/alamat → akun jadi; response bocorkan
  objek user internal (id `us_…`, flag `administrator:true`, permission list).

## 3. Inbox disposable (pitfall nyata mail.tm)
- `GET https://api.mail.tm/domains` → pilih domain. **Bentuk respons tidak stabil**: dulu
  `{"hydra:member":[…]}` (JSON-LD), sekarang bisa **list polos** `[{"domain":…,"isActive":true}]`.
  Tangani keduanya (`doms.get("hydra:member") if isinstance(doms, dict) else doms`) — kode yang
  mengasumsikan dict gagal dengan `'list' object has no attribute 'get'` dan mencetak alamat `@None`.
- `POST https://api.mail.tm/accounts` **WAJIB header `Content-Type: application/json`**
  (default urllib = form-urlencoded → `401 Invalid credentials`, terlihat seperti kredensial salah).
- **`POST /accounts` mudah kena `429` (rate limit per-IP) — jangan buang waktu bikin inbox baru.**
  Pakai ulang inbox uji dari sesi/target sebelumnya: `POST /token {address,password}` dengan kredensial
  inbox lama → token baru, lalu `GET /messages`. Satu inbox mail.tm bisa dipakai lintas target
  (simpan alamat+password inbox di file target, mis. `_mailtm.json`, agar bisa dipakai lagi).
- Alamat yang diminta bisa dinormalisasi server (titik dibuang) → **pakai alamat yang DIKEMBALIKAN API**,
  bukan yang kamu minta, untuk login/`POST /token`.
- `POST /token {address,password}` → `Authorization: Bearer <id>`; `GET /messages`.
- Body pesan: field `html` bisa berupa **list** → `" ".join(...)` sebelum regex kode.
- Kode 6 digit: regex `\b\d{6}\b` atas `subject + text + html`.

## 4. Login dengan 2FA email (Laravel)
- `POST /auth/login` → 200 tapi `requires_2fa`/methods, belum sesi penuh.
- `POST /auth/2fa/resend` butuh body `{"method":"email"}` (tanpa itu: `422 The method field is required.`).
- Poll inbox → `POST /auth/2fa/verify` body `{"method":"email","code":"123456"}`.
- Cookie `trusted_device_token` muncul setelah verify (perangkat dipercaya).
- CATATAN: segera setelah `POST /auth/register` sesi biasanya **sudah aktif tanpa 2FA** → token/objek
  bisa dibuat langsung; 2FA baru muncul pada login berikutnya.
- Uji cepat 2FA bypass: sesi pra-2FA **tidak boleh** bisa memanggil `/api/*` (harus 401). Kalau 200 → temuan.

## 5. Token API untuk host API (setelah login)
- Cari form token di bundle (nama field + enum). Contoh: `POST /api/tokens`
  body `{name, type:[register|ecommerce|reservation|accounting], scopes:[giftcard-view|giftcard-issue|giftcard-redeem]}`
  → response berisi `{token, accessToken}`.
- Pakai di API publik: `Authorization: Bearer <token>` (dokumentasi target biasanya menyebut rate limit
  + header idempotency).

## 6. Matriks uji authz lintas-tenant (A vs B) — tulis hasil apa adanya
1. Baseline: sesi/token A → objek A = 200.
2. Serangan: sesi/token A → id objek B = harus 403/404.
3. Kontrol: tanpa identitas → 401.
4. Header scoping client-controlled (`X-<App>-Account` dari localStorage) → kirim tenant id asing
   = harus 403. (Tested clean pada target: divalidasi server-side di dashboard DAN API.)
5. BY-ID lintas-tenant (`/api/employees/<uid>`, `/api/companies/<id>`, `/api/entities/<id>`) → 403/404.
Contoh hasil BERSIH (0 temuan = hasil sah, bukan kegagalan):
`403 "Your company has no access to the specified webhook."`, `403 "…niet verbonden aan de
geauthenticeerde entiteit"`, `403 "Je staat niet geregistreerd als medewerker van Gifty"`,
`403 "An active membership is required for this action"`.
Endpoint admin & fitur berbayar: cek gating-nya (403 benar) dan catat mana yang BLOCKED.

## 7. Yang TIDAK boleh dilaporkan (fallback/stub)
- `405 "The POST method is not supported for route X. Supported methods: GET, HEAD."` = rute catch-all
  SPA, bukan API.
- Host/stub yang mengembalikan halaman **identik 200 untuk semua path** = landing stub (mis. gateway POS),
  bukan endpoint.
- `403 Web App - Unavailable` (Azure) = app mati, bukan temuan.
- Error handling quirk (mis. Nuxt proxy membungkus 404 backend jadi 500 JSON) = bukan temuan.

## 8. Pitfall bundle Hermes / React Native–Expo
- RN APK: logika di `assets/index.android.bundle` (Hermes bytecode, magic `hbc`).
- Ekstraksi "printable run" **MENGGABUNG** string bertetangga → pola palsu seperti
  `/v1/network/204windshield_defrost_auto` (glue dari fingerprint perangkat). JANGAN laporkan hasil glue.
- Pakai regex langsung pada byte mentah dengan charset ketat:
  `rb"/v1/[A-Za-z0-9/_\-]{2,45}"`, `rb"api/[A-Za-z0-9/_\-]{3,45}"`,
  `rb"https?://[a-z0-9.\-]*<domain>[^\s\"']*"`, `rb"<scheme>://[a-z]+"` (skema deep-link),
  `rb"oauth/client_id/redirect_uri/code_challenge"`.
- Manifest: `pyaxmlparser` di venv sekali pakai (`python -m venv axmlvenv` → `pip install pyaxmlparser`)
  → package/version, activities + intent-filter (skema deep-link `app://oauth` = redirect_uri OAuth,
  penanda AppAuth/OIDC), meta-data.
- `client_id` OAuth sering **tidak literal** di bundle (placeholder `<client-id>` disuntik saat build) →
  jangan habiskan waktu; cari di resource/manifest atau minta ke program.
- Endpoint OAuth Laravel Passport dikenali dari error `unsupported_grant_type` / `invalid_client`
  (`/oauth/authorize`, `/oauth/tokens/<client-id>`, `/oauth/user`).

## 9. Hemat request & jaga kesopanan
- Semua langkah di atas cukup <100 request. Gunakan jeda ±1 detik (policy target sering membatasi
  10 req/s dan melarang "automated scans and reports").
- Tulis skrip per-bagian lalu `cat` (host ini memotong tool-call panjang; verifikasi `wc -c`).
