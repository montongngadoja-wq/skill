# SSR app (Nuxt/Next) API mining + uji authorization non-destruktif

Lanjutan `js-api-surface-mapping.md` — file itu untuk app single-router statis.
File ini untuk app yang di-render server (Nuxt 3 / Next), di mana panggilan API
sering terjadi **server-side** sehingga tidak terlihat di chunk klien.

## 1. Chunk-mining harus dari HALAMAN yang tepat
- Chunk dari homepage hanya memuat endpoint PUBLIK.
- Panggilan auth/login/register/basket hidup di chunk HALAMAN ITU (`/register`,
  `/login`, `/account`).
- Ambil daftar: `grep -oE '/_nuxt/[A-Za-z0-9_.-]+\.js' register.html | sort -u`
- Unduh dengan jeda (`sleep 0.15`) — sopan, bukan scan.
- Kalau `/api/...` NIHIL di chunk homepage, JANGAN simpulkan tidak ada API —
  pindah ke chunk halaman terautentikasi dulu.

## 2. Nuxt 3 spesifik
- HTML memuat `<script id="__NUXT_DATA__">` = state SSR lengkap -> field data,
  key cache, config. Ekstrak dengan regex `id="__NUXT_DATA__"[^>]*>(.*?)</script>`
  lalu `json.loads`. Sering langsung mengungkap fitur/endpoint.
- SSR memanggil API **server-side** -> path-nya tidak ada di chunk klien. Cari
  variabel base URL: `grep -ohE 'apiBase[^,;}]{0,90}'` -> dapat bentuk
  `https://api-<env>.<domain>/api/v1`. Cari juga pola auth:
  `grep -ohE '(auth/[a-z-]+|register|login|forgot-password|impersonation)' *.js | sort -u`
  (pernah mengungkap `/auth/exit-impersonation` + seluruh rute `/admin/*`).
- `/_ipx/` = Nuxt Image optimizer -> vektor SSRF klasik. 404 = vektor itu mati.
- Manifest `/_nuxt/builds/meta/*.json` sering 404 di produksi — jangan berasumsi.

## 3. Uji authorization TANPA akun (non-destruktif)
Prinsip: **kirim request yang PASTI gagal validasi, lalu baca status code-nya.**
- GET endpoint admin tanpa token -> 401/403 = terlindungi; **200 = broken access
  control** (kritis).
- POST/PUT endpoint tulis dengan body `{}` ->
  404 (route tidak ada) / 401-403 (auth ditegakkan) /
  **400-422 (LOLOS AUTH, kena validasi = TEMUAN)**.
- Uji metode ke route GET-only: POST/PUT/PATCH/DELETE -> 404 = metode tidak
  didefinisikan. **Bukan** bukti apa pun soal auth.
- JANGAN menjalankan aksi ber-efek-samping (bulk-credit, transfer, withdraw).
  Cukup sampai status code — nol perubahan state.

## 4. Uji integritas verifikasi token/JWT
Non-destruktif; cukup endpoint read-only (`/auth/me`):
- `Bearer garbage` -> kalau pesan error berubah dari "No token provided" menjadi
  "Invalid token", server memang mengurai JWT (bukan cookie-only).
- Varian yang diuji: `alg:none` (2 segmen), `alg:none` + signature kosong
  (3 segmen), `alg:None` (kapital), `alg:HS256` + signature kosong.
- Semua 401 = verifikasi benar. Ada yang 200 = **kritis (auth bypass)**.

## 5. Uji pembuktian FP yang WAJIB dijalankan lebih dulu
- **Catch-all**: request path NGAWUR dulu; bandingkan ukuran + MD5 body. Kalau
  ≈ sama dengan path "yang ada" -> itu fallback, bukan halaman nyata.
  (Terbukti: "halaman bounty" produk A balas 200 seukuran path ngawur.)
- **Output terpotong != bukti**: JANGAN klaim kebocoran dari potongan teks.
  Baca field LENGKAP dulu.
- **Disclosure tanpa impact** (UUID internal, detail `/health`, config publik,
  statistik agregat pool) -> catatan kerja, bukan temuan.

## 6. Batas laju
Banyak program melarang scan otomatis / brute force ("go easy on the demo").
Untuk membuktikan race condition, 2-3 request paralel sudah cukup — jangan 500.
