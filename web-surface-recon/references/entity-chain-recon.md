# Entity-Chain Unmasking + Harness HTTP Raw (recon tanpa browser)

Validasi kasus 2026-09-29 (nexon → NEX → Allin): `nexon.markets` = brosur statis
(nol API) → unmask jadi `n-exchange.io` (exchange live 53k user) → bundle JS →
backend `api.allinpro.com` → APK `com.exchange.allin` (vendor white-label asli
"Allin"). 73 endpoint terpetakan, 0 browser, 0 akun.

## Kapan dipakai
- Domain utama target = marketing statis (HTML polos, JS UI kecil, tanpa API).
- Semua recon harus via raw HTTP socket (tanpa computer_use/browser).
- Curiga white-label: brand ≠ pemilik backend.

## Urutan unmasking (terbukti)
1. **Sapu link resmi**: Linktree `__NEXT_DATA__` (abaikan link monetisasi linktree);
   preview channel Telegram publik `https://t.me/s/<channel>` (tanpa join) —
   pengumuman sering berisi domain app, deployment `.pages.dev`, domain partner.
2. **GitBook**: `<space>.gitbook.io/<doc>/llms.txt` = index halaman penuh;
   tambah `.md` di URL halaman = markdown bersih (tanpa parse HTML 1MB).
   Halaman "Product stage: live" vs "undecided/open parameters" membedakan
   mana yang benar-benar sudah dibangun.
3. **Forensik GitHub**: `git clone --no-checkout`, `git branch -a`,
   `git log --all --diff-filter=D --name-status` → file terhapus;
   `git show <commit>^:<path>` untuk recover. Commit "remove internal planning
   docs" = info internal yang bisa dipulihkan (LOW, bukti nyata).
4. **Bedah bundle**: base API sebagai assignment konstanta
   (`const YD="https://api.x.com"`), lalu SEMUA endpoint dari call-site helper
   request ber-template-literal:
   `re.findall(r'\w+\("(get|post|put|delete)",`([^`]+)`', src)`
   → kelompokkan per prefiks base-var (`${YD}/...`). Satu bundle Vite = 73 endpoint.
   Router frontend: grep `path:"..."` dekat `component:` (ungkap fitur grid/guess/OTC).
5. **Deteksi white-label**: fetch path sama di 2+ domain brand, bandingkan hash
   asset di `index.html`. Hash identik = satu deployment banyak brand front.
   Nama paket APK = **oracle vendor asli** (`com.exchange.allin` ≠ branding "NEX"
   → NEX itu rebrand, backend milik vendor lain = scope entity berbeda).
6. **APK Flutter**: endpoint biasanya TIDAK di `libapp.so` (di-inject runtime);
   `resources.arsc` → Firebase project id; `classes*.dex` → host. Cek rules
   Firestore/Storage via GET unauth: 404 = mati/terkunci (aman, bukan temuan).
   Placeholder `AIza...` di arsc = masked, bukan kunci.
7. **DNS pendukung**: DoH Cloudflare
   `https://cloudflare-dns.com/dns-query?name=<name>&type=<RR>` header
   `Accept: application/dns-json` untuk TXT/MX/NS + brute subdomain (list kurasi
   ~60 cukup). MX `privateemail.com` = email Namecheap, bukan server sendiri.
8. **Wayback CDX**: ⚠️ subdomain mati di CT/CDX bisa cuma halaman **parking
   domain** (Bodis: `adblockkey`, `parking.bodiscdn.com`, script iklan) dari
   pemilik domain sebelumnya — cek body arsip dulu sebelum invest.
9. **robots.txt** baris Disallow (`/api/*`, `/v2/*`, `/web/api/v1/*`) =
   konfirmasi gratis struktur route backend.

## Probe pasif aman pra-otorisasi
- GET unauth endpoint publik (`/v2/common/configs`, `get_web_info`).
- GET unauth endpoint PRIVAT untuk konfirmasi gerbang auth tertutup
  (`{"code":11011,"msg":"Please login again"}` = PASS, bukan temuan).
- CORS: `Access-Control-Allow-Origin: *` TANPA `Allow-Credentials` = **bukan
  vuln** (browser tak melampirkan Authorization/cookie cross-origin).
- WS: handshake manual A/B dengan/tanpa Origin. **403 setelah beberapa handshake
  = rate-limit per-IP AKTIF → langsung mundur** (kontrol jalan = sinyal stop).

## Scope gate platform finansial live (target lobby informal)
Recon pasif boleh; **BERHENTI sebelum registrasi akun / test aktif flow auth di
exchange/wallet/KYC live** kecuali otorisasi eksplisit mencakup entitas ITU.
Lobby situs marketing ≠ otomatis mencakup exchange saudara (entitas legal beda,
dana user nyata). Urutan aman saat user diam: selesaikan recon pasif → tulis
`RECON_<TARGET>_<tgl>.md` → draft email konfirmasi scope (kirim di thread lobby
yang ada) → draft konteks program (simpan ke `program_context\<slug>.txt` hanya
setelah konfirmasi user) → tanya scope SEKALIS; tanpa jawaban 60m → parkir aman.

## Pitfall harness raw HTTP
- Request line WAJIB diawali `/` — href relatif hasil scrape (`js/main.js`)
  tanpa `/` → 400 membingungkan.
- `open(path, encoding="utf-8", errors="replace")` — arg posisi setelah keyword
  = SyntaxError; harus `errors=`.
- `Accept-Encoding: identity` = trik agar tak perlu decode gzip/brotli.
- Cap `maxbytes` — bundle bisa 2.75MB; APK 32MB unduh via `curl` background.
- TLS cert SAN: `getpeercert(binary_form=True)` + `cryptography.x509` →
  SAN/issuer/validity; SNI via `server_hostname`.
