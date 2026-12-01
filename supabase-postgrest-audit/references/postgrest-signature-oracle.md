# Probing a Supabase/PostgREST backend whose schema you cannot see

Terbukti 2026-09-30 pada target Supabase-backed (gacha/web app, `sb_publishable_*` key di
`config.js` client). Urutan dari paling murah, semuanya read-only:

## 1. OpenAPI dulu (schema dump gratis)
```bash
curl -sS "$SB/rest/v1/" -H "apikey: $K" -H "Accept: application/openapi+json" -w " [%{http_code}]"
```
- `200` → seluruh daftar tabel + kolom + signature RPC bocor ke anon. Ini temuan/rute tercepat.
- `401 {"message":"Secret API key required"}` → **hardened**, schema tertutup. Jangan buang waktu di sini;
  lanjut ke oracle di bawah. (Ini postur BENAR, bukan temuan.)

## 2. Signature oracle lewat hint PostgREST
POST RPC dengan nama parameter yang sengaja salah:
```bash
curl -sS -X POST "$SB/rest/v1/rpc/ps_public" -H "apikey: $K" -H "Content-Type: application/json" \
  -d '{"p_bogus":1}'
# -> PGRST202 ... hint: Perhaps you meant to call the function public.ps_public(p_week)
```
Nama argumen asli langsung ketemu, **tanpa akun**. Berlaku untuk fungsi ber-parameter tunggal.
Untuk dispatcher multi-param, PostgREST tidak memberi hint → ambil dari bundle client
(`rpcRequest('ps_action', {p_action, p_payload})`).

## 3. Grant oracle (siapa boleh memanggil apa, masih tanpa akun)
| Respons | Arti | Tindakan |
|---|---|---|
| `200` + data | callable oleh `anon` | cek apakah datanya memang publik |
| `401 42501 permission denied for function` | fungsi ADA, hak akses hanya `authenticated` | postur bagus → butuh akun uji |
| `404 PGRST202` | nama tak ada ATAU signature tak cocok | pakai oracle #2 |
| `500` + stack Postgres | error mentah bocor | temuan info-leak ringan |

## 4. Validasi input: cek error-nya milik aplikasi, bukan Postgres
```bash
-d '{"p_week":-1}'   # -> {"code":"P0001","message":"Invalid week."}
```
`P0001` + pesan manusia = validasi ada di dalam fungsi (bagus). Kalau yang muncul `22P02`/`42703`
atau pesan `Postgres`/`pg_` mentah, itu indikasi validasi tidak ada / info leak.

## 5. Storage & realtime
```bash
curl -sS "$SB/storage/v1/bucket" -H "apikey: $K" -H "Authorization: Bearer $K"   # [] = RLS menyembunyikan
curl -sS -o /dev/null -w '%{http_code}\n' "$SB/storage/v1/object/public/<bucket>/" # 400 = bukan bucket publik
```
CSP `connect-src https://<ref>.supabase.co wss://<ref>.supabase.co` = bukti backend + realtime dipakai;
channel realtime yang publik bisa membocorkan row payload → uji setelah dapat akun.

## 6. Yang BUKAN temuan di kelas ini
- `anon`/`sb_publishable_*` key di file config client → **public by design**.
- OpenAPI 401, bucket list `[]`, bucket non-publik, `security.txt` 404, `robots: Disallow: /`.
  Catat sebagai fakta postur saja.

## 7. Di mana bug-nya biasanya benar-benar ada
API gaya dispatcher (`p_action` + `p_payload`, satu fungsi per domain: `ps_action`, `ps_missions`,
`ps_review`, `ps_social`, `ps_profile`) → yang diuji setelah punya akun:
1. **Authorization per aksi**: aksi khusus moderator/admin (approve/reject/flag) dipanggil user biasa.
2. **IDOR dari payload**: aksi menerima `user_id`/`owner`/`id` dari body, bukan dari JWT.
3. **Klaim reward**: aksi claim/complete yang mempercayai field payload (mass assignment) atau tak
   memverifikasi bukti (mis. bucket mission-proof).
4. **Cek kepemilikan hanya di client**: pola `if (owner !== authUser?.id) throw new Error(...)` di bundle
   = sinyal kuat server mempercayai parameter; uji dengan mengganti param itu.
5. Ekonomi/gacha: pastikan undian & pembayaran ditentukan server, bukan client.

## 8. Mining bundle minified (grep gagal, pakai Python)
Bundle minified = satu baris raksasa; `grep -oE '.{150}pattern'` sering meleset dan regex panjang
kepotong. Pola yang bekerja: ekstrak literal & call site dengan Python (`re.finditer`), mis.
`rpcRequest\((.{0,260})` untuk memulihkan wrapper + signature, dan `['"]([a-z][a-z0-9_]{3,38})['"]`
untuk inventaris nama aksi/tabel. Script siap pakai: `scripts/mine_rpc_calls.py`.
