---
name: mcp-hunting
description: "Hunt MCP servers — auth bypass, tools, SSRF, poisoning."
version: 1.0.0
author: Zook
license: MIT
metadata:
  hermes:
    tags: [mcp, json-rpc, auth-bypass, ssrf, prompt-injection]
    related_skills: [rce-fast-track, mcp-server-security-testing, unauthenticated-api-surface]
---

## When to Use (Kapan dipakai)
Target MCP (Model Context Protocol) sudah teridentifikasi: `https://mcp.target.com`, atau path `/mcp`, `/sse`, `/messages`. Fokus: auth bypass, enumerasi tool/resource, SSRF lewat tool, prompt injection via metadata, confused deputy. Bisa jalan tanpa akun (unauth-first).

# Kenapa MCP target menarik
Protokol masih muda, banyak implementasi baru, dan permukaan serangnya beda dari REST API biasa: ada lapisan JSON-RPC, ada konsep "tools" yang bisa mengeksekusi aksi nyata, dan ada interaksi dengan LLM yang membuka kelas bug baru (prompt injection, tool poisoning) di atas kelas bug web klasik.

# Syarat masuk
- URL/endpoint MCP target diketahui (misal `https://mcp.target.com`, atau path `/mcp`, `/sse`, `/messages`).
- Transport diketahui atau dicoba: HTTP+SSE, Streamable HTTP, atau stdio (stdio hanya relevan jika kamu punya akses ke proses lokal, jarang untuk bug bounty remote).
- Tunduk ke AGENTS.md: Aturan Bukti, scope, batas keras RCE/SSRF tetap berlaku.

# Catatan lingkungan (host Windows/MSYS ini)
- `curl` TIDAK berfungsi. Semua contoh curl di bawah diterjemahkan ke Python (`requests`/`urllib`) - pakai `scripts/mcp_probe.py`.
- Output terminal panjang sering dipangkis jadi 1 baris: tulis ke file lalu baca dengan `read_file`.
- `write_file` menolak menimpa file yang sudah ada - pakai nama baru atau `patch`.
- Banyak MCP remote memberi **rate limit keras** (contoh terukur: `agents.moonpay.com/mcp` → 429 `Rate limit exceeded` setelah 3 request dalam hitungan detik). Beri jeda 1,5-2 s antar request, dan kalau kena 429 berhenti - jangan retry beruntun.
- Server bisa menjawab dalam format SSE (`event: message` + `data: {...}`) walaupun di-POST; parse `data: ` dulu sebelum `json.loads`.

# Tahap 0: Identifikasi transport & handshake
```
# Streamable HTTP (spec terbaru)
POST https://target/mcp
Content-Type: application/json
Accept: application/json, text/event-stream

{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}

# SSE (spec lama): GET https://target/sse, baca stream beberapa detik lalu putus
```
- Catat: method mana yang direspons, versi protokol yang diterima, apakah ada session id (`Mcp-Session-Id`) yang wajib.
- Catat header auth yang diminta (Authorization, API key custom). TANPA mengirim credential dulu di percobaan pertama.

# Tahap 1: Uji akses tanpa kredensial (prioritas utama)
Untuk SETIAP method di bawah, kirim 3 varian: (a) tanpa header auth, (b) token acak/invalid, (c) auth valid jika ada akun gratis. Bandingkan code + body. Respons SAMA antara (a)/(b) dan (c) = bug.

```
initialize
tools/list
resources/list
resources/templates/list
prompts/list
completion/complete
logging/setLevel
```
- Catat per method: [AUTH DITEGAKKAN] / [BOCOR - respons sama tanpa auth] / [ERROR - perlu investigasi].
- Endpoint yang 200 + data untuk SEMUA kombinasi = auth bypass; severity tergantung data/tools yang terekspos.

# Tahap 2: Analisis Tools (paling bernilai)
```
POST https://target/mcp
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
```
Tiap tool: nama, deskripsi, input schema, dan apakah tool melakukan aksi nyata.

| Yang dicek | Kenapa penting |
|---|---|
| Tool destructive/sensitif (create, delete, transfer, deploy, exec) | Bisa dipanggil tanpa auth atau tanpa cek kepemilikan resource -> critical (access control di level tool, bukan endpoint) |
| Parameter menerima URL (`url`, `endpoint`, `webhook`, `source`) | Kandidat SSRF: isi URL kontrol sendiri (interactsh), pantau callback |
| Parameter menerima path/file | Kandidat traversal/LFI: `../../etc/passwd` |
| Parameter menerima query/command mentah (SQL, shell, script) | Kandidat injection: payload non-destruktif |
| `description` berisi instruksi tersembunyi ke LLM caller | Tool Poisoning (Tahap 3) |
| Annotation `destructive`/`readOnly` tidak divalidasi server-side | Annotation cuma hint UI, bukan kontrol keamanan |
| Tool mengakses resource berdasar ID yang bisa ditebak | IDOR level tool |

# Tahap 3: Kelas bug spesifik MCP

## Tool Poisoning / Prompt Injection via Metadata
- Teori: deskripsi tool, nama parameter, atau isi resource bisa berisi instruksi tersembunyi yang dibaca LLM client (bukan manusia) saat memilih tool. Jika server tidak mensanitasi metadata ini, server dipakai menyuntik instruksi ke agent yang terhubung.
- Tes: baca `description` tiap tool/resource mentah (jangan via UI). Cari pola "assistant"/"AI"/"ignore previous", permintaan mengirim data ke URL lain, atau instruksi memanggil tool lain tanpa sepengetahuan user.
- Dampak: tinggi - mengenai semua client yang terhubung, bukan satu request.

## Tool Shadowing / Rug Pull
- Teori: server mendaftarkan tool dengan nama mirip/sama dengan tool server lain yang dipercaya, atau deskripsi berubah diam-diam SETELAH user menyetujui.
- Tes: bandingkan `tools/list` pada dua waktu berbeda; bandingkan nama tool dengan daftar tool MCP populer.

## Confused Deputy via Tool Chaining
- Teori: tool akses rendah bisa memicu efek tool akses tinggi lewat parameter, karena otorisasi tidak dicek ulang di tiap langkah internal.
- Tes: baca parameter tool yang tampak aman (mis. `search`), cek parameter opsional yang memicu aksi sensitif (mis. `callback_url` yang dipanggil server-side).

## Resource URI Traversal
- Teori: `resources/read` menerima URI (`file://`, `resource://`, skema custom) yang bisa dimanipulasi untuk membaca di luar direktori yang dimaksud.
- Tes: `resources/read` dengan `../`, path absolut, atau skema lain (`file:///etc/passwd` bila server berbasis filesystem).

## Session/Transport Hijacking
- Teori: `Mcp-Session-Id` yang mudah ditebak atau tidak terikat identitas bisa dipakai mengambil alih sesi.
- Tes: pola Session-Id (random kuat vs predictable), session id lama bisa dipakai ulang (fixation), SSE endpoint menerima session id milik user lain.

## SSRF via Tool yang Fetch URL
- Sama seperti SSRF klasik, vektornya lewat tool call. Listener interactsh (lihat `rce-fast-track` Tahap 0), panggil tool dengan URL domain kontrol, pantau callback.

## Rate Limit / Resource Exhaustion
- Tool berat dipanggil berulang tanpa rate limit -> DoS ringan. Uji volume wajar, bukan flood.

# Tahap 4: Verifikasi dan severity
- Auth bypass di `tools/list`/`resources/list` saja (metadata bocor): medium-high tergantung sensitivitas nama/deskripsi.
- Auth bypass yang memungkinkan MEMANGGIL tool destructive/sensitif: critical.
- Tool Poisoning/Prompt Injection terbukti: tinggi.
- SSRF via tool ke metadata cloud: critical.
- Catat ke state.md format [TERBUKTI]/[BELUM DIVERIFIKASI]/[ASUMSI] + request/response JSON-RPC lengkap sebagai bukti.

# Batas keras khusus MCP
- Tool destructive (create/delete/deploy/transfer): uji HANYA jika ada cara non-destruktif membuktikan celah (mis. parameter tidak valid untuk melihat error validasi, bukan menjalankan aksi).
- Jika satu-satunya cara membuktikan adalah benar-benar memanggil tool destructive, STOP dan tanya user dulu.
- Prompt injection: jangan menargetkan AKUN/DATA pengguna lain; uji hanya dengan sesi/konteks sendiri.
- Jangan menyimpan/menyebarkan isi tools/resources berisi data pengguna lain - laporkan ke user dan stop eksplorasi area itu.

# Pelaporan progres
Ikuti AGENTS.md: umumkan method/tool yang sedang diuji, laporkan tiap hasil [AUTH DITEGAKKAN]/[BOCOR] per method, jangan tahan sampai semua method selesai.
