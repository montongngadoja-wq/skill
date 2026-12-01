---
name: finding-severity-adjudication
description: "Use when a finding's severity tier is contested."
version: 1.0.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [bug-bounty, triage, severity, validation, evidence, llm-verdict]
---

# Adjudikasi Tier Temuan (severity contested / verdict validator berubah-ubah)

## When to Use
- Severity/tier sebuah temuan diperdebatkan: "ini High atau Critical?", "masa cuma Low?".
- Verdict model validator **berubah-ubah** untuk temuan yang sama.
- Temuan beririsan dengan isu yang sudah didokumentasikan program (known issue / "residual") dan kita
  perlu memutuskan: temuan baru, atau residu yang tidak dibayar.
- Sebelum menulis klaim severity di laporan bounty.

Aturan dasar: **tier ditentukan oleh rubrik program + teks primer, bukan oleh klaim kita, bukan oleh satu
verdict LLM.** Semua angka/kutipan yang dipakai wajib verbatim dari sumber (baris dokumen, baris kode).

## Prosedur

### 1. Kumpulkan teks primer DULU (sebelum berdebat)
| Sumber | Yang diambil |
|---|---|
| Tabel rubrik reward program (BOUNTY.md / program page) | kutipan **definisi tiap tier**, termasuk tier bawah |
| Dokumen isu yang sudah diketahui (SECURITY.md, prior audit) | baris isu yang paling dekat dengan temuan kita |
| Komentar kode yang menyatakan **intent** (`@dev`/komentar fungsi) | kalimat yang menunjukkan perilaku itu sengaja/diharapkan |
| Test suite vendor untuk area itu | apa yang **diuji** dan (lebih penting) apa yang **tidak diuji** |
| Policy/FAQ program | kalimat yang mendahului kasus kita (mis. "…, is a finding") |

Cakupan test vendor adalah bukti kuat: kalau skenario kita tidak pernah diuji, itu celah nyata — jangan
langsung menyimpulkan "berarti tidak dianggap masalah", tapi jangan juga diam-diam melewatkannya.

### 2. Uji definisi rubrik tier BAWAH (tes paling tajam)
Kutip definisi Low dan Medium dari program, lalu cek apakah kasus kita cocok:
- Low biasanya "tanpa jalur kerugian" → kalau **ada** jalur kerugian, Low **tidak tersedia**.
- Medium biasanya "griefing yang merugikan orang lain **tanpa menguntungkan penyerang**" → kalau penyerang
  **untung**, Medium **tidak tersedia**.
Kalau keduanya tidak tersedia, tangga rubrik menunjuk High/Critical. Kalau kasus kita justru cocok dengan
definisi tier bawah → kita yang overclaim; turunkan klaim (kredibilitas lebih berharga dari satu tier).

### 2b. Cek PRASYARAT (gating) tiap baris rubrik — bukan hanya dampaknya
Baris rubrik biasanya punya **kata pembuka bersyarat** yang terpisah dari dampaknya. Baca ulang kalimatnya dan
tanyakan: *siapa yang harus beraksi agar dampak itu terjadi?*
Contoh nyata (priors/StockVault, hasil vendor 2026-10): dampak temuan = persis baris Critical (*"stock
deposited in the stock vault can be taken other than by a default of its own position's loan"*), **tetapi**
baris itu mensyaratkan **"no privileged key"** — sementara trigger-nya butuh `adminBurn` milik issuer (kunci
istimewa) → baris Critical tertutup, tier wajib turun (vendor: Medium).
Konsekuensi praktis: sebelum menulis klaim, buat dua kolom — **dampak** vs **prasyarat** — dan hanya klaim
tier yang prasyaratnya terpenuhi. Dampak cocok tapi prasyarat gagal → klaim tier bawah + paragraf argumen.

### 2c. Pakai isu terdokumentasi terdekat sebagai ANCHOR tier
Vendor tidak menilai dari nol: mereka mengukur jarak ke **known-issue terdekat yang sudah punya tier**.
Kasus priors/StockVault: SV-4 (trigger sama — burn yang kerugiannya jatuh ke depositor salah) = **Low**;
temuan kita dinilai "melangkah lebih jauh" (depositor yang membayar bahkan belum ada di vault saat burn)
→ **Medium**, tepat di atas SV-4. Framing yang menang bukan "ini Critical karena dampaknya", melainkan
"ini lebih jauh dari SV-N karena <perbedaan terukur>".

### 3. Cari kalimat policy yang mendahului kasus kita
Program sering menulis sendiri batasnya (contoh nyata: *"moving a depositor's tokens without a default, is
a finding."*). Kutipan ini mengalahkan argumen kita — **masukkan ke laporan** supaya vendor mengadili dengan
teksnya sendiri, bukan dengan klaim kita.

### 4. Verdict LLM: laporkan sebaran, bukan satu putusan
Validator yang sama bisa balas `Critical → High → High → Low → High` untuk temuan identik. Dua sebab:
framing brief menyeret penilaian, dan verdict ber-cache mirip bisa diputar ulang (tampak "stabil" padahal
model tak dipanggil).
- **Brief netral**: kosongkan baris klaim severity, ganti dengan "Tugasmu: TENTUKAN tier menurut rubrik
  program." Paksa panggilan baru (`--force`) supaya cache tidak mengembalikan verdict lama.
- Laporkan ke user: sebaran + mana yang paling objektif + kenapa (biasanya yang netral & paling banyak bukti).
- Jangan menyebut satu verdict sebagai kebenaran, dan jangan pakai verdict sebagai bukti teknis.

### 4b. Kalau satu sesi menghasilkan verdict BERLAWANAN, jangan pilih yang tertinggi
Terukur 2026-10-18 (Kubernetes H1, artifact-bucket disclosure): satu validator, satu sesi,
empat jawaban — `High` → `Medium 5.3` → `High 7.3` → **`C:L` (Medium)**. Penyebabnya bukan model
"tidak stabil" secara acak, tapi **urutan framing**:
- Jawaban `High` pertama keluar SEBELUM fakta kunci (token sudah expired saat dipublikasikan)
  diberi bobot.
- Jawaban `High 7.3` keluar SETELAH kita menantang dengan argumen struktural ("pola berulang,
  censor tak bisa menutup, endpoint+CA hash tak pernah expired"). Model menaikkan tier karena
  **risiko masa depan**, bukan karena dampak yang terbukti.
- Jawaban `C:L` keluar saat diminta devil's-advocate murni: "token expired memberi nol akses;
  CA hash itu metadata public-key; endpoint+region cuma topologi."

Aturan yang dipakai: **tier = jawaban yang bertahan saat dampak dibatasi ke fakta yang TERBUKTI**,
bukan rata-rata, bukan yang tertinggi. Cara memaksanya keluar: minta verdict dengan format
"sebut satu nilai (C:L atau C:H), satu paragraf alasan" dan larang preamble — jawaban panjang
cenderung melunakkan kesimpulan. Lalu tulis kenaikan tier sebagai **paragraf bersyarat**
("C:H/7.5 hanya bila window kredensial-hidup didemonstrasikan"), bukan sebagai klaim severity.

Konsekuensi praktis: klaim `High` yang bertumpu pada `C:H` sementara validator sendiri menyatakan
`C:L` untuk fakta yang sama = overclaim yang bisa dibongkar triager dengan satu kalimat.

### 4c. Aritmetika CVSS adalah gerbang, bukan detail
Sebelum memperdebatkan tier, hitung skornya. Jalankan `scripts/cvss31.py` di skill
`bug-bounty-reporting` (formula resmi + aturan Roundup). Terukur: vektor
`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L` pernah ditulis sebagai **8.7** padahal bernilai **9.4** —
kesalahan ini bukan cuma malu, tapi menaikkan klaim di atas bukti. Dan sebaliknya: skor yang
benar untuk `C:L` (5.3) memaksa kita menulis Medium walau narasinya terdengar dramatis.

### 5. Pass ADJUDIKASI saat verdict jatuh tidak menguntungkan
Bukan menyerah, bukan berdebat tanpa bukti. Susun brief adjudikasi berisi:
1. **Dua bacaan sejajar**: (a) bacaan kita, (b) bacaan pemilik program.
2. **Teks primer verbatim**: baris dokumen known-issue, tabel rubrik tier, komentar intent kode, cakupan test.
3. **Pertanyaan either/or eksplisit**: "(a) perilaku terdokumentasi → Low/tidak dibayar, atau (b) jalur /
   akibat yang TIDAK tercakup / bound yang lebih besar → tier berapa?" Minta validator menyebut teks yang
   jadi dasar jawabannya.
Terbukti membalik `REJECTED/Low` → `APPROVED/High` dengan bantahan beralasan (bukan karena desakan).

### 6. Pisahkan "tier" dari "policy residual"
"Residual dari isu yang sudah didokumentasikan" = keputusan **policy**, sering **tidak dibayar**, bukan tier
rendah yang dibayar. Sampaikan persis begitu ke user:
- `Low/Informational` = **kredit publik, tanpa payout** — jangan pernah dijual sebagai "Low $250".
- Sisa risiko disebut di depan: vendor tetap bisa membacanya sebagai residu → kemungkinan kredit saja.

### 7. Bila klaim vs verdict netral berbeda
Klaim di laporan = verdict netral. Tier yang lebih tinggi tetap boleh masuk sebagai **paragraf argumen
berlabel** ("Critical arguable karena …"), bukan sebagai klaim severity.

## Pitfalls
- **Jangan menyerahkan penentuan tier ke klaim sendiri.** Kalau brief menulis "Critical", validator cenderung
  membenarkan; itu bukan validasi.
- **Jangan menyamakan cache-hit dengan stabilitas.** Verdict sama dua kali bisa berarti model tidak dipanggil.
- **Jangan menaikkan tier karena "risiko masa depan".** "Pola ini berulang tiap run, suatu saat bisa
  mempublikasikan kredensial hidup" adalah argumen REMEDIASI (kenapa harus diperbaiki), bukan argumen
  severity (apa yang sudah bocor). Pisahkan keduanya secara eksplisit di laporan.
- **Jangan mengklaim dampak yang jalurnya belum ditelusuri.** Contoh nyata: token join = identitas node;
  Secret kredensial cloud ada di management cluster, bukan workload cluster; node authorizer membatasi
  baca Secret. Tulis "potensi, belum diuji" — bukan fakta.
- **Jangan pakai durasi proses sebagai durasi kredensial.** Job berjalan 84 menit ≠ token valid 84 menit.
  Ambil validity dari log refresh (`oldExpiration`/`newExpiration`), dan kalau capture log berakhir lebih
  awal, tulis "unknown" untuk periode sesudahnya.
- **Jangan pakai "jumlah run" sebagai bukti.** 3 dari 5 run bilang High ≠ benar; buktinya teks + test.
- **Kalau validator memotong jawaban di tengah kalimat**, jangan mengulang prompt yang sama. Pecah jadi
  micro-question yang berdiri sendiri (satu fakta → satu pertanyaan → satu verdict), dan kalau kalimat
  kunci tetap terpotong, ulangi HANYA pertanyaan itu dengan format "jawab maksimal N kata, verdict dulu,
  tanpa preamble". Verdict yang terpotong tepat sebelum kesimpulan adalah alasan paling umum kenapa
  sesi terasa "tidak konklusif".
- **Jangan lupakan coverage negatif.** Hasil "ternyata aman / terdokumentasi" tetap ditulis; laporan yang
  menunjukkan coverage bernilai di mata vendor dan melindungi kredibilitas.
- **Jangan menaikkan tier dengan argumen kondisi hidup yang belum diukur** (mis. "kalau ada dana live").
  Ukur dulu (cek on-chain/DB), baru sebut: kondisi tidak terpenuhi → klaim tetap yang netral.

- **Jangan klaim tier yang prasyaratnya gagal.** Impact-cocok ≠ tier-terpenuhi. Contoh: baris mensyaratkan
  "tanpa kunci istimewa" sementara trigger temuan butuh kunci issuer/owner/relayer → tier di bawah baris itu.
- **Jangan bundel hipotesis cadangan yang belum terbukti dampaknya.** Vendor mengadili tiap hipotesis
  satu-per-satu; yang lemah dijawab "intended" / "not a separate finding" dan hanya mengencerkan kredibilitas
  temuan utama. Sertakan cadangan hanya bila ada batas dampak terukur (test yang revert/PASS, angka konkret).
- **Expect vendor mempublikasikan alasan mereka beserta kreditmu** (dan memperbaiki lebih dulu). Itu hasil
  bagus: tujuan laporan adalah membuat **teks vendor sendiri** yang memutuskan, bukan klaim kita.

## Referensi
- `references/rubric-gating-privileged-trigger.md` — **hasil akhir nyata** dari aturan 2b/2c: kutipan
  verbatim balasan vendor (impact diakui = baris Critical, tapi prasyarat "no privileged key" gagal →
  Medium, di-anchor satu tier di atas known-issue SV-4), status payout ($250 USDG, fix sudah live di
  implementasi baru, kredit diumumkan), dan cara menjawab permintaan alamat pembayaran dengan aman.
- `references/priors-stockvault-2026-09-30.md` — kasus lengkap: 5 run validator, kutipan rubrik & policy,
  resep brief netral vs brief adjudikasi, hasil akhir klaim High.
- Skill terkait (milik user, agen tidak boleh mengubah): `web3-triage-report` (matriks triage & contoh laporan),
  `bb-pipeline-recon-validasi` (pipeline recon→validasi + `validate_finding.py`). Kalau salah satu perlu
  diperbarui, sarankan `hermes curator adopt <nama>` ke user.
