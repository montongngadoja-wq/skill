# Email-based disclosure (lapor langsung via email)

Rutin: scan `https://<domain>/.well-known/security.txt` di daftar domain (live, bukan dari daftar orang lain).

```bash
for d in domain1 domain2 ...; do
  printf "%-22s " "$d"
  curl -sS -A "Mozilla/5.0" --max-time 12 "https://$d/.well-known/security.txt" | grep -oiE 'mailto:[^ ]+|Contact:.*' | head -2
done
```

PENTING: `security.txt` yang punya mailto BUKAN berarti programnya BAYAR. Kalau target hanya PAID, wajib cari bukti angka bayaran (dokumen bounty/BOUNTY.md), bukan cuma kontak.

## Kontak terverifikasi live 2026-09-30 (bayaran belum diverifikasi)
- across.to -> bugs@across.to
- lido.fi -> security@lido.fi
- yearn.fi -> security@yearn.finance
- vercel.com -> responsible.disclosure@vercel.com (juga HackerOne)
- linear.app -> security@linear.app
- posthog.com -> security-reports@posthog.com
- clerk.com -> security@clerk.dev
- proton.me -> security@proton.me
