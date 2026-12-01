#!/usr/bin/env python3
"""Generator akun uji Supabase via Web3 auth (Solana) — tanpa email.

Teruji live 2026-09-29 (target nava-social.app, 3 akun). Syarat: provider Web3
aktif di Supabase Auth (cek: GET /auth/v1/settings -> external.web3sol).
Kegunaan: akun uji untuk matriks audit non-partisipan (lihat skill
supabase-postgrest-audit, Fase 4-6). Akun uji = keypair segar; catat wallet +
user_id untuk disclosure di laporan.

Pemakaian:
    python supabase_web3_account.py --url https://<ref>.supabase.co --key <anon_key> \
        [--domain nava-social.app] [--statement "Sign in to Nava ..."] [--save out.json]

Catatan penting (salah baca umum):
- SIGNATURE dikode base64, BUKAN base58 (server menolak base58).
- Address wallet = base58 dari public key Ed25519.
- Pesan SIWS harus PERSIS format yang dibangun app (lihat bundle: host, statement,
  Version, URI, Issued At) — cek bundle target sebelum memakai default ini.
"""

import argparse
import base64
import datetime
import json
import os
import sys
import urllib.error
import urllib.request

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    sys.exit("butuh pustaka 'cryptography' (tersedia di venv hermes)")

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    z = 0
    for x in b:
        if x == 0:
            z += 1
        else:
            break
    return "1" * z + s


def siws_message(addr: str, domain: str, statement: str) -> str:
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    ts = ts.replace("+00:00", "Z").split(".")[0] + "Z"
    return "\n".join([
        f"{domain} wants you to sign in with your Solana account:",
        addr,
        "",
        statement,
        "",
        "",
        "Version: 1",
        f"URI: https://{domain}/",
        f"Issued At: {ts}",
    ])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="https://<ref>.supabase.co")
    ap.add_argument("--key", required=True, help="anon key (JWT eyJ...)")
    ap.add_argument("--domain", default=None,
                    help="domain SIWS (WAJIB samakan dengan bundle app)")
    ap.add_argument("--statement", default=None, help="statement SIWS (samakan bundle)")
    ap.add_argument("--save", default=None, help="path JSON untuk sesi")
    a = ap.parse_args()

    domain = a.domain or a.url.split("//", 1)[1].split(".")[0]
    statement = a.statement or f"Sign in to {domain.capitalize()} with your Solana wallet."

    seed = os.urandom(32)
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes_raw()
    addr = b58(pub)
    msg = siws_message(addr, domain, statement)
    sig = base64.b64encode(priv.sign(msg.encode())).decode()

    req = urllib.request.Request(
        f"{a.url}/auth/v1/token?grant_type=web3",
        data=json.dumps({"chain": "solana", "message": msg, "signature": sig}).encode(),
        headers={"apikey": a.key, "Content-Type": "application/json"},
        method="POST")
    try:
        r = urllib.request.urlopen(req, timeout=20)
        body = json.loads(r.read())
    except urllib.error.HTTPError as e:
        print(f"GAGAL: HTTP {e.code}: {e.read().decode(errors='replace')[:400]}")
        print("(cek: signature base64 bukan base58; domain/statement SIWS persis app;")
        print(" provider web3sol aktif di /auth/v1/settings)")
        return 1

    user = body.get("user", {})
    out = {
        "wallet": addr,
        "seed": seed.hex(),
        "user_id": user.get("id"),
        "access_token": body.get("access_token"),
        "refresh_token": body.get("refresh_token"),
    }
    print(json.dumps({k: (v[:48] + "..." if isinstance(v, str) and len(v) > 48 else v)
                      for k, v in out.items()}, indent=1))
    if a.save:
        with open(a.save, "w", encoding="utf-8") as f:
            json.dump(out, f)
        print(f"-> {a.save}")
    print("SEKALI PAKAI utk audit: catat wallet+user_id di laporan; jangan dipakai lg.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
