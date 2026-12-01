#!/usr/bin/env python3
"""Decode a Solana legacy transaction to answer ONE question:

        WHO has to sign this, and where does the money go?

Use it on base64 transactions handed back by an unauthenticated builder endpoint
(claim / airdrop / vesting / swap APIs) BEFORE you consider it a finding. An unauth
endpoint that returns an UNSIGNED tx whose only required signer is the queried wallet
is by design -- the signature contract is the security control, and it is provable
without submitting anything.

Usage
-----
  # decode a base64 blob (arg or file)
  python decode_solana_legacy_tx.py "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAA..."
  python decode_solana_legacy_tx.py @tx.b64

  # ask the endpoint itself and decode EVERY tx it returns (read-only POST)
  python decode_solana_legacy_tx.py --endpoint https://host/api/claim --wallet <PUBKEY>
  python decode_solana_legacy_tx.py --endpoint https://host/api/claim --wallet-file wallets.txt

Interpreting the output
-----------------------
  signature slots      : number of signatures the tx carries
  all-zero signature?  : True  -> UNSIGNED, waiting for a signer
  required signatures  : 1     -> exactly one signer needed
  fee payer (key #0)   : must be a signer; if it == the queried wallet, only the
                         wallet owner can even pay for / relay this tx
  ix program + accounts: identify the instruction; then follow up with
                         getAccountInfo on the non-wallet accounts to learn who
                         OWNS the destination (owner's own ATA => no theft).

Follow-up calls this script deliberately does NOT make (do them by hand):
    POST <rpc> {"jsonrpc":"2.0","id":1,"method":"getAccountInfo",
                "params":["<account>",{"encoding":"jsonParsed"}]}
    # token account -> data.parsed.info.owner is who really receives the funds
"""

import argparse
import base64
import json
import subprocess
import sys
import time

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126"


def b58(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = ALPHABET[r] + out
    return "1" * (len(b) - len(b.lstrip(b"\x00"))) + out


def compact_u16(buf: bytes, i: int):
    """Solana compact-u16 (short_vec) length prefix."""
    val, shift = 0, 0
    while True:
        byte = buf[i]
        i += 1
        val |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return val, i
        shift += 7


def decode(b64: str) -> dict:
    raw = base64.b64decode(b64)
    i = 0
    n_sig, i = compact_u16(raw, i)
    sigs = []
    for _ in range(n_sig):
        sigs.append(raw[i:i + 64])
        i += 64
    header = raw[i]
    i += 1
    readonly_signed = raw[i]
    readonly_unsigned = raw[i + 1]
    i += 2
    n_keys, i = compact_u16(raw, i)
    keys = []
    for _ in range(n_keys):
        keys.append(b58(raw[i:i + 32]))
        i += 32
    blockhash = b58(raw[i:i + 32])
    i += 32
    n_ix, i = compact_u16(raw, i)
    ixs = []
    for _ in range(n_ix):
        pid = raw[i]
        i += 1
        n_acc, i = compact_u16(raw, i)
        accs = list(raw[i:i + n_acc])
        i += n_acc
        dlen, i = compact_u16(raw, i)
        data = raw[i:i + dlen]
        i += dlen
        ixs.append((pid, accs, data))
    return {
        "raw_len": len(raw),
        "n_sig": n_sig,
        "sigs": sigs,
        "required": header & 0x7F,
        "readonly_signed": readonly_signed,
        "readonly_unsigned": readonly_unsigned,
        "keys": keys,
        "blockhash": blockhash,
        "ixs": ixs,
        "tail": len(raw) - i,
    }


def report(dec: dict, queried: str | None = None) -> None:
    print(f"  raw len            : {dec['raw_len']}")
    print(f"  signature slots    : {dec['n_sig']}")
    print(f"  all-zero (UNSIGNED) : {all(s == b'\\x00' * 64 for s in dec['sigs'])}")
    print(f"  required signatures : {dec['required']}")
    print(f"  fee payer (key #0)  : {dec['keys'][0]}")
    if queried:
        print(f"  fee payer == wallet? : {dec['keys'][0] == queried}")
    print(f"  blockhash           : {dec['blockhash']}")
    print(f"  account keys ({len(dec['keys'])}):")
    for n, k in enumerate(dec["keys"]):
        print(f"    [{n}] {k}")
    for n, (pid, accs, data) in enumerate(dec["ixs"]):
        print(f"  ix[{n}] program : {dec['keys'][pid]}")
        print(f"        accounts: {[dec['keys'][a] for a in accs]}")
        print(f"        data    : {data.hex()} (len={len(data)})")
    if dec["tail"]:
        print(f"  !! {dec['tail']} trailing bytes not parsed (versioned tx?) -- decoder is legacy-only")


def post_endpoint(url: str, wallet: str) -> dict:
    payload = json.dumps({"wallet": wallet})
    for _ in range(3):
        p = subprocess.run(
            ["curl", "-sS", "--max-time", "30", "-A", UA, "-X", "POST",
             "-H", "Content-Type: application/json", "-d", payload, url],
            capture_output=True, text=True,
        )
        if p.stdout.strip():
            try:
                return json.loads(p.stdout)
            except json.JSONDecodeError:
                return {"_raw": p.stdout[:500]}
        time.sleep(3)
    return {"_error": "no response"}


def main() -> int:
    ap = argparse.ArgumentParser(description="Decode Solana legacy txs (focus: who must sign).")
    ap.add_argument("payload", nargs="?", help="base64 tx, or @path/to/file.b64")
    ap.add_argument("--endpoint", help="builder endpoint to POST {'wallet': ...} to")
    ap.add_argument("--wallet", help="single wallet address to query")
    ap.add_argument("--wallet-file", help="one wallet per line")
    args = ap.parse_args()

    if not args.endpoint:
        if not args.payload:
            ap.error("give a base64 payload (or @file), or --endpoint + --wallet")
        b64 = args.payload
        if b64.startswith("@"):
            b64 = open(b64[1:], "r", encoding="utf-8").read().strip()
        print("=" * 74)
        report(decode(b64))
        return 0

    wallets: list[str] = []
    if args.wallet:
        wallets.append(args.wallet.strip())
    if args.wallet_file:
        wallets += [w.strip() for w in open(args.wallet_file, encoding="utf-8") if w.strip()]
    if not wallets:
        ap.error("--endpoint needs --wallet or --wallet-file")

    for w in wallets:
        body = post_endpoint(args.endpoint, w)
        txs = body.get("tx") or []
        print("=" * 74)
        print(f"WALLET : {w}")
        if not txs:
            print(f"  response: {json.dumps(body)[:200]}   (empty tx list = no claimable position)")
            continue
        print(f"  txs returned: {len(txs)}")
        for n, t in enumerate(txs):
            print(f" -- tx[{n}]")
            try:
                report(decode(t), queried=w)
            except Exception as exc:  # noqa: BLE001 - decoder is best-effort on unknown shapes
                print(f"  decode failed: {exc}")
        time.sleep(0.7)
    return 0


if __name__ == "__main__":
    sys.exit(main())
