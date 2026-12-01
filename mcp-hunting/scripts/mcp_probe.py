#!/usr/bin/env python3
"""Probe MCP server tanpa curl (Windows/MSYS friendly).

Pakai:
  python mcp_probe.py https://target/mcp
  python mcp_probe.py https://target/mcp --token <bearer>

Hanya method read-only (initialize, tools/list, resources/list, prompts/list)
- tidak ada tool call. Bandingkan 3 varian auth per method.
"""
import json
import sys
import time
import requests
import warnings

warnings.filterwarnings("ignore")
requests.packages.urllib3.disable_warnings()

URL = sys.argv[1]
TOKEN = None
if "--token" in sys.argv:
    TOKEN = sys.argv[sys.argv.index("--token") + 1]

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

METHODS = [
    ("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "probe", "version": "1.0"}}),
    ("tools/list", {}),
    ("resources/list", {}),
    ("resources/templates/list", {}),
    ("prompts/list", {}),
]

VARIANTS = [("no-auth", {}), ("bad-token", {"Authorization": "Bearer invalid"})]
if TOKEN:
    VARIANTS.append(("valid-token", {"Authorization": "Bearer " + TOKEN}))


def call(method, params, headers, rpc_id=1):
    h = {"Content-Type": "application/json",
         "Accept": "application/json, text/event-stream",
         "User-Agent": UA}
    h.update(headers)
    body = {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}
    try:
        r = requests.post(URL, json=body, headers=h, timeout=25, verify=False,
                          allow_redirects=False)
        txt = r.text[:400]
        # beberapa server menjawab SSE: "event: message\ndata: {...}"
        if "data: " in txt:
            txt = txt.split("data: ", 1)[1].strip()
        return r.status_code, r.headers.get("Mcp-Session-Id", "-"), txt
    except Exception as e:
        return None, "-", "ERR " + str(e)[:120]


results = {}
for method, params in METHODS:
    print("\n=== %s ===" % method)
    for tag, hdr in VARIANTS:
        s, sid, body = call(method, params, hdr)
        results.setdefault(method, {})[tag] = (s, body)
        print("  %-12s %s sid=%s %s" % (tag, s, sid, body.replace("\n", " ")[:220]))
        if s == 429:
            print("  [STOP] rate limit - hentikan sweep, jangan retry beruntun")
            break
        time.sleep(1.8)

print("\n=== KESIMPULAN OTOMATIS ===")
for method, res in results.items():
    noauth = res.get("no-auth", (None, ""))[1]
    valid = res.get("valid-token")
    if valid and noauth and noauth == valid[1]:
        print("  [BOCOR] %s: respons tanpa auth == dengan token valid" % method)
    elif noauth and '"result"' in noauth:
        print("  [BOCOR] %s: ada data (result) tanpa auth" % method)
    elif noauth:
        print("  [AUTH DITEGAKKAN?] %s: tanpa auth -> %s" % (method, noauth[:100]))
