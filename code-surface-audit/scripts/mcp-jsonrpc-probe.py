#!/usr/bin/env python3
"""Probe a hosted MCP server over streamable HTTP (JSON-RPC 2.0).

Read-only: initialize / tools list / tool calls / resources list. Nothing is signed
and no state is written, so this is safe against a public endpoint.

Usage:
  python mcp-jsonrpc-probe.py <url>                       # tools/list (default)
  python mcp-jsonrpc-probe.py <url> call <tool> [json]    # tools/call
  python mcp-jsonrpc-probe.py <url> resources             # resources/list
  python mcp-jsonrpc-probe.py <url> raw <method> [json]   # any method

The browser User-Agent matters: a Cloudflare-fronted MCP endpoint answers 403
without it. Keep it. Quote result.content[].text AND result.structuredContent —
injected/untrusted fields usually appear in both.
"""
import json
import sys
import urllib.request

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
HEADERS = {
    "Content-Type": "application/json",
    # streamable-HTTP MCP requires the client to accept both.
    "Accept": "application/json, text/event-stream",
    "User-Agent": UA,
}


def call(url, payload):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:  # surface the body, not just the code
        return e.code, e.read().decode("utf-8", "replace")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    url = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "tools"

    # 1) handshake first; some servers require it before tools/* works
    st, body = call(url, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2025-06-18",
                                     "capabilities": {},
                                     "clientInfo": {"name": "probe", "version": "1"}}})
    print(f"# initialize -> HTTP {st}")
    print(body[:1200])
    if st != 200:
        print("# 403/error? check the User-Agent header is being sent.")

    if mode == "tools":
        st, body = call(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        try:
            tools = json.loads(body)["result"]["tools"]
            print("# tools:", [t["name"] for t in tools])
            for t in tools:
                print(f"  - {t['name']}: {t.get('description','')[:120]}")
                print(f"    schema: {json.dumps(t.get('inputSchema', {}))[:400]}")
        except Exception:
            print(body[:4000])
    elif mode == "call":
        tool = sys.argv[3]
        args = json.loads(sys.argv[4]) if len(sys.argv) > 4 else {}
        st, body = call(url, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                              "params": {"name": tool, "arguments": args}})
        print(f"# tools/call {tool} {args} -> HTTP {st}")
        try:
            res = json.loads(body)["result"]
            for c in res.get("content", []):
                print("TEXT:", c.get("text"))
            if "structuredContent" in res:
                print("STRUCTURED:", json.dumps(res["structuredContent"], indent=1))
        except Exception:
            print(body[:6000])
    elif mode == "resources":
        st, body = call(url, {"jsonrpc": "2.0", "id": 4, "method": "resources/list"})
        print(f"# resources/list -> HTTP {st}")
        print(body[:6000])
    elif mode == "raw":
        method = sys.argv[3]
        params = json.loads(sys.argv[4]) if len(sys.argv) > 4 else {}
        st, body = call(url, {"jsonrpc": "2.0", "id": 5, "method": method,
                              "params": params})
        print(f"# {method} -> HTTP {st}")
        print(body[:6000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
