#!/usr/bin/env python3
"""Capture live requests from a Chrome/Edge CDP target as JSON (full headers + body + response).

Usage:
    python cdp-capture-auth-request.py <PORT> <url-regex> <seconds> [out.json] [tab-url-regex]

Example:
    python cdp-capture-auth-request.py 9226 'authn|graphql' 120 cap.json 'buy\\.'

Drive the login yourself in another process (or a separate terminal) while this runs. Nothing is
filtered except the URL regex: request headers are kept WHOLE because the apiKey / device id / auth
flow id that a body-only replay would lose usually live in a header.

Run this as its OWN process. Network events are only delivered while the CDP socket is being read, so
a driver that awaits sleeps between commands collects nothing and falsely reports "no auth traffic".

Requires the browser started with --remote-debugging-port=<PORT>. Uses `websockets` (sync client) when
installed and falls back to `websocket-client`.
"""
import json
import re
import sys
import time
import urllib.request


class Sock:
    """Minimal CDP transport over whichever websocket library is present."""

    def __init__(self, url):
        try:
            from websockets.sync.client import connect

            self.ws = connect(url, max_size=50_000_000, open_timeout=30)
            self.kind = "websockets"
        except ImportError:
            try:
                from websocket import create_connection
            except ImportError:
                sys.exit("need `websockets` (pip install websockets) or websocket-client")
            self.ws = create_connection(url, timeout=30)
            self.kind = "websocket-client"

    def send(self, payload):
        self.ws.send(payload)

    def recv(self, timeout=2.0):
        if self.kind == "websockets":
            return self.ws.recv(timeout=timeout)
        self.ws.settimeout(timeout)
        return self.ws.recv()

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    port = int(sys.argv[1])
    pat = re.compile(sys.argv[2])
    duration = float(sys.argv[3])
    out = sys.argv[4] if len(sys.argv) > 4 else "capture.json"

    tabs = json.load(urllib.request.urlopen("http://127.0.0.1:%d/json" % port))
    pages = [t for t in tabs if t.get("type") == "page"]
    if not pages:
        sys.exit("no page target on port %d" % port)
    # prefer the tab already sitting on the flow host, else keep the first page
    if len(sys.argv) > 5:
        tab_pat = re.compile(sys.argv[5])
        pages.sort(key=lambda t: 0 if tab_pat.search(t.get("url") or "") else 1)

    ws = Sock(pages[0]["webSocketDebuggerUrl"])
    rid = [0]

    def cmd(method, **params):
        rid[0] += 1
        ws.send(json.dumps({"id": rid[0], "method": method, "params": params}))
        while True:
            msg = json.loads(ws.recv(timeout=30))
            if msg.get("id") == rid[0]:
                return msg.get("result", {})

    cmd("Network.enable")
    pending = {}
    captured = []
    deadline = time.time() + duration
    while time.time() < deadline:
        try:
            msg = json.loads(ws.recv(timeout=2))
        except Exception:
            continue
        method = msg.get("method")
        params = msg.get("params", {})
        if method == "Network.requestWillBeSent":
            req = params["request"]
            if pat.search(req["url"]):
                entry = {
                    "url": req["url"],
                    "method": req["method"],
                    "hdr": req.get("headers", {}),
                    "post": req.get("postData", ""),
                }
                pending[params["requestId"]] = entry
                captured.append(entry)
        elif method == "Network.responseReceived":
            entry = pending.get(params["requestId"])
            if entry is not None:
                entry["status"] = params["response"]["status"]
        elif method == "Network.loadingFinished":
            entry = pending.pop(params["requestId"], None)
            if entry is not None:
                try:
                    body = cmd("Network.getResponseBody", requestId=params["requestId"])
                    entry["res"] = (body.get("body") or "")[:600]
                except Exception:
                    pass

    json.dump({"reqs": captured}, open(out, "w"), indent=1)
    print("captured %d matching requests -> %s" % (len(captured), out))
    ws.close()


if __name__ == "__main__":
    main()
