# Socket.IO / Engine.IO: anonymous realtime probing (stdlib-only)

The realtime surface is the part of a target everyone forgets, because the REST API is
hardened and the WS path is guessed wrong. Validated on a live CEX where every REST identity
endpoint was fail-closed yet the socket accepted anonymous connections.

## 1. Find the live path — do not guess

Guessing `/ws`, `/v1/ws`, `/realtime`, `/api/v1/ws` returned `404` (nginx/CF) on the tested
host while the library's own default answered **`101 Switching Protocols`**:

```
/socket.io/?EIO=4&transport=websocket     -> 101  (Socket.IO)
/socket.io/?EIO=3&transport=websocket     -> 101  (older Socket.IO)
/cable                                    -> Rails ActionCable
/hub                                      -> SignalR (needs /negotiate first)
```

So: always probe the library default *with its query string*. A bare `/socket.io/` may 400.

## 2. Raw handshake (no `websockets` / `python-socketio` package needed)

```python
import socket, ssl, base64, os

UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36'

def ws_conn(host, path="/socket.io/?EIO=4&transport=websocket", origin=None):
    ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection((host,443), timeout=15), server_hostname=host)
    k = base64.b64encode(os.urandom(16)).decode()
    s.send((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\n"
            f"Origin: https://{origin or host}\r\nUser-Agent: {UA}\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += s.recv(1)
    return s, buf.decode("utf-8","replace").split("\r\n")[0]   # status line

def wsend(s, txt):                       # client frames MUST be masked
    d = txt.encode(); h = bytearray([0x81]); n = len(d)
    if n < 126:   h.append(0x80 | n)
    elif n < 65536: h.append(0x80 | 126); h += n.to_bytes(2,'big')
    else:         h.append(0x80 | 127); h += n.to_bytes(8,'big')
    m = os.urandom(4); h += m
    s.send(bytes(h) + bytes(b ^ m[i % 4] for i, b in enumerate(d)))

def wrecv(s, to=6):
    s.settimeout(to)
    try:
        b = s.recv(4096)
    except Exception as e:
        return f"<{type(e).__name__}>"
    if not b: return "<closed>"
    n = b[1] & 0x7f; i = 2
    if n == 126:   n = int.from_bytes(b[2:4],'big');  i = 4
    elif n == 127: n = int.from_bytes(b[2:10],'big'); i = 10
    return b[i:i+n].decode("utf-8","replace")
```

## 3. Engine.IO v4 frame sequence

| Direction | Frame | Meaning |
|---|---|---|
| server → client | `0{"sid":...,"pingInterval":25000,"pingTimeout":20000,"maxPayload":...}` | Engine.IO open |
| client → server | `40` | connect to the **default** namespace |
| server → client | `40{"sid":"..."}` | default namespace connected |
| client → server | `40/<ns>,` | connect to a custom namespace |
| server → client | `44/<ns>,{"message":"Invalid namespace"}` | namespace does not exist (fail-closed ✅) |
| both | `42["event",{...}]` | Socket.IO event |
| server → client | `2` / client → `3` | ping / pong (keep alive or you get dropped) |

## 4. PITFALL — unsolicited events fake a "namespace exists" verdict

This is the trap that cost a misread. Once the **default** namespace is connected, a
market-data / feed server starts pushing `42[...]` frames *on its own*, interleaved with the
replies to your namespace probes. If you fire `40/private,` and then read exactly one frame,
you will read somebody's price tick and conclude "the `/private` namespace exists".

Reality on the tested host: `/admin`, `/user`, `/order`, `/trade`, `/notification` each got a
clean `44/<ns>,{"message":"Invalid namespace"}`, while the very next probes (`/private`, `/ws`,
`/account`, `/spot`) appeared to "succeed" — those "responses" were `bt-price-*` ticks.

**Rules:**
- Read frames in a loop until you see a frame that starts with `44/<ns>,` or a `40/<ns>,`
  (namespace joined), or you hit the timeout. Only then pass judgement on that namespace.
- Treat `42[...]` arriving without a matching subscription as *feed traffic*, not a reply.
- If you must correlate, do one namespace per fresh connection.

## 5. Interpretation — when it is NOT a finding

- `101` + anonymous + **only public market data / public tickers** = by design. Do not report
  "the WebSocket accepts unauthenticated connections" — that is how public price feeds work.
- Private namespaces answering `44 Invalid namespace` = **fail-closed = correct behaviour**.
- What *would* be reportable: an anonymous client successfully joining a per-user/private
  room, or a subscribe call with a guessed `userId`/`accountId` returning another user's data
  (that is IDOR over WS — in scope on programs that accept access-control findings, and it
  needs a real second identity to prove).

## 6. Checklist

- [ ] Library default path probed (not guessed), with the `EIO=` / `transport=` query string
- [ ] `101` confirmed before any frame work
- [ ] Default namespace joined (`40`) and the open frame recorded
- [ ] Namespace verdicts read from `44/<ns>,` frames only, one per connection where possible
- [ ] Public-by-design feed separated from private data before writing anything
- [ ] Closed namespaces recorded internally as fail-closed, NOT reported
