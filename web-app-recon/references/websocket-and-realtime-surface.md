# WebSocket & realtime surface (a 101 is not an authenticated session)

Realtime endpoints are routinely missed because they 404 on a plain GET. Probe them
with an **upgrade request**, never a bare GET, and read the first frame before
recording anything about auth.

## Step 1 — recover the real WS path from the bundle, never guess it
Grep the bundle for `new WebSocket(`, `toWsUrl`, `wss://`, and the URL-builder call
around it. Minified builds compose the path from a base plus a literal segment:

```js
const i = this.toWsUrl(`${this.baseUrl}/ws/browser/${sessionId}`)
const s = token ? `?token=${encodeURIComponent(token)}&` : "?"
this.ws = new WebSocket(`${i}${s}${param}=${sampleRate}`)
```

Extract the literal segment (`/ws/browser/`) and the query contract — that is the only
path worth testing. A gateway that 101s on `/ws` but 403s on `/ws/browser/<id>` is
telling you the real route is parameterised and token-gated.

## Step 2 — a 101 handshake proves nothing about auth
Many realtime services authenticate **at the message layer**, after the upgrade. The
handshake returns `101 Switching Protocols` to anonymous clients and the rejection
arrives as the first frame.

- Send one innocuous frame, then read the response.
- `{"error":{"code":"missing_authorization_header","status_code":401}}` → auth is
  header-based and enforced.
- `{"code":"unauthorized","status_code":403}` + close → key validated and rejected.
- **Silence after 101** → the server is waiting for a protocol frame it never got;
  that is a protocol mismatch, not an open door.

Never report "unauthenticated WebSocket" from the status line alone. Record the
first-frame verdict.

## Step 3 — socket.io / engine.io grammar (when the bundle loads socket.io)
- **Version probe (no auth):** `GET <base>/?EIO=4&transport=polling` → `200` +
  `0{"sid":…}` = live. `EIO=3` → `{"code":5,"message":"Unsupported protocol
  version"}`. No `transport` → `{"code":0,"message":"Transport unknown"}`. Those
  three responses fingerprint the server before you hold any credential.
- **Packet grammar:** namespace connect = `40<ns>` (optionally
  `40<ns>,{"token":…}`); event = `42<ns>["event_name",{…}]`.
- **Response grammar:** `40<ns>,{"sid":…}` = CONNECT ACK;
  `44<ns>,{"message":"Invalid namespace"}` = namespace does not exist; a bare
  engine.io NOOP (`6`) immediately followed by a DISCONNECT (`1`) = the connection was
  accepted but the event was refused — in socket.io's polling encoding the two arrive
  concatenated as `6` + record-separator + `1`.
- **Namespace enumeration by differential:** connect to each candidate namespace and
  read the reply. `Invalid namespace` vs a CONNECT ACK is a clean existence oracle
  that needs no auth at all.
- **Polling beats WebSocket when the upgrade misbehaves.** If the WS upgrade returns
  101 then closes with `1002`, switch to `transport=polling`: open a session
  (`GET …?EIO=4&transport=polling` → sid), `POST` the packet with that sid, then
  `GET` the same URL to drain the reply.
- **Engine.io sessions are short-lived.** A polling sid dies within seconds
  (`{"code":1,"message":"Session ID unknown"}`). Open a **fresh session per packet**
  and retry on that error; never build a multi-step flow on one sid.

## Step 4 — the client's own logged-out behaviour is the baseline
Before calling a namespace "missing authentication", read what the client sends when
nobody is logged in. A bundle that does
`auth: n => n({token: localStorage.getItem('kagent_access_token')})` emits
`{"token":null}` for every anonymous visitor — so a server that accepts that connect
is behaving as designed. The finding only exists if an **event** is processed without
a valid token. Test the event, not the handshake.

## Pitfalls
- **`/ws` 101 while `/ws/<segment>/<id>` 403 is a route guard, not a bypass.** Probe
  the literal path from the bundle before concluding anything about the bare path.
- **Do not send an engine.io OPEN packet.** The server sends `0{…}` first; a client
  OPEN is a protocol error and earns an immediate `1002` close.
- **Istio/Envoy edges answer 403 at the route level.** A path returning `403
  Forbidden` on upgrade while its siblings return `101` is an Envoy route guard;
  vary the path, not the headers.
- **A gateway that demands a "handshake frame" is not open.** `No handshake frame`
  followed by `1002` on every candidate payload (text, binary, subprotocol, header,
  query) means the format is proprietary and gated on a server-issued token. Record
  it as blocked-on-token, not as an unauthenticated endpoint.

