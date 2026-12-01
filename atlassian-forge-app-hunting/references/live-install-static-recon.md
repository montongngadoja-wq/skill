# Live-install static recon (Forge)

Forge ships no jar and no descriptor, so "no static analysis from outside" is only true offline. Once the app is installed on your own site, each module is a public CDN frame: HTML + `main.js` fetch without credentials. That is where licence/edition gates, storage keys, resolver names and third-party egress are visible while the UI is still unexplored.

## 0. Get the appId even when nothing renders

A Forge app that declares no `globalPage` module never mounts a frame, so there is no CDN URL to read. Two ids are still recoverable without one:

- **appId** — the Marketplace listing HTML (saved with `urllib`, no login) embeds it: `grep -o 'ecosystem::app[^" ]*'`. Shape `ari:cloud:ecosystem::app/<uuid>`.
- **installationId** — any product page HTML on the site contains `<appId>_<installationId>&serviceKey=atlassian-token-service-key` (the platform token service call). Find it by grepping the rendered `document.documentElement.outerHTML` for the appId.

**The installationId is not the module `envId`.** `/jira/apps/<appId>/<installationId>/<moduleKey>` returns the SPA shell and nothing else for every guessed key — you cannot reach the module, and therefore cannot download its bundle, this way. Stop key-guessing after a couple of tries; a module that renders nowhere is an unreachable app for static recon purposes, not a puzzle to brute force.

## 1. Collect frame URLs

```python
srcs = ev("[...document.querySelectorAll('iframe')].map(f=>f.src).join('\\n')")
open('frames.txt', 'w').write(srcs)
```

Path shape: `https://<random>.cdn.prod.atlassian-dev.net/<appId>/<envId>/<resourceId>/<module>/`. The random subdomain rotates per render; `appId` / `resourceId` / module name stay stable, so keep the ids, not the hostname.

The frame URL may carry `_ctx_<base64url>` — decode it:

```python
import base64, zlib
s = blob.replace('_', '/').replace('-', '+')
s += '=' * (-len(s) % 4)
print(zlib.decompress(base64.b64decode(s), -15).decode())
```

Yields `{"hostname": ..., "egress": [{"addresses": [...], "category": ..., "type": "FETCH_BACKEND_SIDE"}], "installationConfig": [...]}`. Analytics egress (posthog etc.) alone is normal — note it, do not report it.

## 2. Download the app bundle

```python
import re, urllib.request
req = urllib.request.Request(frame_url, headers={'User-Agent': 'Mozilla/5.0'})
html = urllib.request.urlopen(req, timeout=60).read().decode('utf-8', 'ignore')
srcs = re.findall(r'<script[^>]+src="([^"]+)"', html)
base = frame_url.split('?')[0].rsplit('/', 1)[0] + '/'
# skip global-bridge.js and iframeResizer.contentWindow.min.js (platform libs); the app is ./main.js
```

Resolve relative `src` against `base` and save each file. Bundles are often a few hundred KB, sometimes split into `main.js` + a handful of chunks — the interesting logic is frequently in the smallest chunk.

## 3. Grep table

| Pattern | What it tells you |
| --- | --- |
| `license`, `edition`, `entitlement`, `plan` | client-side gating; a paid feature reachable past it is the bounty |
| `storage`, `getItem`, `setItem`, `sessionStorage` | saved-object keys — check they are namespaced per account/space (else IDOR) |
| `accountId`, `cloudId`, `spaceId`, `projectKey` | what the frontend scopes by; a key built without the caller id is a lead |
| `invoke(`, resolver names | endpoint map for direct calls, bypassing the UI |
| `https://` hosts | third-party egress and analytics |

## 4. Reading a client-side gate

Observed shape in a Confluence banner module:

```js
P = t => !(t && t.license && t.license.active === false)
```

only blocks when the licence object exists and is explicitly `false`; `undefined` passes. The gate lives in the view layer and just swaps in a "License Required … expired or not active" section, so the resolver behind it may still answer. Treat that as a hypothesis and settle it by invoking the feature as an account that is not entitled / has no project access.

## 5. CDP scripting notes

- **Parent DOM vs OOPIF**: UI Kit 2 apps mount in the parent document (`#forge-ui-height-observer-wrapper` ancestor, `document.elementFromPoint` returns their buttons). Custom UI apps mount in a cross-origin iframe whose body can be an empty stub (a few hundred bytes, title "Webpack App"). Detect which before scripting; the wrong target gives empty text and dead clicks.
- **Attach to a Custom UI iframe**: `Target.setDiscoverTargets` → `Target.getTargets` (filter `type == 'iframe'`, match the CDN host) → `Target.attachToTarget` with `flatten: true` → send every command with that `sessionId`.
- **Mouse works where keys do not**: `Input.dispatchMouseEvent` (mouseMoved/Pressed/Released at element centre) reliably opens panels; synthesised text may never reach UI Kit 2 fields. Re-read `.value.length` and hand the keyboard to the user when it stays 0.
- **One reader, many futures**: a single `async for` reader that resolves `{id: future}` and appends notifications to a list. Calling `ws.recv()` inside the command waiter silently eats `Network.*` events — the capture then shows zero requests and looks like "the app never called its backend".
- **Output**: run with `python -u` and redirect to a file, then read the file; long multi-line stdout can come back truncated.