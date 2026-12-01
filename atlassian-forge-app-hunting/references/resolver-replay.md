# Capturing and replaying a Forge resolver call across sessions

Goal: prove that resolver `X` answers a caller who should not be authorized. The clean way is to take a real invocation from session A (the app's own UI produces it), then re-send the identical envelope with B's cookies and a mutated `functionKey`/`payload`.

## 1. Get raw session cookies per browser profile

Each account lives in its own profile/port. Pull cookies twice, never share a jar.

```python
# ws = websocket to the tab's webSocketDebuggerUrl
await ws.send(json.dumps({'id': 1, 'method': 'Network.getAllCookies'}))
# keep only cookies whose domain contains atlassian.net, join as name=value
```

Use `urllib.request` for the actual call — `curl` is unavailable on the Windows host and in-page `fetch` to `/wiki/rest/*` or `/rest/api/3/*` hangs or returns the wrong product's dead-link page. Always send `Origin` + `Referer` of the site: without them the gateway answers `{"code":403,"message":"Invalid CORS request"}`, which is easy to misread as the app refusing the caller.

## 2. Capture a real invocation

Enable `Network` + `Page`, navigate the app's module URL, wait for the app to boot, then keep every request whose `postData` parses and contains `call`:

```python
call = (((j['variables'] or {})['input'])['payload'])['call']
# rows.append({'fk': call['functionKey'], 'pl': call['payload'], 'pd': postData, 'url': url})
```

Fetch the response body via `Network.getResponseBody` — and use `await asyncio.sleep(...)` between CDP calls, never `time.sleep`, or the CDP reader task starves and every body lookup fails. Save the rows to JSON: the raw `pd` is your reusable envelope.

Resolver names come from **two** greps of the shipped bundle: `invoke("<name>"` (calls imported by name) and the app's own wrapper block, which is where the rest hide — `u_=e=>y("saveSettings",e)`, `d_=e=>y("getPageVitals",e)`, `c_=()=>y("getSettings",{})`. The wrapper block also shows which resolvers take an argument and which take none. One wrapper yielded 19 resolvers where the plain `invoke(` grep showed 11.

Then read the **call site** of each resolver you intend to hit: it gives the exact payload object (`startRenderExport({pageIds, withChildrenIds, settings, spaceId, entry, intent, templateSource})`). A payload invented from the name answers `{"status":"error","message":"Unknown request."}` — that string means "not in the router / not a shape I dispatch on", never "denied".

Two envelope-hygiene rules that cost a round each when missed:

- `Network.requestWillBeSent` often carries an empty `postData` while `request.hasPostData` is true — pass `maxPostDataSize` to `Network.enable` **and** fall back to `Network.getRequestPostData` with that `requestId`.
- The `contextToken` in the captured body is a short-lived JWT. Replay later than a few minutes and the gateway answers `FCT_VALIDATION_TOKEN_EXPIRED: Token has expired: <now> > <exp>`. Recapture per run; a saved JSON is a reference, not a fixture.

## 3. Replay with the other session

Load a captured row, parse `pd`, then mutate only two fields and POST to the same URL:

```python
body['variables']['input']['payload']['call']['functionKey'] = target_resolver
body['variables']['input']['payload']['call']['payload'] = {...}
```

Write to a file, not stdout — tool output is truncated to one line on this host.

## 4. Interpret, with controls

- Resolver answers for B with B's own data → replay works (baseline 200). That is the control that makes every later negative trustworthy.
- Server-side permission check → the resolver replies with an explicit refusal (`Only a space or site admin …`, `not authorized`, `no longer exists`). Record it as a *negative for that class*, not as "app is safe": each resolver is its own check.
- Mutation returns `ok`/`deleted: true` for a foreign id → **run the same mutation against B's own object first**. If the own-object call really removes it and the foreign one leaves A's object untouched, the flag is a silent no-op and there is no finding. Verify A's object afterwards from A's session; never trust the response flag alone.
- Objects whose id is namespaced by `accountId` (`712020:<uuid>:0`) cannot be reached by guessing; check `listShared()`-style resolvers for whether they filter by caller at all.
- Setters that write shared state (space branding, default template) are the highest-value target *if* the plan allows a restricted space; on a Free site they are the only reachable shared state and usually already admin-gated.
