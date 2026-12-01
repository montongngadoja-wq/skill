# Marketplace app recon with no account — listing id → key → versions → artifact

Everything here is public REST/HTML; no Atlassian account, no site, no login. It is the
entire pre-install surface, and it decides whether the target is Forge (needs a live
install, no jar exists) or a Connect/Server build (a jar you can read).

## 1. Listing id → vendor keys

A program hands you `https://marketplace.atlassian.com/apps/<numericId>/<slug>?hosting=cloud`.
The REST API is keyed by the vendor's package name, so scrape it off the listing HTML:

```python
h = urllib.request.urlopen(Request(url, headers={"User-Agent": UA})).read().decode()
keys = sorted(set(re.findall(r'com\.<vendor>[\w.\-]*', h)))
```

One listing routinely yields several keys — e.g. a Cloud app key, a Server key and a
`…server.data-center` key. Some of those 404 on REST; that is normal, not a scrape error.

## 2. Which key, and is it Forge?

```text
GET https://marketplace.atlassian.com/rest/2/addons/<key>
GET https://marketplace.atlassian.com/rest/2/addons/<key>/versions?limit=3
GET https://marketplace.atlassian.com/rest/2/addons/<key>/pricing/cloud/live
```

- The **app-level** object's `deployment` is frequently `null` — do not conclude "unknown".
  Read `_embedded.versions[0]` instead.
- Forge tell: `versions[0].cloud` exists and contains
  `appId: ari:cloud:ecosystem::app/<uuid>` with `connect: false`. That appId is the id the
  CDN frame path in step 4 of SKILL.md is built from.
- Server/DC tell: the version carries `server: true` / a different key, and
  `_links.artifact` is populated (see §3).
- `cloud.appScopes[]` is the permission map (each entry `{key, name}`); `programs.cloudFortified`
  and `programs.bugBountyParticipant.cloud.status` say how mature the app is and whether the
  vendor already runs a bounty on it.
- Pricing: `/pricing/cloud/live` → `items[].amount` includes `0.0` when a free tier exists, so
  "can I afford a test install" is answered here (free ≤10 users + 30-day trial).

## 3. Artifact download is a two-hop JSON envelope

```text
GET /rest/2/addons/<key>/versions?limit=1
      → _embedded.versions[0]._links.artifact.href = /rest/2/assets/<uuid>
GET /rest/2/assets/<uuid>            (≈340 bytes of JSON, NOT the jar)
      → _links.binary.href = https://marketplace.atlassian.com/artifacts/<uuid>/download
      → fileInfo.size   (sanity number)
GET /artifacts/<uuid>/download       (Content-Type: application/java-archive)
```

Record `sha256` + byte size on download; a size mismatch against `fileInfo.size` means you
saved the envelope again.

## 4. Offline read of the jar (no decompiler required)

```bash
unzip -oq <app>.jar -d jar
```

- `jar/atlassian-plugin.xml` — the map: `<servlet><url-pattern>` (the authenticated RPC entry
  point), `<webwork1>` admin actions, `<gadget key>` list, `<ao><entity>` tables,
  `<web-resource>` bundles.
- `jar/META-INF/spring/plugin-context.xml` — bean class names: the dispatcher impl, the REST
  service impl, the AO/persistence impl. Read these names before any bytecode grepping.
- Bytecode constants are plain UTF-8 in the constant pool, so a string scan substitutes for a
  decompiler:

```bash
rg -a -o '[ -~]{6,}' path/To/Class.class | grep -Ev '^(java|L?com/atlassian|org/|\(|Code|LineNumber)'
```

  Useful inventory greps over the tree:
  `rg -a -l 'AnonymousAllowed|UnrestrictedAccess'` (pre-auth surface),
  `rg -a -o 'ApplicationUsers|getAdminUser|getLoggedInUser'` (which identity the REST client
  acts as — the difference decides whether user-supplied JQL is an authz bug),
  `rg -a -o '[A-Za-z]+JQL|extraFiltering[A-Za-z]*|formula|mathFormula'` (injectable parameters).
- Enumerate the RPC ops as `<dir>/ws/op/WsOp*.class` and pull each class's parameter keys from
  its strings: that is the request body schema, obtained offline.
- Caveat on counts: `Runtime` matches `RuntimeException`/`RuntimeVisibleAnnotations` in almost
  every class — a raw hit count is noise, not a sink census.

## 5. What this buys you for the Cloud hunt

The shared package (`com/<vendor>/.../common/`) is compiled into both builds, so the op names,
param keys and JQL-formula fields you recover here are the payload shapes the Forge resolvers
expect. Use them to skip the "Unknown request" guessing loop in step 4.5 — and to pick which
parameter is worth an injection test.

The artifact itself is a **different asset**: confirm from the scope-change history that the
Server/DC listing is still in scope before treating anything found in it as a finding. When it
is out of scope, this file stays a reading aid and the deliverable is the Cloud test plan.
