# Client-bundle API config + route oracle (worked recipe)

Validated on a live CEX program (Next.js app-router frontend, API behind an
`x-api-key` gateway). Use when an in-scope API answers "API Key not provided" /
"Missing token" for every path and you need to (a) find real routes and (b) reach
the API at all. All read-only.

## 0. Get the right bundle

Next.js app-router does **not** list page chunks in `<script src=...>`. Enumeration:

1. Fetch the page HTML you care about (e.g. `/en/login`).
2. Collect every `static/chunks/...js` reference — including those inside inline
   `<script>` blocks and the RSC payload, not just `<script src>`.
   Note the asset prefix: apps can be mounted at a **path prefix**
   (`https://<apex>/authentication/_next/static/chunks/...`), so a subdomain that
   404s may be alive as `/<appname>/…` on the apex.
3. Download them all — the page chunk is where the API client lives.
   URL shape: `https://<apex>/<prefix>/_next/static/chunks/<name>-<hash>.js`

Gotcha that cost a full pass: asset prefixes come in variants
(`/_next/static/chunks/...` vs `/_next/chunks/...`). Build the URL from the string
exactly as it appears in the HTML rather than concatenating by assumption, and log
HTTP status per file — a silent all-failure looks identical to "no endpoints found".

## 1. Find the generated config object

Look for one object literal holding every build-time public var:

```
NEXT_PUBLIC_ENV / NEXT_PUBLIC_API_URL / NEXT_PUBLIC_WSS_URL / NEXT_PUBLIC_CMS_URL
NEXT_PUBLIC_*_REDIRECT_URI / NEXT_PUBLIC_*_CLIENT_ID / firebase config / captcha site key
```

Regex over the concatenated bundle text:

```python
re.findall(r'\b(NEXT_PUBLIC_[A-Za-z0-9_]{2,45}|process\.env\.[A-Za-z0-9_]{2,45})\b', allt)
# then capture values:
re.finditer(r'(NEXT_PUBLIC_[A-Z0-9_]+)["\']?\s*[:=]\s*["\']([^"\']{4,120})', allt)
```

This yields the API base, the WSS base, a second (CMS) API base, and OAuth redirect
URIs that name the backend's own auth routes (`.../api/v1/auth/apple`).

## 2. Find the required gateway header

Search for the HTTP client and its request interceptor:

```python
re.finditer(r'baseURL', allt)                       # locate the client
re.finditer(r'\.create\(\{baseURL:\s*(\w+)', allt)  # axios instance
```

Interceptor shape to look for — the header assignment is the payload:

```js
h = axios.create({ baseURL: s.Mr });
h.interceptors.request.use(e => {
  if (e.headers["x-api-key"] = s.$h, e.baseURL !== s.Mr) return e;
  e.headers.device = "web";
  e.headers.osplatform = d;
  e.headers["browser-name"] = f;
  e.headers["device-identifier"] = A;
  let t = get(a.IS); t && (e.headers["x-access-token"] = t);
})
```

`re.finditer(r'["\']x-api-key["\']\s*[:=]', allt)` finds both the interceptor and any
service class that sets it as a default (`d.defaults.headers["x-api-key"] = s.$h`).

## 3. Resolve the exported constant

Webpack modules export through getters, so the literal is in the module body:

```js
67562:function(e,t,r){r.d(t,{$h:function(){return A},Mr:function(){return o},pP:function(){return I}});
                     var a,E,R=r(61842),...;
                     let o = R.q.NEXT_PUBLIC_API_URL?.replace("/v1",""),
                         I = R.q.NEXT_PUBLIC_CMS_URL?.replace("/v1",""),
                         u = "public/anonymous",
                         i = "auth/refresh",
                         A = "OFZAExchange";   // <-- the x-api-key value
```

Regex: `r'(\d{4,6}):\s*function\s*\(([^)]*)\)\s*\{(.*?)\}\s*,\s*\d+:\s*function'` then
scan the body for `$x:\s*"([^"]{6,120})"`.

Bonus: string constants in that module are **backend route namespaces** — here
`public/anonymous` and `auth/refresh` named unauthenticated and refresh surfaces
directly.

## 4. Use the header — and classify honestly

Replay requests with the recovered header plus the other fingerprinted headers. Now
the guard lets you through and the error-class differential works (see SKILL.md).

**Do not report the key.** A low-entropy value shipped to every browser is a
publishable/client identifier, and programs pre-exclude "API keys that do not lead to
unauthorized access" / "Moderately Sensitive Information Disclosure". Report only if
the header unlocks data beyond the anonymous surface — a solved PoC showing data
crossing an identity boundary. Write the key finding up internally as
"obtained, not reportable" and keep hunting.

## Checklist

- [ ] Bundle fetched from the **path prefix**, not the dead subdomain
- [ ] `NEXT_PUBLIC_*` config object extracted (API/WSS/CMS bases, redirect URIs)
- [ ] axios instance + request interceptor located
- [ ] `x-api-key` (and any `x-access-token` / `device*`) header literals resolved
- [ ] Control path captured; sweeps classified by body-difference, not status
- [ ] Key treated as **recon enabler**, explicitly not as a finding
