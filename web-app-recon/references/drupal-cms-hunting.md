# Drupal / CMS marketing site behind Cloudflare

Use when the in-scope asset is a CMS/marketing site (Drupal, WordPress, Webflow) and the
product portal (`mijn.*`, `app.*`, API hosts) is **not** in scope. The paying classes on such
an asset are content injection (XSS via reflected/stored input, file upload), open redirect,
and cache poisoning — everything auth-related lives on the hosts you may not touch.

## 0. Identify the real stack before running any checklist

- `x-generator` header (Drupal emits it, sometimes empty), `<meta name="Generator">`,
  `/core/CHANGELOG.txt`, `/core/COPYRIGHT.txt`, asset paths `/core/`, `/sites/<name>/files/js/js_*.js`,
  the inline `drupalSettings` JSON blob, and `/modules/custom/<module>/js/*.js` (custom code is
  where the app-specific logic sits).
- A CMS named in the program's exclusions is **not** evidence the asset runs it — read the
  generator and asset hostnames first, then pick the checklist. A WP sweep on a Drupal host is pure noise.

## 1. Drupal unauthenticated endpoint sweep (one pass, expect 404s)

`/jsonapi`, `/<lang>/jsonapi`, `/graphql`, `/views/ajax`, `/<lang>/views/ajax`, `/rest`,
`/core/install.php`, `/core/rebuild.php`, `/update.php`, `/sites/default/settings.php`,
`/.git/HEAD`, `/composer.json`, `/INSTALL.txt`.

- `/core/install.php` returning 200 with "already installed" (localised) is **normal**, not a finding.
- JSON:API / GraphQL / REST / views AJAX all 404 = decoupled layers are off. Record once, move on.
- `settings.php` 403 with a 17-byte `Permission denied` body = nginx deny rule, not a leak.
- `/user/*` paths are often hard-blocked by the WAF ("Sorry, you have been blocked") rather than
  challenged — that closes registration, password reset, and login-page testing entirely.

## 2. Reflection test before payload fuzzing

1. Send a unique marker (`zzq12345`) and list **every** occurrence with surrounding bytes — one
   marker usually appears 10+ times (settings blob, `data-drupal-link-query`, `href`, canonical).
2. Send `zz"zz>yy` and `zz<zz`. Drupal's `Json::encode` emits `\u0022` / `\u003C` and `Url` query
   encoding emits `%22` in `href`: if you see those, script-context XSS is dead — stop.
3. Raw `</script>`, `onload=`, `' OR 1=1--` return a Cloudflare `403 Attention Required!` page.
   That is a WAF block, not application behaviour — never grade it, and never call it "no XSS".

## 3. Search API / Solr autocomplete endpoint

`/<lang>/search_api_autocomplete/<server>?display=<display>&filter=<filter>&q=<term>`

exposes unauthenticated JSON, findable in the page's autocomplete input attributes.

- Response is `[{value,url,label}]`; `label` is pre-rendered HTML of the **result title**, not the
  query, so there is no echo to inject.
- `[]` for odd queries is normal (Solr matched nothing), not filtering.
- Solr syntax (`*:*`, `title:x`, `{!lucene}*:*`) is escaped and returns `[]`; two or three variants
  are enough to retire the class.

## 4. Webform upload probe — no file dialog needed

Drive the widget from the page context; the change event triggers Webform's AJAX upload:

```js
const inp = document.querySelector('input[type=file]');
const dt  = new DataTransfer();
dt.items.add(new File(['probe'], 'probe.txt', {type: 'text/plain'}));
inp.files = dt.files;
inp.dispatchEvent(new Event('change', {bubbles: true}));
```

- Read `input[name="<field>[fids]"]` for the new fid, and any `.messages` element — the rejection
  message names **every allowed extension** (a free, authoritative allowlist).
- `.html`, `.svg`, `.php` are typically rejected by a jpg/png/pdf/doc/docx/xls/xlsx/txt/xml list →
  no stored XSS through the allowlist.
- Temp files are private: `/system/files/webform/<name>`, `/sites/<name>/files/webform/<name>`,
  and `/file/<fid>` all 404 without a token. Confirm this before claiming upload exposure.
- Final submit needs reCAPTCHA; if you are not allowed to solve it, the form's submit-side classes
  (header injection, stored XSS in submission UI) are out of reach — say so instead of guessing.

## 5. Cloudflare challenge in a headed browser

- `Just a moment...` **auto-passes in ~25–30 s**. Poll `document.title` / `body.innerText`; navigating
  away or reloading too early restarts the timer.
- Rules are **per-path**: `/nl/search` may pass while a contact-form path keeps re-challenging and
  `/user/*` is flat-out blocked. Wait one full 30 s cycle per new path before concluding.
- Never solve or script an interactive captcha. If it does not auto-pass, record the surface as gated.
- After clearance, drive gated paths with **same-origin synchronous XHR** from the page
  (`x.open(m, url, false)`) so the clearance cookie rides along, and attach the program's required
  test header to those XHRs. A fresh `urllib` call with a different UA is re-challenged.

## 6. Two cheap checks that sometimes pay

- **Open redirect**: `?destination=`, `?redirect=`, `?return=`, `?next=`, `?continue=`, `?target=`.
  Drupal's route normalizer answers 301 to the local path; check the `Location` with a raw socket
  request (the common `http()` helper returns only the status line, which hides it).
- **Cache poisoning**: resend a page with `X-Forwarded-Host: evil-zz.example` and grep the body for
  the marker. Drupal/CF ignore it and answer `cf-cache-status: MISS`; responses carry
  `Cache-Control: public, max-age=14400`, so a reflected host *would* be serious — test, do not assume.

## 7. Verdict shape

When the only in-scope assets are CMS marketing pages, state early and plainly that the authz /
IDOR / business-logic surface sits on out-of-scope portal hosts, and that what remains is XSS,
upload, open redirect and cache poisoning on WAF-fronted static pages. Then keep sweeping those —
the negative inventory (endpoints retired, escapes proven, allowlist captured) is the deliverable
until a candidate appears.
