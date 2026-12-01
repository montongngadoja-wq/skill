# Webhook / Drain / Alerting Sinks as SSRF, and Attribution Controls

SaaS products that "push on change" (webhooks, log drains, SIEM connectors, alert
routes, CI test deliveries) are server-side fetchers reachable from a normal account.
This is the first place to look when the product has no obvious `url=` parameter.

## 1. Find the sink and its real route from the bundle

1. Grep the loaded bundles for the feature path: `webhook`, `log_drain`, `logDrain`,
   `alerting`, `destination`, `sink`, `integration`, `payloadBody`.
2. Pull the page's own chunk (`performance.getEntriesByType('resource')` filtered to
   `.js`, then download it) — page chunks contain the literal template strings
   `` `/workplace/${id}/projects/${p}/webhooks/${hook?.id ?? "add"}` `` that reveal
   create, edit, delete, enable/disable routes at once.
3. Read the plan gate too: feature quotas live in the transformer chunk
   (`enclave_webhooks`: developer/team/enterprise counts). A sink gated behind a paid
   tier is not reachable on a trial account — check before spending requests.

## 2. Driving dashboard POSTs (framework prerequisites)

- **CSRF first.** Server-rendered dashboards usually expose the token in the
  hydration blob (`window.<APP>_CONFIG.hydrationContext.csrfToken`, `window.config.csrf`).
  Send it as a body field `_csrf` (the app's own XHR helper does exactly that).
- **A form POST without `_csrf` returns the SPA HTML shell or an HTML error page with
  HTTP 200/400 — not a JSON error.** A "pending forever" or blank-body response after
  submit usually means the CSRF token was missing; comment out the UI path and POST
  JSON directly with `_csrf` to see the real message.
- **Identifier shape matters.** Nested selectors (config/env/scope ids) often take the
  *slug* (`dev`) while the API listing returns a uuid `id` for the same object; sending
  the uuid yields `Config <uuid> not found`. Confirm from the create response echo.
- **Long-running creates:** creation may run a synchronous test delivery, so the POST
  can hang for minutes while the object is already persisted. Do not conclude failure —
  re-GET the list and read the log page. Fire the fetch without awaiting and store the
  result in `window.__r`, then poll, so a client-side timeout does not abort the request.

## 3. Observability: what the log actually gives you

| Log column | What it proves |
|---|---|
| attempt number 1..N | one trigger fans out to N retries; do not read a single attempt as the result |
| final status code | server-side fetch happened, and which code the target returned |
| response body / headers | usually absent → this is blind SSRF, not data exfiltration |

Never upgrade a status code into "credentials read". Absent body reflection, the
finding is blind SSRF with internal reachability as the only claim.

## 4. Attribution matrix (run all cells in one trigger)

| Target | Filter blocks private ranges | Real internal reach |
|---|---|---|
| external echo with a known code (`httpbin.org/status/418`) | 418 | 418 |
| `http://10.255.255.1/` (private, unroutable) | 403 (proxy) | timeout / error |
| `http://127.0.0.1/` (loopback, nothing listening) | 403 | refused / error |
| `http://169.254.169.254/latest/meta-data/` | 403 | 401/405 (AWS) or 403-with-header-hint (GCP) |
| `http://metadata.google.internal/...` | 403 | 403 only if DNS resolves internally |

Uniform status across the two control rows ⇒ egress proxy/filter. Stop, write it to the
dead-end table as mitigated, and move to another bug class: this is not a reportable SSRF.
Cross-scheme redirect evidence (https → http → target) is what makes the plaintext
internal request plausible; the controls are what decide whether it landed.

## 5. Housekeeping

- Delete every test sink (`POST .../webhooks/delete {id}`) and remove test secrets when
  done; leaving objects behind muddies later phases and can hit plan quotas.
- Quota exhaustion looks like a validation error (`Your workplace has reached its limit`),
  not a permission error — delete then retry instead of assuming the feature is gated.
