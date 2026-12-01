# DigitalOcean API CORS Finding (2026-09-22)

## Observed Behavior
- Host: `https://api.digitalocean.com`
- All `/v2/*` endpoints return `Access-Control-Allow-Origin: *`
- `Access-Control-Allow-Credentials` is present as an empty header value
- Response body on unauthenticated requests: `{"id":"Unauthorized","message":"Unable to authenticate you"}`
- Confirmed on endpoints: `/v2/account`, `/v2/regions`, `/v2/sizes`, `/v2/images`, `/v2/droplets`, `/v2/domains`, `/v2/firewalls`, `/v2/volumes`, `/v2/ssh_keys`, `/v2/certificates`, `/v2/kubernetes/clusters`, `/v2/databases`, `/v2/vpcs`, `/v2/load_balancers`, `/v2/reserved_ips`, `/v2/projects`, `/v2/apps`, `/v2/monitoring/endpoints`

## Why This Matters
- Standard CORS matrix tables in many bug bounty references say `ACAO: *` with credentials is not exploitable.
- DigitalOcean v2 API contradicts that: attacker-origin requests with `Origin: https://evil.com` still receive `ACAO: *`.
- Browsers/HTTP clients may attach cookies/auth context; if the server processes that context, the response is attacker-readable.

## Program Context
- DigitalOcean is on Intigriti.
- Scope includes `*.digitalocean.com`, `api.digitalocean.com`, `cloud.digitalocean.com`, etc.
- SSRF test endpoints exist but are internal-only and not externally reachable.
- 1-click catalog `/v2/1-clicks` is public (intentional, low severity).

## Lesson
- Do not trust the spec over observed behavior. If an API returns `ACAO: *` on authenticated endpoints, report it as a real CORS misconfiguration candidate and validate with attacker-origin requests before triaging out.
