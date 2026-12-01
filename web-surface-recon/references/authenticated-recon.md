# Authenticated recon with a throwaway account

The unauthenticated surface is usually the hardened one. On DataCamp (Intigriti) every
unauthenticated candidate was correct-by-design (CORS allowlist, health leak, public
translations, header gates, WAF SSRF). The one **High** finding only appeared *after*
registering a free account. So: do not conclude "program is clean" until you have swept
the authenticated surface yourself.

You do NOT need the user to drive Burp for a first pass. curl + a cookie jar is enough
to prove missing authorization (the 401-vs-200 contrast is the whole finding).

## 1. Disposable inbox

mail.tm (no signup, JSON API):

```bash
# pick a domain
curl -s https://api.mail.tm/domains
# create account
curl -s -X POST https://api.mail.tm/accounts -H 'Content-Type: application/json' \
  -d '{"address":"<random>@<domain>","password":"<random>"}'
# get bearer
curl -s -X POST https://api.mail.tm/token -H 'Content-Type: application/json' \
  -d '{"address":"<random>@<domain>","password":"<random>"}'
# read messages
curl -s https://api.mail.tm/messages -H "Authorization: Bearer <token>"
```

Note: `/domains` may return a bare JSON array (not `{"hydra:member":[...]}`) — handle both.

## 2. Register on the target — read the real form, don't guess

- Harvest the CSRF token from the signup page: `GET /users/sign_up` → regex
  `name="authenticity_token" value="([^"]+)"` (Rails) or `csrf-token` meta (others).
- The plain form action often `404`s because the SPA posts elsewhere. Grep the bundle:
  `grep -o -a -E '.{80}register|sign_up|signup.{120}' js/*.js`.
- JSON variant frequently exists and gives structured errors: `POST /users.json`.
- DataCamp specifics (worked): `POST https://www.datacamp.com/users.json` with
  `X-CSRF-Token: <from /users/sign_up>` and body `{"user":{"email":...,"password":...}}`
  → `302 /onboarding/interstitial`. Login: `POST /users/sign_in`
  (`user[email]`/`user[password]` + `authenticity_token`).
- **Verification email may never be needed** — check login first before waiting on inbox.

## 3. Persist the session

```bash
curl -s -c jar.txt -b jar.txt ...
```

Inspect the jar and identify the REAL auth cookie. On DataCamp:
`_dct` (JWT, `.datacamp.com`), `authentication_token`, `__Secure-_datacamp_session`.
Decorative/ignorable: `dc_logged_in`, `unsafe_logged_in`, `unsafe_user_id`, `_cfuvid`.

**Test the "unsafe" cookies as a bypass before trusting them** — names like
`unsafe_user_id` tempt you to forge them. Here, forging `unsafe_user_id=1` changed
nothing (still 403); the server derives identity from `_dct`. Don't assume the name.

## 4. Sweep and diff against the unauthenticated baseline

For each in-scope host, hit the same paths with and without the jar and record the
status delta. The interesting row is always **401/403 without cookie → 200 with cookie**.
Then take each such endpoint and ask: *should THIS user see THIS object?*

## 5. The authz contrast (what made the finding)

Prove three things separately and paste all three:

1. **Protected when anonymous** → `401 {"message":"User is not logged in"}`.
2. **No entitlement** → a separate call proves the attacker is lowest tier:
   `product-access` → `{"user":{"type":"b2c"}}`, `credit-grant/all` → `{"creditGrants":[]}`.
3. **Still 200 with the object** → `GET /api/v1/sandbox/1` returns the full record.

Then **enumerate sequential IDs** (`/api/v1/image/1..15`) — 11/15 returned full objects,
proving it is not a single mis-scoped row but an unrestricted, enumerable catalogue.

## 6. Over-exposure: use the front-end bundle as the arbiter

When a response mixes legitimately-client-needed fields with server-side ones, the
bundle decides. Grep the production MFE/chunk for each field name:

```bash
grep -c "baseInstance" js/mfe/dcmfe_mfe-app-sandbox.js   # 0 → front-end NEVER reads it
grep -c "snapshotId"   js/mfe/dcmfe_mfe-app-sandbox.js   # 0 → pure server-side leak
grep -c "\.password"   js/mfe/dcmfe_mfe-app-sandbox.js   # >0 → client does use it
```

Result: `password`/`username` are (arguably) by-design because the client passes them to
a `cloud-login` script; `baseInstance` (EC2 id) + `snapshotId` (AMI id) + `instanceType`
are **never referenced** → indefensible over-exposure. This distinction is what stops a
triager closing it as "the app needs that data".

Also look for non-production leftovers reachable by the same endpoint (`test-image`, id 6)
— evidence the catalogue is unfiltered.

## 7. GraphQL behind a free account

- Public bundles often embed the **full introspection JSON**: grep chunks for `"__schema"`
  (DataCamp's `mfe-app-custom-tracks.js` carried 616 KB / 300+ types). Even with
  server-side introspection disabled, you get the schema to target.
- Find the JSON endpoint by host/path, not by guessing: `app.datacamp.com/groups/graphql`
  returned the SPA HTML for POST, while `www.datacamp.com/groups/graphql` returned JSON.
  Send `{__typename}` to each candidate to locate the real one.
- `slugs`/`ids` args are often **lists** (`[1,2,3]`), not scalars — a scalar arg type in
  the schema with a list literal still parses.
- Expect scoping-by-membership: a fresh account with no group gets `[]`/`null` and
  explicit `type: NOT_ALLOWED` on `joinGroup`/`waitingListByUser`. That is correct — record
  as tested-and-clean, do not report.

## 8. Assertion-based verification (user's rule: no assertions = not a test)

Write `verify_finding.py` that prints PASS/FAIL per check and `sys.exit(1)` on any failure.
Minimum set for an access-control finding:

```
precondition : attacker lowest tier / no entitlement
deny         : unauthenticated → 401
allow        : authenticated → 200
fields       : password non-empty; baseInstance startswith "i-"; snapshotId startswith "ami-"
enumerable   : >=N sequential ids return the object
over-exposure: front-end bundle contains 0 occurrences of baseInstance/snapshotId
```

Run it and report the exit code in the write-up. "I saw a 200 once" is not evidence.

## Verdicts (correct-by-design — do NOT report)

- 401→200 on `/api/v1/<resource>/<own-id>` where the id is your own → normal.
- `{}` / `null` / `[]` for a user with no membership → scoping works.
- A service-identity header (`X-User-Id`, `X-Client-Service-Name`) → still 401/403 without
  a session; the header is an identifier, not a credential.
- `unsafe_user_id` / `unsafe_logged_in` cookies → not trusted; forging them does nothing.
- CORS reflecting only the app's own origin (`https://www.datacamp.com`, `https://datacamp.com`)
  and NOT `evil.com` / `null` → allowlist, not a finding.
- A `500 Internal server error` on a numeric id where the real route takes a UUID → route
  mismatch, not a vuln (find the real shape in the bundle: `userAssessmentUuid`, `?token=`).
