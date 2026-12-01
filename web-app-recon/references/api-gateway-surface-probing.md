# API Gateway Surface Probing

When the JS bundle names a backend origin that is a **gateway** (Kong, Envoy, AWS
API Gateway, Fastify behind a proxy) rather than the app itself, the gateway is the
highest-value target: it routes to every internal service and its own discovery
endpoints are often public.

## 1. Find the gateway's service-map / config endpoint first

Gateways that drive client routing ship a discovery document. Probe,
unauthenticated:

```
/api/v1/common/services     /__getinfo          /api/config
/services                   /_/routes           /status
/health                     /api/v1/services    /gateway/routes
```

A hit returns the internal service list, each service's path prefix, and the route
table — the whole internal API surface in one response, with no account. Record it
verbatim; it is both recon input and a candidate disclosure finding.

## 2. Walk every service prefix the map names

Each prefix routes to a different backend with its own, frequently weaker, auth.
Test each with the headers the bundle shows the client sending. Do not assume one
auth scheme covers the gateway.

### 2a. Build the prefix wordlist by cross-product (the high-yield move)

A service map names services; the app's DEX/JS bundle names API paths. Neither
alone finds much — **the cross-product finds routes no single source reveals**.
Verified shape: a gateway served a service map at `/api/v1/common/services`
(18 services) and returned `404 "no Route matched"` for every `api/v1/*` path, yet
`<service-name>/api/v1/*` returned **30 endpoints with HTTP 200** — including
`common/authenticators`, `users/getPassengerProfile`, `passenger/withdrawal`.

```python
# 1. API paths from the DEX/JS bundle (strings starting api/ or v1/ v2/)
paths = {l.strip() for l in open("dex_strings.txt") if re.match(r"^api/", l.strip())}
# 2. service names AND prefixes from every service map you have already read
prefixes = ["kronos/", "nominatim/", "talos/", "dispatch/", ...]
# 3. cross-product, plus the de-prefixed and re-prefixed variants
out = set(paths)
for p in paths:
    for pre in prefixes:
        out.add(pre + p)                        # talos/api/v1/users/getWallets
        out.add(pre + p.replace("api/", ""))   # talos/v1/users/getWallets
for p in paths:
    out.add(p.replace("api/", ""))             # v1/users/getWallets
    out.add("v1/" + p.replace("api/v1/", ""))
    out.add("v2/" + p.replace("api/v2/", ""))
```

Run it with `-mc 200,400,401,403,405,500` and **discriminate on response length as
well as status**: a `403` whose byte length differs from the known geo-block page is
a different response and must be read, not discarded.

**Recurse the map.** The winning prefix usually exposes its *own* service-map
endpoint (`talos/api/v1/common/services`) carrying hostnames the first map never
named — internal API hosts, a CloudFront distribution ID, a full route table with
`path_name` values. Each new map is a new prefix set and a new host list.

### 2b. Every hostname the map names is a target — and most will be blocked

Resolve each, then probe. Expect the internal hosts to be geo/IP-blocked at the
edge while the gateway that fronts them stays open. A `526 Invalid SSL certificate`
on one of them is a Cloudflare Full-SSL/origin-cert misconfiguration, **not** a
finding — "SSL issues" is a near-universal program exclusion. Record it as a
misconfiguration note and move on. `NXDOMAIN` on a map-named host means
internal-only or decommissioned; note it, do not report it.

## 3. Distinguish an identity header from a credential

Grep the bundle for the headers the client sets on every call.

| Header shape | What it is | How to test |
|---|---|---|
| `Authorization: Bearer <token>`, `x-*-access-token` | **credential** | Forge: empty, random string, `alg:none` JWT, HS256 with a garbage signature. A 401/403 that names the header means the server validates it. |
| `x-*-user-id`, `x-app-user-id`, `x-tenant-id` | **identity assertion** | Sweep the value across a range and hash each response body. N distinct hashes for N IDs means the endpoint keys off the client-supplied identity — that is the finding. |

A gateway that forwards identity headers to backends which trust them lets any
caller name any user. That is broken authentication at the architectural level and
is a different (and payable) class from a missing token check.

## 4. A bucket prefix on a gateway is an unauthenticated object store

If a service-map prefix or bundle path resolves to `drivers-selfies/`,
`profile-images/`, `documents/`, `cnic-front/` and a filename returns bytes, you
have a proxied S3/GCS bucket. Probe:

```
?list-type=2      ?prefix=        ?max-keys=10
?delimiter=/      ?acl            ?location
```

Then traversal: `../`, `%2e%2e/`, `..%2f`.

**Reading the result:**

| Result | Meaning |
|---|---|
| `ListBucketResult` XML with `<Key>` entries | **Public listing** — count the keys, never print or store them. |
| Empty body, `application/x-directory` | Listing denied at the gateway; the prefix still resolves. |
| `AccessDenied` XML on `?acl` / `?location` | S3 denies the operation; the proxy passes through. |
| 200 + bytes for a guessed filename | The object is public-read. |
| `AccessDenied` XML for a guessed filename | Either absent or not public — S3 returns AccessDenied instead of NoSuchKey when `s3:ListBucket` is denied, so you cannot distinguish. |

**Listing denied + a known filename served = reachable-but-unenumerable.** Report
exactly that. Do not claim mass PII access, and do not enumerate real user objects
when the policy says stop-and-report on encountering user data.

## 5. Record the auth contract per route, not per host

One gateway fronts services running three different auth schemes. "The API requires
a token" is never true of the whole surface. Build a per-route table:

```
route                              auth scheme              enforced?
/kronos/v1/partner/summary         x-kr-user-id (identity)  no — accepts any value
/kronos/v1/bookings/customer       x-lb-user-token          yes — upstream rejects dummy
/v1/wallet                         x-dispatch-access-token  yes — 403 without, 401 if forged
/v1/partner/categories             none                     public by design?
```

That table is the deliverable when the hunt yields no payable finding: it tells the
next session exactly where the weak seam is.

## 6. Map an undocumented endpoint's schema by iterating on its own errors

When a route exists but no bundle documents its body, the endpoint discloses its
schema one field at a time. POST an empty JSON object, read the error, add the
field it names, repeat until the error changes shape:

```python
seed = {"full_name": "x", "device_type": "android", "i_agree": True,
        "dType": "android", "country_code": "ID", "lat": 0.0, "lng": 0.0,
        "phone": "0000000000", "phone_number": "0000000000", "otp": "000000"}
d = {}
for _ in range(15):
    r = post(path, d)
    m = (re.search(r'"([a-zA-Z_0-9]+)" is required', r.get("message", ""))
         or re.search(r'Please send ([a-zA-Z_0-9]+)', r.get("message", "")))
    if not m or m.group(1) in d:
        break                     # error changed shape -> schema mapped, or a real gate
    d[m.group(1)] = seed.get(m.group(1), "x")
```

Seed values from the DEX/bundle string table so the loop clears validation rather
than tripping the next check on a malformed value. Two error shapes mean different
things and both are useful: a framework/Joi error names the missing **field**,
while an auth error names the missing **header** — reaching the second one means
the schema is fully mapped and you are now testing auth.

**Stop conditions that are findings, not failures:**
- The loop clears every field check and reaches a real gate (auth error, or a
  business-logic error) — you now hold the exact request shape to test.
- A field never resolves across every plausible spelling (`phone`,
  `phone_number`, `phoneNumber`, `msisdn`, `mobile`, `number`) — the value is
  built client-side or nested. Note it and move on instead of guessing forever.

**Never let the loop fire a live side effect.** Seed identifier fields with values
that fail the server's own format check (`0000000000`), so no OTP, email, or write
reaches a real third party. Confirm that guard fires *before* supplying a real
value — a registration loop that messages a stranger's phone is an RoE violation,
not recon.

## 7. The auth-method endpoint is an OTP-rate-limit lead

Gateways fronting phone-auth apps expose the authenticator list, usually
unauthenticated and usually geo-conditional on `lat`/`lng`:

```
GET /<prefix>/api/v1/common/authenticators?lat=<>&lng=<>&user_type=p&device_type=android
```

The response names every delivery channel (`SMS`, `CALL`, `WhatsApp`,
`OFFICIAL_WHATSAPP`, `MISS_CALL`) **and the brute-force budget**:
`max_attempts`, `max_incorrect_attempts`, `auth_timer`, `otp_unblocked_at`, plus a
`uuid`.

Two things to do with it:

1. **Vary `lat`/`lng` across countries.** A channel list that changes with
   coordinates tells you which methods exist per region, and a channel that
   appears only for non-domestic coordinates is a routing quirk worth recording.
2. **Find what the attempt budget is keyed on.** If `max_incorrect_attempts` /
   `otp_unblocked_at` are enforced per `uuid` and that `uuid` is client-supplied
   or rotatable per request, the budget resets on every call and OTP brute force
   becomes viable — a payable auth-bypass class. Test by re-requesting the list
   with a fresh `uuid` and checking whether the counter resets.

`user_type` is frequently a closed enum (`p`/`d`, not `passenger`/`driver`); a
validation error naming the valid values is the fastest way to learn the enum.

## Pitfalls

- **A 400 validation error does NOT mean the endpoint is unauthenticated.**
  Frameworks validate the body/query *before* the auth middleware runs, so an
  endpoint that demands a token still answers `400 "state" is required` when you
  omit a parameter. Supply **complete valid parameters** and re-test — only a 200
  or a 403 tells you whether auth is enforced. The tell is the error shape: a
  Joi/framework validation error lists the missing *field*; the auth error names the
  missing *header*. Reading a 400 as "no auth" invents a finding; reading it as
  "auth bypass" writes a broken report.
- **A gateway service map is a disclosure finding, not just recon.** Check it
  against the program's exclusion list before deciding — version/banner disclosure
  is usually OOS, a full internal route table usually is not.
- **Client-side role gates prove nothing about the API.** `"admin" !== u.role` in
  the bundle only shows the UI hides features. Record the role values and the gated
  routes, then test those routes directly.
