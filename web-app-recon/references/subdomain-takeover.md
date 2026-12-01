# Subdomain Takeover — detection, verification ladder, impact

Anonymous-friendly bug class: needs **no account**, so it works where every post-auth
class (IDOR/authz/tenant isolation) is blocked. When a session has burned many targets
on "no login" constraints, this is the class to pivot to.

Three phases: **detect** dangling candidates → **verify** the target is genuinely
unclaimed → **prove impact** using the program's own grading criteria.

---

## 1. Enumerate and resolve

`subfinder -d <domain> -silent` (add `-all` for wider sources). `-silent` caps around
300 lines per domain; for full coverage run per-domain and merge:

```bash
for d in a.com b.com; do subfinder -d $d -silent -all > sdto/$d.txt; done
cat sdto/*.txt | sort -u > sdto/all.txt
```

### DNS over HTTPS — works with no `dig`, no dnspython

On a bare Windows box there is often no `dig`/`host` CNAME support and no `dnspython`.
DoH needs nothing but stdlib:

```python
def doh(name, typ="A"):
    url = f"https://dns.google/resolve?name={name}&type={typ}"
    r = json.loads(urllib.request.urlopen(
        urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}),
        timeout=20, context=ssl._create_unverified_context()).read())
    return r.get("Status"), r.get("Answer", []), r.get("Authority", [])
```

`Status` 0 = NOERROR, 3 = NXDOMAIN. Query `type=CNAME` per host to find the target,
then `type=A` on the target. **Cross-check with a second resolver**
(`https://cloudflare-dns.com/dns-query?name=...&type=A` with
`Accept: application/dns-json`) — agreement from two independent resolvers is what
makes the NXDOMAIN claim defensible.

---

## 2. The verification ladder (do not skip rungs)

A dangling CNAME alone is **not** a finding. Climb in order; stop when a rung fails.

| # | Check | Passes when |
|---|---|---|
| 1 | CNAME exists | Host resolves to a third-party target |
| 2 | Target is NXDOMAIN | **Authority section** is the provider's own SOA (proves the resource is gone at the provider, not a local resolver quirk) |
| 3 | No wildcard on the parent zone | NXDOMAIN is specific to this name, not zone-wide behaviour |
| 4 | Control host from the same zone resolves | A live sibling target resolves normally → the NXDOMAIN is per-profile, not per-service |
| 5 | Service is claimable | Fingerprint table below, and the provider lets anyone register the name |
| 6 | Name unclaimed at the provider | Definitive check — portal "green tick" / successful registration attempt |

Rung 6 is the only *definitive* proof. When it cannot be run (no account), the report
**must say so explicitly** — see `bug-bounty-reporting` §"State the claimability gap".

### Evidence to capture at each rung

- Both resolvers' raw `Status` codes and the full `Authority`/`SOA` line
- `crt.sh` certificate count **and latest expiry date** for each host
  (`https://crt.sh/?q=%25.<host>&output=json`) — a still-valid cert proves the host is
  still in the org's automation while the backend is gone. This is the strongest
  "actively dangling, not abandoned" signal.
- The live sibling/control host's resolved chain
- `getaddrinfo failed` from an HTTP attempt (name does not resolve at all)

---

## 3. Cloud-service fingerprint table

| Service | CNAME pattern | Claimable? |
|---|---|---|
| AWS S3 website | `*.s3.amazonaws.com` / `s3-website-*.amazonaws.com` | Yes |
| Azure App Service | `*.azurewebsites.net` | **Yes** (paid precedent) |
| Azure Cloud Service | `*.cloudapp.net`, `*.cloudapp.azure.com` | Yes |
| Azure CDN | `*.azureedge.net` | Yes |
| Azure Blob | `*.blob.core.windows.net` | Yes |
| Azure API Mgmt | `*.azure-api.net` | Yes |
| Azure Traffic Manager | `*.trafficmanager.net` | **Yes, but FP-prone** — see below |
| GitHub Pages | `*.github.io` | Yes |
| Heroku | `*.herokuapp.com` | Yes |
| Vercel | `cname.vercel-dns.com` | **No** ("edge case") |
| Fly.io | `*.fly.dev` | **No** |
| Shopify | `shops.myshopify.com` | **No** ("edge case") |
| CloudFront (live) | `*.cloudfront.net` | No — dangling but provider-managed |

Consult **can-i-take-over-xyz** (authoritative community fingerprint list) before
claiming any service. Absence from that list is a *negative* signal, not proof — some
claimable services are unlisted.

### Azure Traffic Manager is special (false-positive prone)

`trafficmanager.net` is **not** on can-i-take-over-xyz, and a Traffic Manager profile
with no endpoints still returns NXDOMAIN — so NXDOMAIN alone can be a false positive.

It **is** documented as dangling-DNS-vulnerable by Microsoft Learn ("after the
reservation expires, any Azure subscription can claim the DNS name") and by Stratus
Security's Azure takeover guide. The definitive check is the **green tick in the Azure
portal** when creating a profile with the identical name.

Corroborate before reporting:
- Authority SOA must be `tm1.dns-tm.com` / `hostmaster.trafficmanager.net`
- Compare against a **live** `*.trafficmanager.net` profile (resolves to
  `*.cloudapp.azure.com`) — proves the zone works and yours is specifically gone
- Prefer hosts whose profile **naming series** matches a previously paid report

---

## 4. Impact — prove it with the program's own criteria

Programs often state their grading criteria on the SDTO asset itself. Read it, then
collect exactly that evidence. Starbucks' wording: takeovers are "evaluated on their
severity considering **cookie scoping**, historical significance and potential traffic
volume."

### Cookie scoping — the decisive test

Fetch the apex and inspect `Set-Cookie` headers. If session/auth cookies are scoped
`Domain=.example.com`, **every subdomain receives them**, so a hijacked subdomain
harvests the cookies of any logged-in visitor.

```python
# parse Set-Cookie for name + Domain attribute
for h in resp.headers.get_all("Set-Cookie") or []:
    name = h.split("=")[0].strip()
    dom  = re.search(r"Domain=([^;]+)", h, re.I)
```

Report the cookie names and the shared `Domain=`, and mark which ones are auth/session
cookies (`.SbuxAuth`, `.SbuxA0Auth`, `sbux_urid`, `mfa-challenge-ref` …).

> **Honesty gate:** on public pages these cookies are usually issued *empty*. What you
> have proven is the **scope** (`Domain=`), not a captured session token. Say so in the
> report — inferring "session hijacking" from cookie scope is legitimate, but claiming
> you captured a live token is not. Write it as "an attacker controlling this host
> receives these cookies" and note the values populate only when authenticated.

### Historical significance

crt.sh certificate count + latest expiry (a cert valid into next year = still in
automation/inventory). Also useful: whether the subdomain appears in Wayback or is
referenced by live pages.

---

## 5. Precedent hunting (do this — it wins severity arguments)

Search disclosed reports and writeups for `<brand> + subdomain takeover` before writing.
A **paid report on the same vendor using the same service** is the strongest possible
severity argument.

Worked example: Starbucks report **#325336** paid **$2,000** for
`wfmnarptpc.starbucks.com` → `s00149tmppcrpt.trafficmanager.net` (NXDOMAIN). A later
finding in the *same profile naming series* (`s00149tmpdvpos`, `s00150tmpctpim`) is
therefore near-precedent. Related: #661751 (paid), #665398 (High, CVSS 7.5,
`azurewebsites.net`).

Pattern: check whether the precedent used the **same provider**, the **same CNAME
pattern**, and ideally the **same naming series**. Quote report ID + method + payout.

---

## 6. Ethics / scope guardrails

- **Never** serve content on a hijacked host, and **never** capture a real user's
  cookies. Registering a name to prove claimability is standard PoC practice — but
  release/delete it immediately after confirming, and never leave it live.
- Verify the host is **not** on the program's out-of-scope list. An in-scope apex does
  not cover every subdomain (`apply.`, `careers.`, `athome.` were OOS for Starbucks).
- Check which regional program scopes the host — same brand, different programs.
- State in the report that no infrastructure was claimed/touched, if you did not claim it.
