# Subdomain takeover (dangling DNS) — anonymous recon and defensible proof

Validated end-to-end 2026-09 against a live paid-bounty target. This class is worth
reaching for precisely because it needs **no account**: everything is public DNS and
public HTTP, so the "can't verify anything without logging in" wall that blocks most
web-app bug classes does not apply. When login-gated surfaces keep returning zero,
switch here.

## 1. Enumerate, then take the FULL list

```
subfinder -d <apex> -silent
subfinder -d <apex> -silent -all
```

`-silent` alone caps output (commonly ~300/domain) and hides the tail. Always follow
with `-all`, union, and de-duplicate before judging coverage — otherwise your
denominator is wrong and live candidates go unexamined.

## 2. Resolve CNAMEs without `dig`/`dnspython`

Neither binary is guaranteed present. DNS-over-HTTPS gives clean JSON with stdlib
only, and threads fine for hundreds of lookups:

```python
import json, ssl, urllib.request
def doh(name, typ="A"):
    url = f"https://dns.google/resolve?name={name}&type={typ}"
    req = urllib.request.Request(url, headers={"User-Agent": "recon"})
    with urllib.request.urlopen(req, timeout=15,
                               context=ssl._create_unverified_context()) as r:
        return json.loads(r.read())     # Status: 0 = NOERROR, 3 = NXDOMAIN
```

Cross-check anything interesting against **Cloudflare**
(`https://cloudflare-dns.com/dns-query?name=<n>&type=A` with `Accept: application/dns-json`)
so one resolver's quirk cannot manufacture a finding.

### Two resolver pitfalls that produce a FALSE "it is claimed now!"

These both bit in one session and nearly caused a real finding to be withdrawn.

- **The endpoints have different paths.** Google is `dns.google/resolve`; Cloudflare
  is `cloudflare-dns.com/dns-query`. Hitting Cloudflare on `/resolve` returns
  **HTTP 404** — an exception mid-loop, which can leave you believing the first
  resolver's answer was the only one. Assert the HTTP status before trusting a body.
- **Count record types exactly, never loosely.** A helper written as
  `n = sum(1 for a in ans if a["type"] in (1, 5))` reports `A=1` for a host that has
  **only** a CNAME. That reads as "the host resolves now — it's been claimed!", the
  single most damaging false conclusion in this class. Filter the exact type you asked
  for (`== 1` A, `== 5` CNAME, `== 6` SOA) and re-verify before changing any verdict.
  Self-correct visibly in the report if you published a number from a bad check.
- **Re-verify a surprising "it changed!" result before believing it.** In the same
  session this bug produced a `Status=0` + `A=1` reading on all three hosts mid-session —
  indistinguishable at a glance from "someone claimed them while I was working", which
  would have meant withdrawing the finding. A clean re-run showed `Status=3` (NXDOMAIN)
  on both resolvers. **A verdict-flipping surprise gets a second, independently-written
  probe before any conclusion** — a bad counter, a wrong endpoint path, or a cached
  answer all mimic a real change in the world. Never act on one reading of a state
  transition.

## 3. The three-signal test — all three, or it is not a finding

1. **CNAME present** to a provider name.
2. **Target does not resolve** — `NXDOMAIN` (`Status: 3`), from **two independent
   resolvers**.
3. **The NXDOMAIN comes from the provider's own authority** — inspect the SOA in the
   response. Provider-zone SOA = the resource genuinely does not exist there.
   Parent-zone SOA = ordinary delegation, not dangling.

Then add:

- **Positive control** — resolve a *sibling* provider resource known to be live and
  show it resolves normally. Proves the NXDOMAIN is specific to the dead resource,
  not a property of the provider zone.
- **No-wildcard check** — a wildcard in the parent zone makes every NXDOMAIN reading
  meaningless.

## 4. Prove the host was real

`crt.sh` history (`https://crt.sh/?q=<host>&output=json`) is the cheapest evidence a
hostname belongs to the target's estate. Certificate **count** and **current
validity** matter: a host with a dozen certs, the newest valid years out, is wired
into live automation — exactly the "historical significance" signal programs score.
One ancient cert is far weaker.

## 5. The impact argument that lands: cookie scoping

Takeover is often waved off as "just a dangling record". The argument that survives
is checkable anonymously — fetch the apex over HTTPS and read every `Set-Cookie`:

- Cookies with `Domain=.example.com` (parent-domain scope) are sent by the browser to
  **every** subdomain, including the one you can take over.
- If any are session/auth cookies, whoever claims the dangling resource receives them
  from any victim visiting the taken-over host → session hijacking / account takeover.
- Also note user-id, MFA-challenge and preference cookies — they corroborate that the
  broad scope is deliberate.

**State the boundary honestly.** The *scope definitions* are directly observed; an
auth cookie's *value* is only visible to a logged-in session. Write "the scope
definition permits X", never "I stole X", and mark that limit explicitly in the
report. Triagers reward a stated limit and punish an overstated one.

## 6. Check claimability before asserting it

- Consult **can-i-take-over-xyz**. `Vulnerable` = usable. `Edge case` /
  `Not vulnerable` = **do not claim** (Vercel, Fly.io, Shopify and similar are
  commonly edge-case; a dangling record there is not a takeover).
- **Absent from that list is a yellow flag, not a green one.** Go to the vendor's own
  docs: several cloud providers name the resource types vulnerable to dangling DNS
  and state the reclaim rule ("after the reservation expires, any subscription can
  claim the name").
- The **definitive** confirmation for cloud providers is registering the name in the
  provider portal and seeing it accepted ("green tick"). That is a real action against
  third-party infrastructure.

### Azure status as of 2026-09 (a snapshot — re-verify, it changes)

| Service | Status |
|---|---|
| `azurewebsites.net`, `cloudapp.net`, `azureedge.net`, `blob.core.windows.net`, `azure-api.net`, `database.windows.net` | `Vulnerable` on can-i-take-over-xyz |
| **`trafficmanager.net`** | **not listed** — yet reclaimable. Microsoft's own dangling-DNS guidance names `*.trafficmanager.net` and states that after the reservation expires any Azure subscription can claim the name; Stratus Security publishes a Traffic Manager PoC guide. Absence from the list ≠ safe. |
| CloudFront, Azure Front Door | vendor-managed — **not** claimable; drop these early |
| Vercel, Fly.io, Shopify | `Edge case` — a dangling record there is not a takeover |

**Traffic Manager false-positive trap:** TM is flagged as FP-prone because a profile
can exist yet have no endpoint, or exist in a disabled state. Distinguish the two
explicitly in the write-up, or a triager will assume you hit the FP.

**Do not over-assert NXDOMAIN.** A pure NXDOMAIN proves the *record points at something
that does not answer* — it does **not** prove the provider-side name is unregistered.
A registered-but-disabled or endpoint-less profile can also fail to answer, and in that
case a reclaim attempt fails. So NXDOMAIN is a strong *dangling* signal, not a
claimability verdict. Only the provider's own availability API settles claimability
(see §6c). Report NXDOMAIN as "dangling"; keep claimability in the GAP section until
confirmed. This correction came from the same writeup that proved the class works — the
researcher explicitly warns "there might be disabled configuration with this subdomain
in Azure... even though externally it seems that takeover is possible, PoC creation
would fail."

### 6a. The reservation window is the real claimability clock

When a provider is **absent** from can-i-take-over-xyz, do not stop at "vendor docs say
it's reclaimable". Find the **reservation period** — how long the provider holds the
name after deletion before another tenant may take it. A short window is a strong
positive signal, and it is a *quantified, citable* severity argument.

Azure reservation periods (Microsoft Q&A #1215438, citing the official FAQ):

| Azure service | Name reserved for |
|---|---|
| `azurewebsites.net` (App Service) | **30 days** |
| `cloudapp.net` (classic cloud service) | 7 days |
| `cloudapp.azure.com` (VM) | 7 days |
| **`trafficmanager.net` (Traffic Manager)** | **~2 HOURS** |

Verbatim rule that makes the window the whole game: *"During the reservation period,
re-use of the DNS will be forbidden EXCEPT for subscriptions belonging to the Azure AD
tenant of the subscription originally owning the DNS."* And for TM specifically: *"It
can take up to 2 hours for the name to become available after a Traffic Manger profile
is deleted."*

**Counter-intuitive but decisive:** Traffic Manager's ~2-hour window makes it the
*most* takeover-friendly Azure service, not the least — despite being the one absent
from the public fingerprint list. A short reservation window is a **positive** signal.

### 6b. Bound the deletion date from crt.sh (proves the window has lapsed)

The reservation window only helps if the resource is *older* than it. Derive a deletion
bound from certificate transparency: a **per-host** certificate cannot be issued once
the name stops answering (DNS validation fails), so the last `not_before` is an
**upper bound** on deletion. Then show elapsed time ≫ reservation window.

Worked example — dead profiles still holding certs, newest issuance as the bound:

| Host | Last cert `not_before` | Entries | Wildcard? |
|---|---|---|---|
| `cdx-atm-sd.starbucks.com` | 2026-02-05 | 14 | no |
| `wfmnapimct.starbucks.com` | 2025-12-31 | 26 | no |
| `wfmnaposdv.starbucks.com` | 2025-12-31 | 24 | no |

Elapsed ≥7 months ≫ TM's ~2-hour reservation → the name has long been reclaimable by
any tenant. **Confirm the certs are per-host, not wildcard** (`wildcard=0`): a wildcard
cert proves nothing about the individual name, because it is issued for the zone.

### 6c. The safe confirmation: a READ-ONLY availability API

Microsoft exposes **no unauthenticated** availability check — every anonymous path was
tried and refused (`checkTrafficManagerNameAvailability` → **401**
`AuthenticationFailed`; `...RelativeDnsNameAvailability` → **404** `SubscriptionNotFound`;
`trafficManagerProfiles/<name>` → **401**; DNS TXT on the target → NXDOMAIN). So
confirmation requires a provider account — **the user's, not yours.**

Prefer the **read-only API** over the invasive portal route. It answers exactly the
claimability question and creates **nothing**:

```
GET https://management.azure.com/providers/Microsoft.Network/checkTrafficManagerNameAvailability
    ?api-version=2022-04-01&name=<profile>&type=Microsoft.Network/trafficManagerProfiles
Authorization: Bearer <ARM token>
```

`"nameAvailable": true` → claimability **proven**, severity ceiling reachable.
`false` → the name is still held; **do not** submit it as a takeover.

The portal equivalent is create-then-cancel (Create → Traffic Manager profile → type the
name → read the inline validation → **do not** click Create). Use it only if the API is
unavailable, and never leave the resource behind. **Both require an account; never create
one on the user's behalf, and never perform the claiming step without explicit approval.**
Ship the report with the gap declared and the API call written out as the optional
next step, so the user can close it themselves.

**Sibling-series control beats a random control.** Pick a live resource in the *same
naming series* as the dead ones (e.g. live `s00175tmd01` beside dead `s00149tmpdvpos`,
`s00150tmpctpim`, `s00199cdxtmna-sd`). Same provider, same account, same scheme — the
only variable is liveness. That is what makes "this one is specific" airtight.

### Triage the candidate list in cost order before deep verification

Cheap kills first; the expensive §3–§7 work should land on a handful of hosts, not
hundreds. Real funnel from one session: **900 subdomains → 43 CNAME candidates → 15
flagged → 6 HTTP-probed (all live, dropped) → 3 real NXDOMAIN** worth full treatment.

1. Keep only hosts whose CNAME points at a known-claimable service.
2. Drop CDN/vendor-managed targets (CloudFront, Azure Front Door).
3. HTTP-probe survivors — `200` with real content = live app, not dangling.
4. Run the three-signal test (§3) on the rest.
5. Run claimability (§6) on whatever survives.

**Sweep the WHOLE list for CNAMEs to the provider zone — do not just test your
candidates.** Instead of hand-picking suspects, resolve CNAME for *every* enumerated
subdomain, keep those pointing at the provider zone, then resolve **A** for each and
split live vs dead. Two things fall out for free:

- The **live ones become your control set** — same provider, same account, same naming
  scheme, the only variable is liveness. That is the sibling-series control §6 asks for,
  obtained without inventing one.
- The dead ones are exactly your findings, and the *ratio* is itself evidence.

Worked example: 900 enumerated subdomains → **12** CNAMEs to `*.trafficmanager.net` →
**9 resolve normally** (real Azure IPs: `d01`/`d02.productioncontroller`, `intg.mfa`,
`jss`, `bomgar`, `trace-cert`, `p01-tm`, `ssa`, `cloudid-dev`) → **only 3 dead**. "9 of
12 siblings in the same series are live; these 3 are the exception" is far stronger than
any external control, and it pre-empts "maybe the zone is just broken."

Note the two-step resolution: the **CNAME query** and the **A query** have *different*
statuses. A host can return NOERROR for CNAME while the A query returns NXDOMAIN — the
A-status is what determines dangling. Reporting the CNAME status as the DNS verdict is
the same class of error as §2's record-type miscount.

**Never perform the claiming step without explicit user approval.** Ship the report
with the gap declared and offer confirmation as a distinct option. If approved: claim,
capture proof, tear down immediately. A "probably claimable" must never become an
asserted "claimed".

### 6d. Read the program's proof bar BEFORE writing — it may require an actual takeover

Verification gets you to "this is genuinely dangling and claimable". It does **not** get
you to "this is submittable". Many programs define a **class-specific PoC form**, and for
SDTO the common requirement is a **hosted PoC proving you took the host over** — not
observational DNS evidence. Under that rule a flawless DNS package still closes
Informative or N/A.

Starbucks policy, verbatim:

> + **SDTO reports without a working proof of concept confirming you have control over the
>   subdomain in question.** → N/A
> + SDTO (or reports of similar nature) that do not demonstrate a valid PoC of taking over
>   the target subdomain in question. → Exclusion
> + ...if you report a subdomain takeover you encounter but **did not execute yourself**,
>   this would be closed as **informative**.
> + A valid demonstration is a **Proof of Concept html file hosted by you on the site with
>   your HackerOne username** ... in a sub-directory ... username as a comment in the markup.

So: **dangling ≠ taken over.** Observation = the "encounter" form. Only a demonstrated
claim satisfies the bar. Fetch the program's full policy text (GraphQL — see
`hackerone-program-selection`) and grep it for your class name plus `proof of concept`,
`PoC`, `demonstrate`, `N/A`, `Informative`, `Exclusions` **before** drafting.

Two consequences worth internalising:

- **The same policy that demands the takeover usually authorises it.** The Starbucks text
  above explicitly asks the researcher to take the domain over, with conditions
  (sub-directory, username in markup, nothing else served). Read a required active step as
  *sanctioned with conditions*, not forbidden — but never assume it is unbounded.
- **Severity: calibrate to disclosed precedent, not the declared ceiling.** All four
  disclosed Starbucks SDTO reports were rated **`high`**, none `critical`, despite the SDTO
  asset declaring `max_severity=critical`. Triage practice caps the class. Proposing the
  ceiling invites a downgrade.

Full worked case, including the gated-handoff shape when the PoC cannot be produced
(no provider account): `bug-bounty-reporting` →
`references/sdto-proof-bar-and-precedent.md`.

## 7. Mine the program's own paid history

Search for the program's prior reports on this class before writing. Programs that
have paid for takeovers repeatedly tend to keep paying, and a prior report naming the
**same provider and a sibling hostname pattern** is the strongest severity argument
available. Quote report id, host, CNAME target and award, then show your host matches
the pattern. Report the *evidence*, not the amount as an entitlement.

### 7a. The SOA discriminator — separate "already reported" from "still open"

Mining history raises an obvious objection: *"if a prior report exists, isn't mine a
duplicate?"* Settle it with one DNS lookup, no auth.

Resolve the **prior report's host** and read *which nameserver* answers the NXDOMAIN in
the `Authority` / SOA section:

- Authority = the **target's own** nameservers (first establish them with an `NS` query on
  the apex, e.g. `starbucks.com NS → udns1.cscdns.net`) → the target answered, so the
  **CNAME record is gone**. The prior finding was **remediated**.
- Authority = the **third-party provider's** nameservers (e.g. `tm1.dns-tm.com` for Azure
  Traffic Manager) → the CNAME is **still present and still dangling**; only the
  provider-side resource is missing.

Worked result:

| Host | CNAME | NXDOMAIN authority SOA | Reading |
|---|---|---|---|
| `wfmnarptpc.starbucks.com` (paid precedent, 2018) | **absent** | `udns1.cscdns.net` (target's own NS) | **remediated** |
| `datacafe-cert.starbucks.com` (paid precedent, 2019) | **absent** | `udns1.cscdns.net` (target's own NS) | **remediated** |
| `cdx-atm-sd.starbucks.com` (ours) | `s00199cdxtmna-sd.trafficmanager.net` | `tm1.dns-tm.com` (provider NS) | **still dangling** |

That converts "same class as a known report" into *"the known report was fixed; ours is a
currently-open instance"* — a much harder argument to dismiss. It also tells you whether
the program actually fixes what it pays for, which is useful context on its own.

**When a user raises the duplicate objection, the full three-line answer (asset identity,
the closely-spaced-precedent test, and this SOA discriminator) is written up in
`bug-bounty-reporting` → `references/duplicate-risk-defence.md`.** Note the ordering rule
there: duplicate is the *second* question — resolve the class's proof-form bar first
(§6d), or a non-duplicate finding is still unsubmittable.

## False-positive traps

- **Dangling ≠ takeover.** A CNAME to a centrally-managed provider resource can be
  dangling and still unreclaimable.
- **Provider-zone wildcards** make NXDOMAIN meaningless — check first.
- **A login page on the taken-over host proves nothing** — SSO-protected third-party
  hosting is not a claimable resource.
- **"Not found" bodies are not proof** — a provider's normal `404 page not found` for
  an unclaimed name is not an available resource.
- **Timed-out TCP on a host that resolves** = firewalled live host, not dangling.
- Don't infer reclaimability from the name pattern alone; verify against the provider.
- See the `DEPLOYMENT_NOT_FOUND` section in SKILL.md — platform-default "unassigned"
  pages are one platform-wide behaviour, never N findings.

## Report skeleton

Impact sentence first, then: affected-host table (host, CNAME target, DNS status,
cert count/validity) → raw resolver commands + output → positive control →
cookie-scoping evidence → impact → prior paid reports → claimability references →
**explicit GAP section** → remediation (remove dangling records; prefer provider alias
records that bind the record's lifetime to the resource).
