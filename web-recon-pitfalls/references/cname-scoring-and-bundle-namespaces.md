# CNAME scoring, bundle namespaces, and mid-sweep rate limits

Three refinements to the anonymous-pass rules in the parent SKILL.md, each confirmed on a
live target. All three are about **not converting a non-signal into a finding**.

## 1. Score "no CNAME answer" as a non-candidate

On a 119-host enumeration: 74 live, 45 NXDOMAIN — and **every** NXDOMAIN host also returned
no CNAME answer. Those are *dead entries*, not *dangling records*, so the takeover candidate
set was empty even though the enumeration looked large.

Rule: a host is a takeover candidate only when a CNAME answer **exists** and points at an
unclaimed provider resource. Run the A and CNAME queries in the same sweep; host count is
not candidate count.

### Two false-positive traps in the provider class

- **A malformed CNAME target can still resolve.** One in-scope host's record was
  `came.vercel-dns.com` — a typo for `cname.` — and it resolved anyway, because the provider
  wildcard-answers its own DNS zone. A misspelled target under a provider that wildcards its
  zone is **not** dangling and not claimable. Check the provider's wildcard / edge-case
  status before writing it up.
- **Vendor-managed CNAMEs are never claimable.** `cname.vercel-dns.com`
  (can-i-take-over-xyz: *Edge case*), `*.zendesk.com`, `*.apidog.io` — the vendor owns and
  answers the target itself. If every existing CNAME in an enumeration is one of these,
  candidates = 0 no matter how many hosts resolved.

Both traps cost nothing to check and each one is a written-up finding you didn't send.

## 2. A namespace string in a JS bundle is not a URL prefix

A generated client module holds route-group / controller labels that read like path
segments: `public/anonymous`, `auth/refresh`, `public/check-user`. None of them are URLs.

Verified live: `/api/v1/public/anonymous/<route>` answered **404 for every one of 20+
guessed routes**, while `/api/v1/public/<route>` answered correctly — `public/anonymous` was
only a module name.

Rule: before spending a probe batch on a prefix you inferred from the bundle, resolve **one
route you know exists** beneath it. If the entire prefix 404s uniformly, the prefix is not
real. Keep the label as a *keyword* for guessing real sibling route names — it is just not a
path segment.

## 3. A rate limit that lands mid-sweep invalidates the rest of the batch

Cloudflare `Error 1015` is IP-wide and `requests` returns it as an ordinary response, so a
loop that keeps going silently records limiter bodies as if they were results.

Working discipline:
1. Write each probe's raw status/body to the persistent target dir
   (`C:\Users\User\<target>-recon\`) as you go — not only at the end.
2. On a 1015, stop the batch. Cool down (~45–60 s was enough on a CEX target).
3. Re-run **only** the batch that was cut off.
4. Treat any status observed after a 1015 as unobserved, not as evidence.

## 4. Non-production siblings are usually a faithful mirror, not a softer target

Before investing in `api-dev` / `api-qa` / `api-staging` siblings, probe both with and
without the gateway header. On this target they mirrored production exactly — same guard
message, same key, uniform 404s, no `swagger`/`openapi`/`actuator`/env surface — with only
the *data* differing per environment (a country list of 2587 vs 1234 vs 1085 bytes). A
different response byte-length is a config difference, not a weaker environment. Report the
sibling estate as mapped-and-hardened and stop there.
