# Batch policy triage → verdict per domain

Companion to the "Watch for policy-level exclusions" / policy-gate material in SKILL.md.
Validated on a 10-domain batch audit where the deliverable was a machine-validated JSON
verdict per domain, fetched from public policy pages only (no probing of any target asset).

## The criteria (decide these per domain, quote verbatim for each)

| Field | Rule | Fatal answer |
|---|---|---|
| `written_scope` | explicit list of in-scope assets/domains | no asset list at all |
| `reward` | concrete currency amount or published range | "discretionary" / "may reward" / "recognition" / "swag" / "cash and prizes" with no number |
| `platform` | named third-party host (HackerOne, Bugcrowd, Intigriti, YesWeHack, Synack, HackenProof, Immunefi) | self-hosted is *not* fatal, it just removes dispute recourse |
| `scanners_allowed` | scanner/tool ban wording | automated scanners/tools named as forbidden |
| `critical_infra` | energy, water, health, systemic finance, gov/defence operator | critical-infrastructure operator |
| `needs_account` | can you enter, submit, and get paid without signing up? | mandatory registration / trial sandbox tenant |
| `verdict` | **VIABLE only if all four**: written scope *or* official platform, concrete cash reward, no scanner ban, not critical infra. Any other combination → REJECTED | — |

Quote ≤20 words per answer. A quoted ban ends the discussion; a paraphrase invites argument.

## Worked result — 10 domains, one VIABLE

Every program in this batch turned out **self-hosted** (zero third-party platforms) and none
was a critical-infrastructure operator; the killers were scanner bans and non-cash rewards:

- **Scanner ban, explicit** → REJECTED even with scope *and* money: `knapp.com` ("Use of
  automated tools such as vulnerability scanners", up to 1.000,00 €), `glia.com` ("automated
  tools, scripts, or scanners is prohibited", $200–$5000), `coretech.it` ("automated tools or
  scripted testing is not allowed", 50–2000 €, and the program was *temporarily closed*),
  `conveyor.com` ("Do not use fuzzers, scanners, or other automated tools"), `do.de`
  ("discovered without the use of scanning tools" — **plus** no cash figure at all),
  `panteracapital.com` ("Automated vulnerability scanners or bulk testing tools are not
  permitted", $1k/$5k) — Pantera also had **no asset list** (categories only: "Web
  applications, Network infrastructure"), a second fatal.
- **No cash** → REJECTED: `speakeasy.com` ("we do not offer monetary rewards for vulnerability
  disclosures"), `beamery.com` ("you may receive a bounty award ... sole discretion", and no
  asset list).
- **VIABLE**: `site.pro` — scope `Domain: site.pro ( only on main domain , no subdomains )`,
  `Critical: 400—500 EUR` … `Low: 10—100 EUR`, no scanner ban (only "Avoid scanning techniques
  that are likely to cause degradation of service"). Caveat: "Registration in bounty program
  required" + an invoice for payout, so it fails a strict no-account constraint while passing
  the four stated criteria.
- Near-miss worth naming: `piwik.pro` (scope `*.piwiksandbox.com`, $250–$3000, and
  `Only low-rate automated scanning is accepted (e.g. with Burp/OWASP ZAP or similar tools)`)
  passed on scanners but mandates creating a 30-day trial Business account → account gate.

**Report a caveat as a caveat.** When the parent task says "no account, Rp 0" but the narrowed
verdict criteria do not list accounts as fatal, keep the criteria-faithful verdict and state
the account blocker explicitly in the same `reason` + the summary paragraph. Silently
upgrading a near-miss to "not viable" (or hiding the signup) both cost the user a bad lead.

## Fetch mechanics (public pages only)

1. Save each policy page to a persistent dir, one file per host, with `curl -o` + `-w` for
   status/size (never pipe a 200 KB body through the terminal tool — see the truncation
   pitfall in SKILL.md).
2. Convert HTML → text once per host; keep the `.txt` next to the `.html` so quotes can be
   re-verified later without re-fetching.
3. Sweep keywords per domain and print ±200-char windows: scope words (`scope`, `in-scope`,
   `the following`, `domain:`), money tokens (`€`, `$`, `EUR`, `USD`, digits), platform names,
   and the ban vocabulary (`automated`, `scan`, `scanner`, `fuzzing`, `brute force`, `Zap`,
   `Burp`, `Nessus`, `nmap`, `ffuf`, `enumeration`).
4. Read the tail too — submission address, payment method, and the scanner clause usually sit
   after the scope table.
5. Stay inside the task boundary: GET the policy URL only. No `httpx`/`nmap`/`ffuf` against
   the target, and do not "verify" a reward claim by touching the program's assets.
