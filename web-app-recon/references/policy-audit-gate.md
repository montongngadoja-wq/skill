# The Program-Policy Audit Gate — worked verdicts

Three programs audited in one session, three different outcomes. The point of the gate: the policy
decides whether testing is lawful and whether the toolchain is allowed, **before** any recon.

## Gate checklist

| # | Extract | Why it changes the plan |
|---|---|---|
1 | Scope list | No explicit asset list = no safe harbor for anything specific → passive only |
2 | Reward structure | $0 vs $200–$5,000 changes whether the session is worth spending |
3 | Tool bans | A scanner ban kills subfinder/httpx/nmap/ffuf/nuclei → manual + passive |
4 | Safe harbor clause | This is what makes testing lawful rather than a ToS dispute |
5 | Excluded classes | Reveals what the vendor has already seen and what implies a session |

## Verdict A — DO NOT TEST: critical infrastructure, no scope, scanners banned

Target: a national gas transmission operator (critical energy infrastructure).

- **No scope at all.** The policy page listed no assets; `/.well-known/security.txt` named a contact
  and the same page, no domain list. → no safe harbor for anything specific.
- **Automated testing banned by name:** *"Do not attempt to detect vulnerabilities using automated
  scans or tools such as Zap, Burp, Nessus, ssllabs, etc."* The user's own tool (Burp) was named.
- **Reward discretionary:** *"we will, in most cases, give the reporter an appropriate reward or
  other form of recognition"* — no amounts, no platform.
- Referenced a national cyber-security centre and reserved the right to take legal action.

**Verdict:** not a hard target — a **dangerous** one. No scope + banned toolchain + cross-border
critical infrastructure = legal exposure, not a ToS question. Recommendation: passive reading only,
do not test. Record the refusal in the program-context file so a later session does not retry it.

## Verdict B — LEGITIMATE BUT $0: safe harbor + categories, no domain list

Target: an enterprise AI agent platform.

- **Safe harbor explicit:** *"We will not pursue legal action against you. We will consider your
  research authorized."*
- **No scanner ban** — unlike the previous target, automation was allowed.
- **But rewards did not exist yet:** *"We are currently formalizing our reward structure. Reward
  amounts and eligibility criteria may be introduced or updated at our discretion."* → a VDP, not a
  paid bounty, today.
- **Scope was categories, not domains:** "web applications and API endpoints", "cloud
  infrastructure" — no host list. Passive CT-log enumeration surfaced **342** subdomains including
  `*.dev.*` and `*.staging.*` (ephemeral per-developer sandboxes) that the policy never mentioned,
  while the safe-harbor clause was "in its sole discretion".
- Also carried an explicit AI-report exclusion: *"fully AI-generated without meaningful human
  review, fabricated, or contain hallucinated endpoints or proof of concepts"* → out of scope.

**Verdict:** proceed only if the tester accepts $0, and only on the assets you can justify — production
hosts, not the unlisted dev/staging fleet. The `$0` must be said out loud before work starts, and the
dev/staging question must be put to the user rather than assumed.

## Verdict C — REAL MONEY, MANUAL ONLY: paid tiers + explicit scope + tool ban

Target: a customer-service platform serving banks and credit unions.

- **Paid, with published tiers:** Tier 3 $200+ / Tier 2 $1,000+ / Tier 1 $2,500+ (XSS) / Tier 0
  $5,000+ (SQLi, RCE, auth bypass, privesc) — *"There is no maximum reward"*.
- **Scope explicit:** `*.glia.com`, `*.glia.eu`, `*.salemove.com`, `*.salemove.eu` plus official
  apps — **and an explicit out-of-scope list** (`www.glia.com`, `community.`, `partners.`, `status.`,
  `go2.`, `networktest.`, the Atlassian host, the Marketo hosts, a third-party cobrowsing host).
- **Safe harbor explicit.**
- **Automated testing banned — twice, in two places:** *"The introduction of malware or the use of
  automated tools or scripts for finding vulnerabilities is strictly prohibited"* / *"Automated
  Testing: The use of automated tools, scripts, or scanners is prohibited"*, and *"Issues found
  through automated testing"* are ineligible.
- **Eligibility also excluded index-derived evidence:** *"URL findings from search engines and
  indexes (like urlscan, commoncrawl, alienvault, virustotal, wayback machine, Internet archive)"*.

**Recon method used:** no scanners at all — CT logs (`crt.sh`) for the host map (public data, no
contact with the vendor), then a short list of deliberate single requests. 56 in-scope hosts derived;
11 candidates tested; all died:

| Candidate | Kill reason |
|---|---|
`account` reflected into `value="…"` and `<span>` | allowlist `[A-Za-z0-9_-]` — metacharacters dropped |
`email` reflected into `value="…"` | correctly HTML-escaped (`&quot;`/`&lt;`) |
Docs JWT callback (`?state=`, `?redirect_uri=`) | external `state` → 403; `redirect_uri` ignored |
Internal OpenSearch hosts, demo-visitor hosts | DNS record only, no listener |
Asset host (S3-style) | 403 `AccessDenied` |
Beta login | byte-identical hardened app (same `/sessions`, same CSP nonce) |
Login page inline JS (DOM XSS, postMessage, `window.open`) | CSP nonce + host allowlist + `event.source` check — clearly post-fix code |
11 legacy hosts (signup/dev/gamma/t/letsencrypt/…) | `NXDOMAIN` (see the `nslookup` artifact in SKILL.md pitfalls) |
`POST /account` account-discovery form | by design, and CSRF-without-auth is explicitly excluded |

**The decisive read:** the exclusions list itself revealed the tester model. Excluding *"CSRF-able
actions that do not require authentication (or a session) to exploit"* and *"Clickjacking on
pre-authenticated pages"* means the program **expects a session** — i.e. every paying class sits
behind login. An anonymous sweep of this target cannot reach the money.

## The account question (advisory framing)

Paid web-bounty surface is overwhelmingly **post-auth**, so a self-imposed "no accounts, ever" rule
collapses almost every paid program down to a hardened login page. Keep the distinction sharp:

| Never | Fine |
|---|---|
Using **someone else's** account | Creating **your own** account on a program that grants safe harbor and invites testing |
Creating accounts to commit **fraud** (e.g. fake referrals to farm a payout) — that is the real line, and the vendor's terms will ban you for it | Registering on a target whose policy says research is authorized, then hunting inside that session |
Testing systems with **no written authorization** | Testing a scoped, safe-harbor asset |

Hard rule that survives all of the above: **the agent never logs in and never types a password.**
The user registers and authenticates; the agent does the testing. If a target has no self-service
signup (enterprise-only), say so and move on rather than reaching for someone else's session.

## Timing note

Some programs pay only **after the fix is verified** ("Bounties will be paid only after the reported
vulnerability has been verified and fixed"). That is slower than a platform payout — worth telling
the user before they invest a session.
