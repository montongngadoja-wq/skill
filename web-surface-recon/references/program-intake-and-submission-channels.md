# Program intake & submission channels (read before probing anything)

Two questions decide whether a session is worth starting at all:
**is the program open, and where exactly does a report go?** Both are answerable in
minutes from the program document — never from memory of a previous session.

## 1. Parse the program page (platform-hosted)

```bash
curl -sSL -m 45 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120" \
  -o prog.html -w "http=%{http_code} bytes=%{size_download}\n" "<program-url>"
grep -o -iE "<title>[^<]*</title>" prog.html | head -2
python - <<'PY'
import re, html
t = re.sub(r'<script.*?</script>|<style.*?</style>', ' ', open('prog.html', encoding='utf-8', errors='replace').read())
t = html.unescape(re.sub(r'<[^>]+>', ' ', t)); t = re.sub(r'\s+', ' ', t)
for kw in ["paid up to", "Rewards", "Sign in", "Report a", "Scope", "in scope", "out of scope",
           "Triaged", "KYC", "POC", "submission fee", "Paused", "not active", "Critical", "Medium"]:
    m = re.search(kw, t)
    if m: print(f"[{kw}] ...{t[max(0,m.start()-110):m.start()+150]}...")
print("EMAILS:", set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}", open('prog.html', encoding='utf-8', errors='replace').read())))
PY
```

Flags that end a session before it starts (seen on HackenProof, 2026-10-05):

| flag | meaning for you |
|---|---|
| `Contest is not active` / `Paused — Program is paused now` | channel correct, intake closed → park |
| `KYC required` | payout needs ID; check the user's standing KYC rule first |
| `POC required` | a runnable PoC is mandatory — plan for it |
| `$5 submission fee` | cost per submission; budget it before promising a report |
| reward tiers in the sidebar | Low/Medium-only programs rarely justify deep work |

Also useful: a stored payload from an earlier pass (`__NUXT_DATA__` in the HTML,
`program.json`, an `hp_programs.json` dump) contains the **verbatim** target strings —
e.g. `target: https://www.bitkubnext.io` (with `www.`), which is what the triager will
compare against, and it is not the same string as the live `api.bitkubnext.io`.

## 2. Reachability table — the go/no-go gate

Build one row per in-scope asset before any deep work. Real example (Bitkub, 2026-10-05,
6 targets, all live-checked in one bounded sweep):

| in-scope asset | live state | verdict |
|---|---|---|
| `https://www.bitkubnext.com` | `302 → https://www.kubwallet.com/` (domain outside scope) | untestable |
| `https://www.bitkubnft.com` | Cloudflare managed challenge (`403` + `Just a moment...`), `/robots.txt` cached 200 | untestable |
| `https://www.bitkubnext.io` | NXDOMAIN | untestable |
| `https://www.bitkubnft.io` | NXDOMAIN | untestable |
| App Store / Play listing | mirror APKs returned `410`/`301`, no decompiler installed | untestable |

Every reachability failure is a *park*, not a finding, and the program's own OOS list
usually says so ("DNS issues", "presence of publicly accessible files such as robots.txt,
sitemap.xml, .well-known"). A uniform Cloudflare `403` on every host of the brand
(the 19-host `bitkubnext.com` sweep) plus `403` on `/swagger`, `/openapi.json`,
`/actuator/health` is the hardened pattern — record it and stop.

## 3. In-repo policy beats every remembered channel

`BUG_BOUNTY.md` / `SECURITY.md` in the target repo is the governing document. Verbatim
from SuperEarn's: *"Any vulnerability found must be reported … exclusively through the
bug-bounty platform / channel designated for this program."* No email appears anywhere in
that repo — and the address a previous session had recorded (`security@superearn.io`)
bounced `550 5.1.1` because **the `.io` domain belongs to a different project**: its
`/.well-known/security.txt` says outright *"NOT affiliated with superearn.com (formerly
xbanking.org)"*. Checks before writing to any address:

- `curl -sS -o st.txt -w "%{http_code}" https://<brand>/.well-known/security.txt` — read the
  disclaimer lines and the `Contact:` field (RFC 9116 files are common on crypto brands).
- `nslookup -type=MX <domain>` — distinguishes "domain receives mail" from "this mailbox exists".
- Cross-check the platform page for the same brand (found live: "Triaged by HackenProof",
  Company: Kaia) before believing an email channel exists at all.

## 4. Pre-filed OOS triage — do this before building a package

Modern programs publish an **"AI-tool false-positive patterns (pre-filed OOS)"** table plus a
known-issues ledger. Query them with the nouns of your finding; if a row matches, the report
closes without review (and the program may say it affects your standing). Worked case: a
CooldownVault ledger finding mapping to `SE-P29` ("predeposit debt cycle … `estimatedTotalAssets()`
does not match `strategyDebtOutstanding` mid-cycle") and to table rows #22–#24, with the same
program also stating *"Findings that require a privileged role (governance, management, keeper,
strategist) to act against the protocol"* are OOS — and the trigger in the source was
`onlyGovernance` (`StrategyOriginVault.emergencyClearRedemptions`) reached from a single call site.
The escape clause to quote back, if you have it: a path that is *permanently unresolvable* or loses
more than the stated bound. Otherwise: don't submit.

## 5. GitHub-submitted programs (the user asks for this class repeatedly)

A report goes through GitHub when the repo enables **private vulnerability reporting (PVR)** or
its in-repo policy names GitHub issues/advisories. Verify live, never from the README's wording:

```bash
gh api repos/<owner>/<repo>/private-vulnerability-reporting -q .enabled      # true = submittable from the Security tab
gh search code 'filename:SECURITY.md "security/advisories/new"' --limit 25 --json repository,path
gh api -X GET 'search/code?q=filename:BOUNTY.md+bounty&per_page=20' -q '.items[] | .repository.full_name'
gh api repos/<owner>/<repo>/contents/SECURITY.md -q .content | base64 -d | head -60
```

Classify every hit — "has a bounty file" is not "pays" and not "GitHub channel":

- **PVR `true` + in-repo `BOUNTY.md` with tiers** → the real thing (Priors: Critical $3,000 /
  High $1,000 / Medium $250, USDG on Robinhood chain 4663 — paid a Medium in a previous session).
- **PVR `true` + "may offer bounties"** → candidate (code-payments/code-vm: `/security/advisories/new`,
  response ≤72 h, fallback `security@flipcash.com`; mithraiclabs/psyoptions: PVR + payout doc).
- **PVR `true` but "further terms via <platform>"** → payout still runs on Immunefi/HackenProof
  (superfluid-org/protocol-monorepo lists real USD tiers yet routes to its Immunefi page).
- **PVR `false`** → the file is a disclosure policy only (Xahau, dotclear, lufi); ClickHouse/dfinity/
  ensdomains/Moonbeam/Snowfork/thematters/sunflower-land all name another channel (Bugcrowd, own site,
  Immunefi, HackenProof, email, Discord) — do not submit on GitHub for those.
