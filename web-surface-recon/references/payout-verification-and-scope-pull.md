# Does it PAY? — declared policy vs the real payout surface, and no-auth scope pulls

Verified cases: FreeCAD (2026-10-06), Airwallex (2026-10-06), Nexo/Intigriti (2026-10-06).

## 1. An in-repo "no bounties" line is scoped to SECURITY bounties — check the FOUNDATION

FreeCAD's `SECURITY.md` (identical on `main` and `master`) says verbatim:

```
## Bounties
FreeCAD does not have a program to pay bounties for security bugs. ... funds may be
available from the FreeCAD Project Association (FPA) to pursue security research ... However,
vulnerabilities held as hostage in demands for "bounties" will not be entertained.
```

Answering "no bug bounty" from that line alone was WRONG. The FPA runs a separate funded
**Bugfix Rewards Program**:

- `https://fpa.freecad.org/programs/bugfix-rewards-program` (HTTP 200):
  *"fix 5 reward-eligible issues from the FreeCAD GitHub issue tracker and receive a reward of €250"*
  — plus the real rules (register first; the issue must sit on the maintainers' *FPA Reward Program
  Eligible Issues* board, you cannot add your own; 5 PRs merged within the last 12 weeks; submit in the
  FPA tracker; no retroactive credit; not paid if you caused the issue, unless it is >6 months old;
  budget can be suspended; FPA may change terms).
- `https://blog.freecad.org/2025/08/14/pilot-bugfix-rewards-program/` — pilot, initial fund **€5,000**.
- `https://blog.freecad.org/2026/03/21/the-bug-bounty-program-has-been-renewed/` — renewed, budget
  **€5,000** again; the previous fund was *"distributed in twelve payouts to seven contributors"*.
- Live activity (the only freshness signal available):
  `GET https://api.github.com/search/issues?q=repo:<org>/<repo>+"Bugfix+Rewards+Program+Submission"&sort=created&order=desc`
  → `total_count: 21`, newest `closed 2026-06-22`, one still open (#475).

**Rule — before answering "does X pay?", check in this order:**
1. repo `SECURITY.md` / `BOUNTY.md` (the weakest source on its own);
2. the **foundation / association** behind the project (FPA, Ethereum Foundation, Rust Foundation, …) —
   funded bugfix and security programs usually live there, not in the repo;
3. the project's **blog / RSS** for posts containing "renewed", "pilot", "program", "bounty";
4. the **issue tracker of that program** for its own submission entries — the date of the newest
   submission is the best evidence of whether the programme is still live.

**Scope caveat that must go in the answer:** a *bugfix reward* programme pays for **merged fixes**
(dev work — fix a maintainer-chosen issue, get a PR merged), not for vulnerability reports. Never
present it as a security-bounty channel; say plainly what the work actually is.

Freshness wording: "no submissions since <date> ⇒ possibly funded-out/suspended" is a **hypothesis**.
Mark it `[BELUM DIVERIFIKASI]` unless a closure notice exists.

## 2. Zendesk help-centre JSON API — read the program article + prove it is current

Works on any `help.<brand>.com` (Zendesk):

```bash
curl -s "https://help.<brand>.com/api/v2/help_center/articles/search.json?query=bug%20bounty"
curl -s "https://help.<brand>.com/api/v2/help_center/en-gb/articles/<id>.json"
# -> article.body (the rules text) + created_at / updated_at / outdated
```

- `updated_at` + `outdated:false` is how you PROVE a program page is still current.
  Airwallex article `900004502526`: `created_at 2021-02-18`, `updated_at 2026-10-05T11:51:44Z`,
  `outdated: false` → live policy, five years old but maintained.
- The search index is **locale-scoped and lossy** — query a second locale and other phrasings
  (`"supported countries"`, `"sandbox account"`, the program name); relevant articles are missed.
- Grep the article body for the payout language verbatim. Airwallex pays but says
  *"the final amount is always chosen at the discretion of our reward panel"* and is first-come-first-served
  — discretionary, no table. Nexo pays **$125–$4,800** and its OOS list ends the low-value classes outright
  (*"Using automated tools to find vulnerabilities"*, SSL/TLS best practice, known-vuln libs without PoC, DoS).

## 3. Full per-program scope with NO auth, no browser: `bounty-targets-data`

```bash
curl -sSL -o intigriti_data.json \
  https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json
# siblings: hackerone_data.json (450 programs), bugcrowd_data.json (291), yeswehack_data.json (56)
python - <<'PY'
import json
d = json.load(open('intigriti_data.json', encoding='utf-8'))
p = [x for x in d if x.get('handle') == '<handle>'][0]
print(p['status'], p['min_bounty'], p['max_bounty'], p['tacRequired'], p['twoFactorRequired'])
for t in p['targets']['in_scope']:
    print(t.get('impact'), '|', t.get('type'), '|', t.get('endpoint'))
print('OOS entries:', len(p['targets']['out_of_scope']))
PY
```

Verified for Nexo: `status: open`, `min 125 USD / max 4800 USD`, `tacRequired: false`,
`twoFactorRequired: false`, **18 in-scope rows where `impact` carries the TIER**
(`Tier 1` = the 16 money endpoints on `platform.nexo.com`; `Tier 2` = the two sites),
`out_of_scope: []`. This beat the auth-walled Intigriti page and needs no account.

Caveats to state in the notes:
- an Intigriti `out_of_scope: []` in the dataset does **not** mean the program has no OOS list — read the
  live/Wayback program page before probing;
- the snapshot lags; re-check before a session;
- in-scope rows are often **exact URLs, not a wildcard** — anything else on the same host is out of scope
  by strict reading, so do not upgrade a discovered endpoint into scope on your own.

## 4. Reachability ≠ authorization: the 403→401 asymmetry

Airwallex `api.airwallex.com/api/v1/*` answered a plain `403` (HTML, 134 B, Google frontend, no `Server:`
header), which looks like a geo-block. Adding **any** `Authorization: Bearer <junk>` flipped it to
`401 Unauthorized` + `Server: APISIX` — the route exists and the gateway is answering; only the edge
filter fired first. Confirmed not geo-based by repeating from a second vantage
(`https://r.jina.ai/<target-url>`; `api.allorigins.win/raw?url=<enc>` may 522).

Why it matters: it decides whether the target is testable at all once a real credential exists. Record it
as a **reachability fact** in the notes — it is not a finding (no bypass was achieved).
