# HackerOne scope without login + client-app program heuristic

Learned on the BCNY (The Browser Company of NYC) recon session (2026-09-24).

## Problem
`hackerone.com/<handle>` returns an HTML page whose body is a JSON blob
(`{"id":93599,"name":"...","handle":"bcny","policy":"# Response Targets..."}`).
That blob carries the FULL policy markdown but NOT the asset list.
`hackerone.com/api/v1/hackers/programs/<handle>` = 404; `/policy.json` and any
scope endpoint = 401 "You need to sign in". So anonymous H1 scoping needs a
different source.

## Working source: arkadiyt/bounty-targets-data
```
https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/master/data/hackerone_data.json
```
- One large JSON array (~18 MB), updated by cron. Filter by `handle`.
- Each program entry has `targets.in_scope[]` and `targets.out_of_scope[]` with:
  `asset_identifier`, `asset_type` (URL / DOWNLOADABLE_EXECUTABLES /
  APPLE_STORE_APP_ID / GOOGLE_PLAY_APP_ID / OTHER), `eligible_for_bounty`,
  `max_severity`, `instruction` (scope caveats), and availability/confidentiality/
  integrity requirements.
- Also gives `offers_bounties`, `average_time_to_bounty_awarded`,
  `response_efficiency_percentage`, `submission_state` — enough to judge a program
  before recon.

Recipe:
```python
import json, urllib.request
d = json.load(urllib.request.urlopen(
  "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/master/data/hackerone_data.json"))
p = [x for x in d if x.get("handle") == "<handle>"][0]
for t in p["targets"]["in_scope"]:
    print(t["asset_type"], "|", t["asset_identifier"], "| bounty:", t["eligible_for_bounty"], "| max:", t["max_severity"])
```
Save the file once (`h1_data.json`) and reuse across programs.

## Pitfall: client-app programs have near-zero anonymous web surface
Scope dominated by DOWNLOADABLE_EXECUTABLES / APPLE_STORE_APP_ID /
GOOGLE_PLAY_APP_ID / "Assistant" (OTHER) assets, with only 1–3 marketing URLs:
- The web surface is Next.js marketing SPAs + hosted third parties
  (Zendesk help center, Shopify store, Atlassian Statuspage, Vanta trust center).
- JS bundles are marketing-only; dev-mode bundles that exist (e.g. a 3.5 MB
  webpack `eval` bundle) may just be a Firebase SDK placeholder app served
  identically on multiple "internal" subdomains — byte-compare before assuming it
  is a real internal app.
- Policies for such programs commonly: ban automated scanning tools, mark
  client-bundle API keys (Firebase API key / project ID / auth domain) as
  public-by-design OOS, and require a real account to reach any interesting
  surface (auth flows, sync APIs, assistant).

Decision rule: if the user constraint is "no account / anonymous only", read the
scope sheet FIRST; if it is client-app heavy, deliver recon notes + an
"account needed" plan and pivot — do not run the full deep recon on marketing SPAs.

## APK mirrors note
Arc Search (`company.thebrowser.arc`, ~20 MB): apkder 403, appteka signed-URL
download 403, apkcombo 410, uptodown needs JS click. Don't burn time when mirrors
block; Firebase keys inside an APK are usually OOS by the policy above anyway.
