# Kubernetes / CNCF CI-infrastructure hunting (Prow, gcsweb, GCS artifacts)

Session-proven case: kubernetes H1 program (2026-10-17/18) — kubeadm join recipes
(endpoint + CA hash + token values) published via public CI log bucket; after two user
review rounds the reportable core is the STRUCTURAL disclosure (censor gap), not a
live-token window. This file carries the concrete recipes so future sessions don't
re-derive them.

## Program intake (H1 GraphQL, no browser)
- Policy/meta: `GET https://hackerone.com/<handle>?type=team&ajax=true` with
  `X-Requested-With: XMLHttpRequest` + browser UA → full JSON (policy, submission_state,
  offers_bounties, researcher_count). `?format=json` also works.
- Scope: `POST https://hackerone.com/graphql` with `structured_scopes(first:200)` —
  returns asset_identifier/type/eligible_for_bounty/instruction for every asset.
- Reward table: `bounty_table { bounty_table_rows { edges { node { critical high medium low } } } }`
  — NOTE: `bounty_table` has NO total_count/edges; introspect `__type(name:"BountyTableRow")`
  first. Two `__type` calls in one query need aliases (`row:`/`conn:`) or you get a
  fieldConflict error.
- kubernetes: 95 assets, mostly SOURCE_CODE; web-testable = prow.k8s.io, kubernetes.io,
  k8s.io, kubernetes-csi.github.io, k8s.gcr.io. Tier1 Crit $10k / High $5k / Med $1k.

## H1 submission form (CNCF variant) — field mapping
The CNCF report form is NOT the generic H1 form. Fields: Asset (dropdown), Weakness
(dropdown), Severity (dropdown), Description (markdown with fixed headers: `## Summary:`,
`## Kubernetes Version:`, `## Component Version:`, `## Steps To Reproduce:`,
`## Supporting Material/References:`), separate **Impact** box, Attachments.
Build the paste-ready file section-by-section matching those exact headers — the user
will paste per-box, so keep each block self-contained (see
`C:\Users\User\Desktop\K8S_CNCF_SUBMIT.txt` as the worked template).

## Prow/GCS recon recipes (all read-only, no auth)
- Public CI bucket browser: `GET https://gcsweb.k8s.io/gcs/kubernetes-ci-logs/logs/`
  → HTML listing. Bucket file listing pages paginate via `?marker=<prefix>/`.
- Direct object access: `https://storage.googleapis.com/kubernetes-ci-logs/logs/<job>/<build>/<file>`
  (gcsweb 307s there). Build dir contents: prowjob.json, started.json, finished.json,
  build-log.txt, clone-log.txt, artifacts/.
- finished.json 404 = build still running. started.json timestamp = build start.
- CAPZ (Cluster API Provider Azure) jobs dump the full CAPI resource tree under
  `artifacts/clusters/bootstrap/resources/default/` — including **KubeadmConfig YAMLs
  whose spec contains `joinConfiguration.discovery.bootstrapToken` (token + endpoint +
  CA hash)**. Worker configs carry the join token; control-plane configs carry
  initConfiguration (token lives in a Secret, not in the dump). Token validity at
  upload time must be proven from object metadata + controller log — in the evidence
  build the tokens were expired at upload (see pitfall 6).
- The CAPI controller logs are ALSO public in the same build:
  `artifacts/clusters/bootstrap/controllers/capi-kubeadm-bootstrap-controller-manager/<pod>/manager.log`
  — grep `Refreshing token` for per-token expiration-extension evidence, and
  `FLAG: --bootstrap-token-ttl=` for the configured TTL.

## Evidence-integrity pitfalls (each cost a correction round in the session)
1. **Bucket files can be stored DOUBLED.** The controller manager.log was 206 lines =
   lines 1-103 + exact copy. Verify by checking whether line N+1 repeats line 1 before
   quoting "line 103 AND line 206" as two events — they are one event stored twice.
   De-duplicate before counting refreshes.
2. **Log capture window ≠ job window.** The pod log ended at 19:41:55 while the job ran
   to 20:41:04. Any claim like "refreshed every 2-3 min until teardown" or a validity
   window extending past the log's last timestamp is UNSUPPORTED. Compute exposure
   windows as: token public-upload time → last logged expiration. State "validity beyond
   the log's last timestamp is unknown from public data".
3. **Job duration ≠ token validity.** A 63-minute job does not mean a 63-minute token
   window. Per-token windows: upload time → last logged newExpiration.
4. **Match the prowjob.json to the ACTUAL build you cite.** An earlier attachment used
   a different job's prowjob.json. Always re-fetch from the cited build's own directory
   and quote decoration_config keys verbatim — `censoring_options` was ABSENT (key not
   present), not "null". "Absent" and "null" are different claims; write what the JSON
   actually contains.
5. **Impact split: PROVEN vs POTENTIAL.** A kubeadm join token grants node identity;
   the node authorizer restricts Secret reads, and management-cluster secrets (CAPZ
   azure.json) are not necessarily mounted in the workload cluster. Only worker configs
   were observed (no control-plane join data). Write the untested chain as "potential,
   untested" — never as fact.
6. **creationTimestamp ≠ upload time (the v3-killer).** The v2 report claimed tokens
   were "public from 19:25/19:38" using the YAML creationTimestamp. HTTP HEAD proved
   ALL three artifacts uploaded 20:41:05-20:41:09 — at job end, ~53 s after the build
   log's "deleting cluster" (20:40:12). The tokens' last logged expirations
   (19:55:02 / 19:56:55) had ALREADY PASSED at upload → the "live token publicly
   exposed ≥19/≥30 min" claims collapsed and were removed wholesale. Always:
   `curl -sSI <object-url> | grep -iE "last-modified|x-goog-generation"`, then compare
   against the build-log teardown markers (`20:40:12: deleting cluster`), never against
   creationTimestamp.
7. **Per-token provenance must be independently verified.** vpzwsm was attributed
   "public from 19:25:06" but the controller log shows its BootstrapData was CREATED
   19:26:48 and its actual upload was 20:41:06. When a claim cannot be proven from
   object metadata + log window, REMOVE the whole claim (token + window) rather than
   soften it. Show the value's source verbatim from the specific YAML spec
   (`joinConfiguration.discovery.bootstrapToken.token`).

## CVSS discipline
Compute the vector with the official formula before quoting a number (ISS/Impact/
Exploitability, Roundup to one decimal). Verified: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L
= **9.4** (not 8.7 — an earlier 8.7 was an unverified number). If impact is unproven,
drop to the proven-only vector (e.g. C:L/I:N/A:N = 5.3 Medium) and document the
conditional upgrade path (e.g. C:H/I:N/A:N = 7.5) instead of inflating the base claim.

## Known-issue pre-check for k8s (worked, clean)
`gh search issues "<terms>" --owner kubernetes --json title,url,state` with terms:
"bootstrap token", "artifacts token leaked", "CI cluster credentials", "boskos
credentials", "kubeconfig", "gcsweb". The NCC 1.24 audit umbrella #118980 and findings
#119630/#119639/#119632 are apiserver-logging issues — unrelated to CI artifact leaks.
Record the searched terms + zero-hit results in the report's disclosure notes.

## GCS bucket allowlist behaviour (gcsweb.k8s.io)
- Browsable buckets return 200 HTML; non-listable ones 303 → console.cloud.google.com
  (Location header); private ones 403/401 via storage.googleapis.com XML/JSON API.
- A 303 to the console does NOT mean public listing — check the console redirect and
  the storage API for anonymous access before calling a bucket "public".
