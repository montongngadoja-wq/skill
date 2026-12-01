# CI-log credential-leak hunting (Prow/GCS pattern) — Kubernetes H1 case study

Case: kubernetes H1 (2026-10-17/18) — finding, workspace `~/k8s-hunt/`. Two user review
rounds corrected the draft BEFORE submission; those corrections are the most valuable
content here — an over-claimed report burns the submission slot AND your credibility.

## v3 correction round (2026-10-18, user review #2) — the two claims that did not survive

The user caught two errors the v2 corrections had MISSED. Both are class-level traps for
any artifact-bucket leak case:

6. **creationTimestamp ≠ upload time — ALWAYS use object-store HTTP metadata.**
   The v2 report claimed tokens were "public from 19:25/19:38" using the YAML's
   `creationTimestamp`. HTTP HEAD on the actual objects proved ALL three artifacts
   (both worker YAMLs + the controller log) were uploaded **20:41:05-20:41:09 GMT —
   at job end, ~53 s after the build log's "deleting cluster" (20:40:12)**. The
   tokens' last logged expirations (19:55:02 / 19:56:55) had ALREADY PASSED at
   upload → per available evidence the disclosed token values were EXPIRED at
   upload. The entire "live token publicly exposed ≥19/≥30 min" claim collapsed.
   ```bash
   curl -sSI "https://storage.googleapis.com/<bucket>/<path>" | grep -iE "last-modified|x-goog-generation"
   ```
   Compare Last-Modified against the build-log's teardown markers, never against
   creationTimestamp.

7. **Verify each token's provenance and window independently; delete unverifiable
   claims wholesale.** The vpzwsm token was attributed "public from 19:25:06" (a
   creationTimestamp) while the controller log shows its BootstrapData was CREATED
   19:26:48 — and its actual upload was 20:41:06. When challenged: fetch the specific
   YAML verbatim to show where the value lives
   (`joinConfiguration.discovery.bootstrapToken.token`), check the controller log for
   that machine's BootstrapData-creation line, and if the exposure claim cannot be
   proven from object metadata + log window, REMOVE the whole claim (token + window)
   rather than soften it.

**Consequence:** the reportable core shifted from "live token leak" to the STRUCTURAL
finding — anonymous-browsable bucket + join recipes (endpoint + CA hash, which do not
expire) + token values disclosed (validity at upload unproven/expired per evidence) +
censor gap that can never cover dynamic tokens. Severity stayed Medium 5.3; the
"live window" upgrade path is now conditional on finding a build whose artifacts flush
mid-run (not observed).

## v2 evidence corrections (2026-10-18, user review #1): the original draft over-claimed in
five places and was corrected BEFORE submission. Those corrections are the most valuable
content here — an over-claimed report burns the submission slot AND your credibility.

## The pattern (class-level)

CI systems that upload **cluster bootstrap artifacts to public buckets** leak
credentials. The chain:

1. Public bucket browser (no auth): `https://gcsweb.k8s.io/gcs/kubernetes-ci-logs/logs/`
2. CAPZ (Cluster API Provider Azure) e2e jobs dump full Kubernetes resource trees to
   `artifacts/clusters/bootstrap/resources/default/KubeadmConfig/*.yaml`
3. **Worker-node** KubeadmConfigs contain `joinConfiguration.discovery.bootstrapToken`:
   API endpoint + CA cert hash + join token value (validity at upload time must be
   proven separately — see v3 pitfall 6; in the evidence build the tokens were
   expired at upload)
4. Control-plane configs dump `initConfiguration` (no token — token lives in a Secret)
5. CAPI keeps the token valid for the WHOLE cluster lifetime: the
   `capi-kubeadm-bootstrap-controller` **extends the token Secret's expiration**
   (default TTL 15 min; skip-refresh threshold `TokenTTL*5/6`; requeue `TokenTTL/3`)
   while keeping the SAME token value — it does NOT rotate the value
6. Exposure window = from artifact UPLOAD time (object Last-Modified, never
   creationTimestamp — see v3 pitfall 6) until the token's last PROVEN
   expiration — NOT until job teardown (see pitfall 2)

## The decisive evidence technique: controller-log cross-reference

The single strongest evidence is correlating the **leaked token ID** with the
**controller log that extends it**, proving the publicly-dumped token was still valid:

1. Fetch the worker KubeadmConfig YAML → note token ID (`ln5hvi.rsy9907btbggls15`)
2. Fetch `artifacts/clusters/bootstrap/controllers/capi-kubeadm-bootstrap-controller-manager/<pod>/manager.log`
3. Grep `"Refreshing token"` → find lines whose `Secret="kube-system/bootstrap-token-ln5hvi"`
   matches the leaked token's ID component
4. Per-token window = artifact UPLOAD time (object Last-Modified) → that token's last logged
   `newExpiration` — NEVER the YAML creationTimestamp (see v3 pitfall 6). In the original
   (pre-correction) reading ln5hvi was 19:38:14 → 19:56:55 = "≥19 min" and vpzwsm
   19:25:06 → 19:55:02 = "≥30 min"; both were RETRACTED in v3 when upload metadata showed
   the artifacts went public at 20:41, after teardown began and after the tokens' last
   logged expirations.

This converts "theoretical leak" into "proven live credential with a measured window".

## EVIDENCE-INTEGRITY PITFALLS (each cost a correction round in the session)

1. **Bucket files can be stored DOUBLED.** The controller manager.log was 206 lines =
   lines 1-103 + an exact copy. Verify by checking whether the second half repeats the
   first line-for-line before quoting "line 103 AND line 206" as two events — they are
   one event stored twice. De-duplicate before counting refreshes.
2. **Log capture window ≠ job window.** The pod log ended at 19:41:55 while the job ran
   to 20:41:04. Claims like "refreshed every 2-3 min until teardown" or windows extending
   past the log's last timestamp are UNSUPPORTED. Compute exposure as upload time → last
   logged expiration, and write "validity beyond the log's last timestamp is unknown from
   public data".
3. **Job duration ≠ token validity.** A 63-minute job does not mean a 63-minute window.
4. **Match the prowjob.json to the ACTUAL build you cite.** The original attachment used a
   different job's prowjob.json. Re-fetch from the cited build's own directory and quote
   `decoration_config` keys verbatim — `censoring_options` was ABSENT (key not present),
   not "null". "Absent" and "null" are different claims; write what the JSON contains.
5. **Impact split: PROVEN vs POTENTIAL.** A join token grants node identity; the node
   authorizer restricts Secret reads; management-cluster secrets (CAPZ azure.json) are
   not necessarily mounted in the workload cluster; only worker configs were observed (no
   control-plane join data). Write the untested chain as "potential, untested" — never as
   fact — and document the conditional upgrade path instead of inflating the base claim.

## Severity discipline (re-computed 2026-10-18)

Compute the vector with the official CVSS 3.1 formula (ISS/Impact/Exploitability, Roundup
to one decimal) BEFORE quoting a number. Verified results:
- `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L` = **9.4** (the earlier "8.7" was an arithmetic error)
- `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` = **5.3 Medium** — the strictly-proven impact
  (unauthenticated disclosure of a live join credential; no demonstrated post-join read)
- `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = **7.5 High** — the conditional upgrade if the
  program confirms a joined node can reach the cloud-credential secrets
Decision: submit Medium with the proven-only vector + document the High path; note the
old High-8.7 claim was withdrawn in v2.

## Prow censor gap (why it's structural, not a config miss)

- Prow's censor (`pkg/sidecar/censor.go`, `CensoringOptions.secret_directories`) only
  replaces contents of **mounted secret files**
- The job's `prowjob.json` decoration_config had NO `censoring_options` key at all
- Even WITH censoring: the kubeadm token is generated dynamically INSIDE the workload
  cluster by the CAPI controller, never mounted as a Prow secret file → censor can
  never know its value. Structural gap.

## Known-issue check recipe (before submitting)

- `gh search issues "<keywords>" --owner kubernetes --json title,url,state`
- Keywords tried: "bootstrap token", "artifacts token leaked", "CI cluster credentials",
  "boskos credentials", "kubeconfig", "gcsweb", "secret in logs" → all clean
- NCC 1.24 audit findings (#119630/#119639/#119632) cover apiserver logging INVALID
  tokens — different issue, closed; cite them in the report as checked-and-different
- Also read the target's `/.well-known/security.txt` for the disclosure channel
- Tag any breadth/cadence claim you did not directly verify with `[BELUM DIVERIFIKASI]`
  (e.g. "5/6 sampled jobs", "31 runs ≈ daily cadence")

## Discipline rules

- NEVER join a live cluster to "prove" it — verify all referenced clusters are dead
  (DNS NXDOMAIN) before writing the report; state "no live access attempted" explicitly
- Cross-check the same pattern across provider CAPIs (CAPZ dumps; CAPA AWS jobs did NOT
  publish clusters/ tree — pattern is provider-specific, sample before claiming systemic)
- The `finished.json` 404 vs 200 tells you if a build is still RUNNING (live window!)
- Validator opinions (external LLM or otherwise) are NOT report content: keep validation
  results in a separate file, never inside the submission

## External LLM validation workflow (apichat.budsin.dev proxy)

- Endpoint: `POST https://apichat.budsin.dev/v1/chat/completions`, model
  `anthropic/claude-opus-5`, UA browser-shaped
- **The proxy truncates responses at ~150-300 chars** — do NOT send one giant prompt.
  Split validation into micro-questions (one claim per call, "answer in max 40 words")
  and stitch results. Verify `finish_reason` and content length per call.
- Opus initially answered FALSE on the token-refresh claim; re-asking with the exact
  mechanism (expiration-extension, not value-rotation) flipped it to TRUE. When an
  LLM validator contradicts your source-verified reading, re-prompt with the precise
  mechanism quote — and verify against the live source yourself (fetch
  `kubeadmconfig_controller.go` via `gh api ... --jq .content | base64 -d`).
- The validator's most valuable catch was the CLAIM wording, not the finding: mechanism
  mislabelled as rotation, window conflated with job duration. Ask the validator to
  attack claims one at a time.

## H1/CNCF submission form mapping

The CNCF report form (Report Intent) has: Asset dropdown, Weakness dropdown, Severity
dropdown, Description (fixed markdown headers: `## Summary:`, `## Kubernetes Version:`,
`## Component Version:`, `## Steps To Reproduce:`, `## Supporting Material/References:`),
a separate **Impact** box, Attachments. Build the paste-ready file section-by-section
matching those exact headers so the user pastes per-box (worked template:
`C:\Users\User\Desktop\K8S_CNCF_SUBMIT.txt`).

## Deliverable layout (~/k8s-hunt/)

- `REPORT_FINAL.md` (working copy) + copy on Desktop for the user to paste into H1
- `FINDINGS.md` (evidence log + ruled-out table), `KNOWN_ISSUE_CHECK.md`,
  `SEVERITY.md`, `WINDOW_ANALYSIS.md` (per-token windows), `CVESS_RECOMPUTE.md`
  (severity arithmetic), `EVIDENCE_PACK.md` (attachment list with URLs + local paths)
- Raw artifacts under `raw/ci*/` — keep them; they ARE the evidence
