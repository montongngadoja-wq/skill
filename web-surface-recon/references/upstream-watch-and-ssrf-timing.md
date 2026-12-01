# Upstream surface watch, stale clones, and the SSRF timing discriminator

Session evidence: `bonkcoin.com` recon + `priors-agents/priors` contract hunt, 2026-10-10.

## 1. A stale clone hides the newest (least-audited) surface

Memory said "no public production source / surface exhausted". `git fetch` disproved it in one
command: upstream had pushed a whole new contract set hours earlier — `SeatVaultV5` (698 lines) plus
9 linked libraries (`V5Pos`, `V5Steps`, `V5Book`, `V5Records`, `V5Exit`, `V5Auto`, `V5Sync`, `V5View`,
`V5Lens`), plus `BuyAndBack` (36 KB), `SwapLimiter`, `PriorsLiquidity`, `PoolSteward`, `GuardianPause`
— all in scope, all **not yet in their known-issue register** (`docs/SECURITY-v2.md` grew 359 → 453 lines,
last id `P-39`). A stale clone is a missed target, not a small one.

```bash
cd <clone> && git fetch --all --prune
git log --oneline -1 origin/main
git log --oneline --pretty='%h %ad %s' HEAD..origin/main
git diff --stat HEAD origin/main | tail -30      # which files are new/changed
```

Per-area newest-code triage — the newest change is the least-audited, highest-yield surface:

```bash
for p in contracts/core contracts/limit contracts/router contracts/oracles; do
  gh api "repos/<org>/<repo>/commits?path=$p&per_page=1"  --jq '.[0].commit.committer.date'
  gh api "repos/<org>/<repo>/commits?path=$p&per_page=10" --jq '[.[].commit.message]|join(" | ")' | head -c 300
done
gh api "repos/<org>/<repo>/commits/<sha>" --jq '.files[]|"\(.status) +\(.additions)/-\(.deletions)  \(.filename)"'
```

Check the package version against the registry, not just the repo — that is what exposes the lag:
local `packages/mcp/package.json` = `0.6.0` while `registry.npmjs.org/@priors%2Fmcp` `latest` = `0.7.2`
(and `0.8.0` landed the same evening). A commit message that *names caps, secrets or allowlists* is
itself the audit shortlist — e.g. `0.8.0`: `PRIORS_KEY_FILE` (key from an owner-only file),
`PRIORS_MAX_SPEND_DAY_USD` / `PRIORS_MAX_BORROW_DAY_USD` (daily caps surviving restarts),
`PRIORS_PAY_HOSTS` (pay_url host allowlist), `link-wallet`, `share`.

## 2. Watch the surface across sessions (cron monitor — silent unless changed)

Print ONLY stable values (no timestamps, no random ordering) so the monitor suppresses unchanged ticks:

```bash
echo "repo_head=$(git ls-remote https://github.com/<org>/<repo> HEAD | cut -f1)"
python - <<'PY'   # npm dist-tags per in-scope package
import json, ssl, urllib.request
for p in ("@priors/mcp", "@priors/x402"):
    print(p, json.load(urllib.request.urlopen("https://registry.npmjs.org/"+p.replace("/","%2F")))["dist-tags"])
PY
```

Wire it to a cron job with `monitor_script` (each tick hashes the exact output: unchanged → no agent run;
changed → agent wakes with a diff) and a self-contained prompt: pull, diff, audit the NEW in-scope code for
the paid classes, dedupe against the register. That is how "keep watching the new surface" stays free.

## 3. SSRF: distinguish "blocked by validation" from "tried to connect and failed" with timing

Same error string, different latency is the discriminator. One request per row:

| target | result | time |
|---|---|---|
| `http://127.0.0.1/` | 500 `{"error":"Failed to fetch image"}` | **0.42 s** |
| `http://localtest.me/` (DNS → 127.0.0.1) | 500 same body | **0.42 s** |
| `http://127.0.0.1.nip.io/` | 500 same body | **0.53 s** |
| `http://192.0.2.1/` (TEST-NET, blackholed) | 500 same body | **10.96 s** |
| `http://10.255.255.1/` | 500 same body | **10.92 s** |
| `https://example.com/` (control, public) | 200 | 0.19 s |

Verdict: literal AND DNS-resolved loopback/private fail *before* any connect (resolve-then-check), while a
blackholed public IP burns the full connect timeout → SSRF-to-internal is **closed**. Record it as "checked,
blocked" — never as a vulnerability, and never as "unknown".

Also worth one request each (same target): alternate IP encodings (`http://2130706433/`, `http://0x7f000001/`,
`http://127.1/`, `http://0/`, `http://0177.0.0.1/`, `http://[::ffff:127.0.0.1]/`), a public redirector
(`https://httpbingo.org/redirect-to?url=…`) to learn whether redirects are followed (public→public returned
200 → followed), and `file:///etc/passwd` (refused). Separate closed feature on the same target:
`/_next/image` returned **400 for every URL including the site's own image** → closed, not a finding.

## 4. The open-proxy / content-hosting finding class (Medium, not High)

When an unauthenticated endpoint fetches and RETURNS arbitrary public URLs, and passes the origin's content type
through, the reportable class is **content hosting on a trusted origin + open proxy**, not "SSRF".

Evidence (bonkapi.com, 2026-10-10):

```bash
curl -sS "https://bonkapi.com/api/image-proxy?url=https%3A%2F%2Fhttpbingo.org%2Fhtml"
# → 200  Content-Type: text/html; charset=utf-8
#        Cache-Control: public, max-age=31536000, immutable
#        Access-Control-Allow-Origin: *   Server: Vercel   X-Matched-Path: /api/image-proxy
curl -sS "https://bonkapi.com/api/image-proxy"    # → 400 {"error":"No URL provided"}
```

The client calls it with an untrusted URL: `iV=({imageUrl}) → fetch("https://bonkapi.com/api/image-proxy?url="
+ encodeURIComponent(a))` in the app bundle.

Honest impact: (a) arbitrary content/HTML/JS hosted under a trusted brand API domain (phishing, reputation abuse)
and publicly cached for a year; (b) anonymized fetching / IP-block bypass; (c) same-origin XSS escalation **only** if
auth material (cookies/localStorage) lives on that origin — verify FIRST (here the root was a bare `Create Next App`
with no auth, so Medium at best, and say so). Fix list: require auth/token, WHATWG-normalized host allowlist, restrict
returned content types to images, `X-Content-Type-Options: nosniff` + CSP, no public immutable caching, never return
non-image bodies.

## 5. Small host-level lessons (this host)

- `getent hosts <name>` is NOT a liveness oracle here: it reported nothing for `bonkapi.com` while `curl` fetched it fine
  (and correctly reported NXDOMAIN for the genuinely dead `bot.bonkai.io`). Trust `curl -w '%{http_code}'`, not `getent`.
- Byte-identical bundles across two brand subdomains (`bonkai.bonkcoin.com` and `chat.bonkcoin.com` both served the same
  982 446-byte Vite bundle) = one stale app deployment; its API base (`bot.bonkai.io`) was NXDOMAIN → the AI app is stale,
  so the only live backend was the proxy in §4.
- No `/.well-known/security.txt` on any brand property and no platform program found → per the user's paid-only rule, findings
  are still produced but NOT sent. Keep the channel question to ONE closing line and keep probing
  (their *"langsung sikat aja dah"* = go straight at the technical surface; do not stop mid-hunt to re-research programs).
