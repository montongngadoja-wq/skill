# Fresh-surface check, register-coverage dedup, and watching a live target

Lesson from a live hunt (Priors, 2026-10-10): the working clone was ~a day stale.
`git fetch` revealed an entire new contract family (~4.8k lines, deployed the day
before, never third-party audited) **and** a new client release whose features were
**not** in the repo's own known-findings register. Auditing before the fetch would have
audited dead code. Do this before reading anything else.

## 1. Prove the clone and the packages are current

```bash
git -C ~/<target>-recon/<clone> fetch --all --prune
git -C ~/<target>-recon/<clone> log --oneline -1 HEAD            # local head
git -C ~/<target>-recon/<clone> log --oneline -1 origin/main     # upstream head
git -C ~/<target>-recon/<clone> log --oneline --pretty='%h %ad %s' HEAD..origin/main
git -C ~/<target>-recon/<clone> diff --stat HEAD origin/main | tail -30
```

Packages: compare the **published** version against the clone's manifest, per package.

```bash
python - <<'PY'
import json, ssl, urllib.request as u
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
for pkg in ("@scope/pkg-a", "@scope/pkg-b"):
    r = u.Request("https://registry.npmjs.org/" + pkg.replace("/", "%2F"),
                  headers={"User-Agent": "surface-watch/1.0"})
    d = json.load(u.urlopen(r, timeout=30, context=ctx))
    print(pkg, d.get("dist-tags", {}).get("latest"))
PY
grep -n '"version"' packages/*/package.json      # the clone's own manifests
```

Red flags: manifest version < npm `latest`; upstream commits hours apart (an actively
developed target pushes fixes for filed findings fast, so the newest commit is both the
least-audited and the most likely to hold a *new* defect); a new deploy since your last
pass (check the known-findings doc's deployment section).

## 2. Register-coverage dedup test (cheap and decisive)

A release that ships code but does not touch the known-findings doc is **not covered by
the dedup table** — any defect there is `why_new` by construction (still argue it in the
report).

```bash
grep -n "0\.8\.0\|PRIORS_KEY_FILE\|PRIORS_PAY_HOSTS\|PRIORS_MAX_SPEND_DAY" docs/SECURITY*.md
# empty → the new code is not in the register: fresh surface, no dedup risk
```

## 3. Auditing newly shipped *mitigations* — they are rules too

A release whose headline is "caps / allowlist / key from a file" is a fresh rule surface.
Checklist that paid off (all clean, but this is where a real finding would sit):

- **Caps that survive a restart**: is the reservation written **before** the check can
  pass (file created, then the ledger summed, the caller's own entry included)? does
  **every** path that signs / spends / borrows count — including failure paths ("signed
  but the request failed", "may have been sent")? can `settle`/trim later reduce the
  count below something that can still settle? what exactly is "a day" (UTC date at call
  start is a *documented* choice — a call straddling midnight is not a bypass of a
  rule stated as "per UTC day")? are two ledgers (agent + wallet) both charged, and is
  the cap required to exist (refuse to start when the identifier is unset = fail closed)?
- **Host allowlists**: normalise both sides with the **same parser the HTTP client uses**
  (WHATWG `new URL`, not a hand-rolled regex). Walk userinfo `@`, path/query/hash,
  wildcard `*`, backslash, trailing dot, explicit default port, punycode/full-width
  dots, percent-escapes, IPv4 in every legacy form, IPv6 brackets. Then: checked before
  the first request **and** on every request the payer sends (wrap the fetch), redirects
  forced to `manual`, and a bad list entry must stop startup rather than widen the list.
- **Secret-file loaders (key files)**: `fstat` + `read` on the **same fd** (no TOCTOU
  re-stat); refuse `mode & 0o077 != 0`; refuse a foreign owner (uid); when root reads
  another user's file require OpenSSH `secure_path` on the given path **and** the
  realpath (dev/ino match, no group/other write on any parent); on Windows check ACL by
  **SID** and run PowerShell from `System32` by full path with `cwd=System32` (a bare
  `powershell.exe` is resolved from the client-chosen working directory first); never
  echo the secret in a problem/error string; require the file to be a regular file
  (a FIFO would otherwise hang startup — open non-blocking too).
- **Reachability**: confirm the new signing helper is reachable only where the doc says.
  A wallet-linking signer shipped as a **CLI subcommand and deliberately not an MCP
  tool** is the correct shape ("a model reading untrusted text must not sign a wallet
  over"); if such a helper were exposed as a tool it would be a finding, so state which
  it is.

## 4. Watch the live target instead of re-checking by hand

Set a cron job whose monitor script is a **stable fingerprint** of the surface; it stays
silent unless something moved, then wakes the agent to audit the diff.

- Fingerprint contents (stable bytes only — no timestamps, no random order):
  `git ls-remote https://github.com/<org>/<repo> HEAD | cut -f1`, npm `dist-tags.latest`
  for each package, and the sorted id list parsed from the known-findings doc
  (`re.findall(r"^\|\s*([PVXFR][-\d]+)\s*\|", text, re.M)`).
- Create it with `cronjob(action='create', schedule='*/30 * * * *', monitor_script='<name>.sh',
  enabled_toolsets=['terminal','file'], attach_to_session=True, prompt=<self-contained>)`,
  then verify `repeat` is `forever` (an interval string like `30m` can register as a
  one-shot — a cron expression plus `repeat=0` is the reliable recurrence).
- The prompt must be self-contained (fresh session, no chat context): fetch + pull, read
  the diff, name what is new, audit only the new in-scope code for the program's stated
  paid classes, dedup against the register (unless a new path around a fix), and report
  per the user's evidence rules; say nothing when nothing changed.

## 5. Lane notes for a multi-session sweep

Keep `~/<target>-recon/<LANE>-<date>.md` while sweeping a big surface: per-file read
status, a **"stated bound → where enforced (`file:line`) → verdict"** table, and a "not
yet read" list. On a 4.8k-line surface this is what stops the next session re-reading
what was already cleared. Update it as you go, not at the end.

## 6. Tooling tactic (Windows / Git Bash)

Long inline one-liners get flagged, and very large inline commands can time out the
stream and never deliver. Write recon commands into a small `.sh` file (`write_file`) and
run `bash <path>`; keep each tool call small (split big reads into several calls).
