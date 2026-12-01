# Static-only JS hunting at scale (and staying inside RoE)

For engagements whose brief is "mine the bundles, report the inventory, do not touch the API".
Observed 2026-10-07: 5 in-scope hosts, 122 files, ~14 MB of JS, one ultimate verdict of NO FINDING —
and the negative result was itself the deliverable.

## Workspace + tooling shape that worked

Keep it in the target workspace, never `%TEMP%` / `/tmp` (auto-cleaned / missing on Windows git-bash):

```
<target>-recon/web/
  raw/<host>/...      raw bytes, one dir per host (chunk filenames hash-collide when flattened)
  results/*.txt       every grep/mining output, one file per pass
  *.py                small single-purpose scripts, re-runnable
```

Nine tiny stdlib scripts beat one big framework — each is re-runnable and its output is quotable:

| script | job |
|---|---|
| `fetch.py <url> <out>` | one read-only GET with a browser UA + print `Server`/`X-Powered-By`/`Via`/`X-Cache` |
| `batch_dl.py <listfile> <outdir>` | thread-pool downloader, 6 workers, skips existing files, one line per result |
| `extract_assets.py <html>` | script/link srcs + absolute URLs + inline JSON config blocks |
| `mine.py <dirs...>` | per-file endpoints / hosts / graphql / SDK-config / secret patterns + grand tallies |
| `secretsweep.py` / `broadsweep.py` | strict + loose secret regexes over every harvested file |
| `paths.py` | reconstructs templated paths (`a+"/v1/users/"+t+"/x"` → `/v1/users/{id}/x`) |
| `ctx.py <str> <win> <files>` | ±N chars of raw context around every occurrence — the evidence quoter |
| `strings.py <file>` | long quoted literals from a chunk (fast eyeball of a config module) |

**Rules that made the scripts reliable:**
- Always set a real browser `User-Agent` (`urllib`'s default gets Cloudflare 1010 / WAF 403).
- Never write a heredoc containing backslashes into bash — the `<<'PY'` body gets mangled
  (`unterminated character set`, `Invalid range end`). **Write the script to a file** with the file
  writer, then run it. This bit twice in one session.
- Create the output dir **before** the redirect (`python3 x.py > results/y.txt` fails if `results/`
  does not exist yet — `mkdir -p results` first).
- Flattened chunk names collide; keep the content hash in the filename (Next/Vite already do).

## Verdict discipline

- Report **NO FINDING** plainly when that is the truth, and then list what *was* examined. A negative
  result with an inventory is a real deliverable, not a failure.
- Separate three buckets in the write-up: **reportable**, **lead (needs out-of-scope/active test)**,
  **non-finding (public-by-design)**. Never blur a lead into a finding by describing it as if proven.
- Document the exact proof you did NOT run (see `hardcoded-credential-triage.md`).
- Disclose every non-static request you actually made, even an accidental one. In this session a single
  `GET /api/auth/providers` (next-auth's public-by-design endpoint) slipped in during route discovery;
  disclosing it and stating that no claim rests on it costs nothing and protects the report.

## The one thing that nearly went wrong

`/api/auth/providers` was fetched while probing route names. Golden rule: **route probing is HTML only.**
Probe `/home`, `/login`, `/settings` — never `/api/*`. If a route you need to discover is only
reachable under `/api/`, find it in the static bundle instead of requesting it.

## What "done" looks like

1. Every in-scope host has a raw shell saved and its asset list extracted.
2. Every reachable chunk downloaded (`results/` tally confirms counts).
3. Endpoint inventory produced with methods and auth contract.
4. Secret sweep run strict **and** loose, with a known-positive control to prove the regex works.
5. Per-candidate CWE + missing-proof statement.
6. RoE compliance note, including anything that strayed from pure-static.
