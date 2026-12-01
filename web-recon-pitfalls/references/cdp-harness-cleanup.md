# CDP harness hygiene: orphaned Chrome, locked profile dirs, cleanup

Companion to the "Authenticated SPA harness: CDP, Turnstile, and CF-protected APIs"
section of SKILL.md. Learned while running a Sentry-replay token-leak PoC that drives
headless Chrome over CDP.

## The failure

A CDP run that exits **before its cleanup code** (raised `SystemExit` on a readiness
check, crashed, or hit a tool timeout) leaves the browser process alive holding
`--user-data-dir`. Symptoms on the next run and on cleanup:

- The following run cannot start: "CDP not ready" — the profile is locked by the
  orphan from run 1.
- `rm -rf <profile>` returns **exit 1** and the directory survives, hundreds of MB
  (207 MB in the observed case) — it is held open, not merely recreated.
- `tasklist`/`netstat` shows a *second* headless Chrome family listening on the debug
  port you thought you had released.

## Two habits that fix it

1. **Per-run profile directory**, e.g. `cdp-profile-<token-or-timestamp>`, never one
   shared fixed path. A stuck run then blocks only itself, and cleanup is a glob.
2. **Kill by command line, not by image name.** The user's real browser shares the
   `chrome.exe` image; `taskkill /IM chrome.exe` would kill 20+ of their windows.
   Match the profile path inside each process's command line instead:

```bash
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" |
  Where-Object { \$_.CommandLine -like '*cdp-profile*' } |
  ForEach-Object { Stop-Process -Id \$_.ProcessId -Force }"
```

From Python (same idea, no shell quoting hazards):

```python
import subprocess, json
ps = ('Get-CimInstance Win32_Process -Filter "Name=\'chrome.exe\'" | '
      'Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress')
out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                     capture_output=True, text=True).stdout
procs = json.loads(out) if out.strip() else []
procs = procs if isinstance(procs, list) else [procs]
for p in procs:
    if "cdp-profile" in (p.get("CommandLine") or ""):
        subprocess.run(["taskkill", "/F", "/PID", str(p["ProcessId"])])
```

Parent-first order matters: the browser parent is the one holding the profile lock; its
renderer children die with it (a child `taskkill` may return 128 because it is already
gone — harmless).

## Git Bash quirk

`taskkill //F //PID <pid>` can fail with `ERROR: Invalid argument/option - '//F'`
(MSYS path-mangles the `/F` flag into a path). Use the PowerShell route above, or call
`taskkill` from Python with separate argv elements so no shell rewriting happens.

## Verify the cleanup actually landed

- `du -sh <workdir>` before/after (the harness dir went 208 MB → 1.8 MB).
- Re-run the PoC **after** the rewrite/cleanup — a cleaned-up profile must not break the
  next run. That re-run is also the proof the artifact you are about to ship still works.
