#!/usr/bin/env python3
"""Generic JS-bundle miner: endpoints, hosts, SDK config, secret candidates.

Static analysis only -- reads files already on disk, never touches the network.
Stdlib only. Run:  python3 mine_js_bundles.py <dir-or-file> [more...]

Use after fetching bundles (see references/static-js-bundle-hunting-roe.md for the
fetch/batch tools). Prints one section per file plus grand tallies, so the output is
quotable as evidence. Triage every SECRET hit with references/hardcoded-credential-triage.md
BEFORE calling it a finding.
"""
import re, os, sys, glob, collections

# --- path detection ---------------------------------------------------------
API_PREFIXES = ("/api/", "/auth/", "/admin/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/",
                "/rpc", "/oauth", "/sso", "/login", "/register", "/token", "/webhook",
                "/internal/", "/payment", "/checkout", "/subscription", "/device", "/session",
                "/profile", "/user", "/order", "/wallet", "/basket", "/share", "/mcp")
ENDPOINT_RE = re.compile(r'["\'`](/[a-zA-Z][a-zA-Z0-9/_\-\.\{\}\$:]{2,90})["\'`]')
ABS_URL_RE  = re.compile(r'https?://[A-Za-z0-9\.\-_]+(?::\d+)?(?:/[A-Za-z0-9/_\-\.%\?=&{}\$\+,:@!~#*\'\(\)]*)?')
HOST_RE     = re.compile(r'https?://([A-Za-z0-9\.\-]+)')

# --- secrets: strict first, then LOOSE catch-alls (placeholders show up here) --
SECRETS = {
    # real credential shapes
    "aws_access_key_id": r'\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b',
    "aws_secret_ctx":    r'(?i)aws_?secret[_a-z]*["\']?\s*[:=]\s*["\']([A-Za-z0-9/+=]{40})["\']',
    "stripe_secret":     r'\bsk_live_[0-9A-Za-z]{20,}\b',
    "jwt":               r'\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}\b',
    "pem_private_key":   r'-----BEGIN [A-Z ]*PRIVATE KEY-----',
    "slack":             r'\bxox[baprs]-[0-9A-Za-z\-]{10,}',
    "github":            r'\bgh[pousr]_[0-9A-Za-z]{30,}',
    "sendgrid":          r'\bSG\.[0-9A-Za-z_\-]{16,}\.[0-9A-Za-z_\-]{16,}',
    "twilio_sid":        r'\bAC[0-9a-f]{32}\b',
    "anthropic":         r'\bsk-ant-[A-Za-z0-9_\-]{20,}\b',
    "basic_auth_in_url": r'https?://[^/\s"\'<>]{1,40}:[^/\s"\'<>]{4,60}@[A-Za-z0-9\.\-]+',
    "sentry_dsn":        r'https://[0-9a-f]{32}@[a-z0-9\.\-]+/[0-9]+',
    # custom app header names reveal undocumented gateways
    "custom_auth_hdr":   r'\.append\(\s*["\']((?:X-|API-)[A-Za-z0-9\-_]{2,32})["\']',
    # LOOSE: catches elided/placeholder/stub keys that strict patterns miss
    "loose_google_key":  r'AIza[A-Za-z0-9_\.\-]{0,45}',
    "loose_hex32plus":   r'["\']([0-9a-fA-F]{32,96})["\']',
    "loose_b64ish":      r'["\']([A-Za-z0-9+/]{40,120}={0,2})["\']',
}

SDK = {
    "firebase":  r'(?:apiKey|authDomain|projectId|storageBucket|messagingSenderId|measurementId)["\']?\s*[:=]\s*["\']([^"\']{4,120})["\']',
    "cognito":   r'["\']([a-z]{2}-[a-z]+-\d_[0-9a-zA-Z]{9})["\']',
    "auth0":     r'[a-z0-9\-]{3,}\.(?:us|eu|au|jp)?\.?auth0\.com',
    "okta":      r'[a-z0-9\-]{3,}\.okta(?:preview)?\.com',
    "amplitude": r'(?i)amplitude[^,;\n]{0,60}["\']([0-9a-z]{20,40})["\']',
    "recaptcha": r'\b6L[0-9A-Za-z_\-]{38}\b',
    "algolia":   r'(?i)algolia[^,;\n]{0,60}["\']([0-9a-f]{32})["\']',
    "mapbox":    r'\bpk\.[A-Za-z0-9_\-\.]{40,}\b',
    "env_api_base": r'(?:apiBase|baseUrl|endpoint|APP_ENV)\s*[:=]\s*["\']([^"\']{6,120})["\']',
}

# noise filters so the loose patterns stay readable
KNOWN_NOISE = re.compile(
    r'^(?:application|text|image|audio|video|multipart)/|^(?:abcdefghijklmnopqrstuvwxyz|0123456789abcd)'
    r'|^(?:ABCDEFGHIJKLMNOPQRSTUVWXYZ)|(_Stream|_stream|Stream$|Segmentation|Segment$|SegmentType)',
    re.I)
PLACEHOLDER = re.compile(r'\.\.\.|<|>|your_|xxx|changeme|todo|\{\{', re.I)


def sections(path):
    try:
        s = open(path, encoding="utf-8", errors="replace").read()
    except Exception:
        return None
    if len(s) < 80:
        return None
    out = {"endpoints": set(), "hosts": set(), "secrets": collections.defaultdict(set),
           "sdk": collections.defaultdict(set)}
    for m in ENDPOINT_RE.finditer(s):
        p = m.group(1).split("?")[0]
        if p.lower().startswith(API_PREFIXES):
            out["endpoints"].add(p)
    for m in ABS_URL_RE.finditer(s):
        h = HOST_RE.match(m.group(0))
        if h:
            out["hosts"].add(h.group(1))
    for name, pat in SECRETS.items():
        for m in re.finditer(pat, s):
            v = m.group(1) if m.groups() else m.group(0)
            if KNOWN_NOISE.search(v):
                continue
            out["secrets"][name].add(v[:160])
    for name, pat in SDK.items():
        for m in re.finditer(pat, s):
            out["sdk"][name].add((m.group(1) if m.groups() else m.group(0))[:200])
    return out


def main(argv):
    files = []
    for a in argv:
        if os.path.isdir(a):
            files += [p for p in glob.glob(os.path.join(a, "**", "*"), recursive=True) if os.path.isfile(p)]
        else:
            files.append(a)
    hosts, eps = collections.Counter(), set()
    for f in sorted(files):
        r = sections(f)
        if not r:
            continue
        if not (r["endpoints"] or r["secrets"] or r["sdk"] or r["hosts"]):
            continue
        print("=" * 92)
        print(f"### {os.path.basename(f)}")
        if r["endpoints"]:
            print(f"-- endpoints ({len(r['endpoints'])}) --")
            for e in sorted(r["endpoints"]):
                print("   ", e)
        if r["hosts"]:
            for h in sorted(r["hosts"]):
                hosts[h] += 1
            print(f"-- hosts ({len(r['hosts'])}) -- (tally at end)")
        for n, vs in r["secrets"].items():
            print(f"-- SECRET[{n}] --" + ("   <-- PLACEHOLDER?" if any(PLACEHOLDER.search(v) for v in vs) else ""))
            for v in sorted(vs):
                print("   ", v)
        for n, vs in r["sdk"].items():
            print(f"-- SDK[{n}] --")
            for v in sorted(vs)[:12]:
                print("   ", v)
        eps |= r["endpoints"]

    print("\n" + "#" * 92)
    print("## HOST TALLY (non-CDN noise filtered by eye)")
    for h, c in hosts.most_common():
        print(f"  {c:4d}  {h}")
    print(f"\n## ENDPOINT TALLY ({len(eps)})")
    for e in sorted(eps):
        print("   ", e)
    print("\nReminder: triage every SECRET hit with references/hardcoded-credential-triage.md;")
    print("public-by-design values (client_id, Cognito pool, reCAPTCHA site key, Sentry DSN,")
    print("Amplitude write key, AIzaSy Maps key, licence UUID) are NOT findings.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    main(sys.argv[1:])
