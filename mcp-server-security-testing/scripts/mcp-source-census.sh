#!/usr/bin/env bash
# mcp-source-census.sh — the six censuses of SKILL.md §6f, on a public MCP gateway repo.
# Usage: ./mcp-source-census.sh /path/to/gateway-repo
# Each section either kills a hypothesis or gives the root-cause sentence for a report.
set -u
REPO="${1:-.}"
cd "$REPO" || { echo "no such repo: $REPO"; exit 1; }
HAS_RG=$(command -v rg >/dev/null 2>&1 && echo 1 || echo 0)
grepit() {  # grepit <pattern> [path...]
  local pat="$1"; shift
  if [ "$HAS_RG" = 1 ]; then rg -n --no-heading -S "$pat" "$@" -g '!*_test.go' -g '!vendor' 2>/dev/null
  else grep -rIn --exclude='*_test.go' --exclude-dir=vendor -E "$pat" "$@" 2>/dev/null; fi
}

sec() { printf '\n===== %s =====\n' "$1"; }

sec "1. ROUTES (pprof/metrics/health = memory disclosure candidate)"
grepit 'HandleFunc|mux\.Handle|http\.ListenAndServe|/debug/pprof|/metrics|/healthz' cmd internal 2>/dev/null | head -40

sec "2. EGRESS HOSTS (any non-vendor host is the only path to a distinct bug)"
if [ "$HAS_RG" = 1 ]; then
  rg -o --no-filename -S 'https?://[A-Za-z0-9._-]+' . -g '!*_test.go' -g '!vendor' -g '!docs' \
    | sort | uniq -c | sort -rn | head -40
else
  grep -rIhoE --exclude='*_test.go' --exclude-dir=vendor 'https?://[A-Za-z0-9._-]+' . | sort | uniq -c | sort -rn | head -40
fi

sec "3. SERVER-SIDE CREDENTIALS (os.Getenv in tool packages = cross-tenant reach)"
grepit 'os\.Getenv\(|LookupEnv\(|os\.Environ\(' pkg internal 2>/dev/null | head -40

sec "4. CACHE KEYS (must bind the caller's credential, not just the resource id)"
grepit 'cacheKey|sync\.Map|lru\.|sha256\.|TTL' pkg internal 2>/dev/null | head -30

sec "5. AUTH MIDDLEWARE (presence-only check = the already-known root cause)"
grepit 'Authorization|AuthKey|Bearer |RequireBearer|WithAuthKey' internal pkg 2>/dev/null | head -30

sec "6. FILE / URL PRIMITIVES IN TOOL HANDLERS"
grepit 'file_path|filepath|dataset_file_path|file_url|dataset_file_url|UploadURL|PresignedURL|os\.ReadFile' pkg 2>/dev/null | head -40

sec "7. USER INPUT INTERPOLATED INTO URLS (traversal family)"
grepit 'fmt\.Sprintf\(.*(https?://|/v[0-9]/)|url\.JoinPath|path\.Join\(' pkg 2>/dev/null | head -30

cat <<'EOF'

Read the output as a decision, not a report:
  - egress only to the vendor API  -> authorization is delegated downstream; no new class here.
  - zero os.Getenv in handlers     -> nothing server-side to hijack; caller token only.
  - no pprof/metrics routes        -> memory-disclosure lane closed.
  - cache key = hash(Authorization)-> per-caller; check the empty-token fallback is unreachable.
  - unescaped Sprintf into a URL   -> same root cause as an existing traversal report.
EOF
