# Deep single-endpoint testing: the error-oracle methodology

For a hardened JSON/query API endpoint (query DSL, filter/screener APIs, any
endpoint that re-serializes user input into a backend query). Broad recon is
clean, one endpoint is the target, no source code. Error messages ARE the
source code.

## Procedure (in order)

1. **Baseline first.** Find the minimal request that returns 200 and echoes
   the parsed query back (`criteriaMeta`/`rawCriteria`-style echo fields are
   gold — they show the server-side concat result). Note every mandatory
   field and where it must sit (top-level vs nested).
2. **Parser-error mapping.** Send a lone `"` in each string field. The
   exception gives column + JSON path (`col 34 path $.query`) — that is the
   exact injection point. Balance the quote; a second error (`EOFException`)
   confirms input lands inside a string literal, i.e. naive concat.
3. **Template reconstruction.** Infer the concat shape from the echo:
   `{"query":<Q>,"<field>":"<value>"}&<suffix>`. Test whether a suffix
   (re-serialized querystring) absorbs your injection — if every breakout
   returns 500, the suffix eats it; document that as the boundary.
4. **Type-confusion oracle sweep.** For every field, send the wrong JSON
   type (int for string, array for object, object for array). Each
   ClassCastException names the expected type AND leaks internal class paths
   (`...Registry$Operator cannot be cast to java.util.List`). Feed each
   correction back in — this is how operand structures get mapped.
5. **Whitelist enumeration, differentially.** Never trust one error body.
   Send a known-good value and a junk value; identical error = junk not
   whitelisted, different error class/latency = real. For join types / nested
   paths, a 500 that reaches the engine ("OpenSearch error") vs a 400
   ("Unable to generate query") separates valid from invalid.
6. **Case-sensitivity map, per parameter.** Probe each param with
   upper/lower/mixed case. Inconsistency across params (operator
   case-insensitive, sortField case-sensitive) = multiple validation layers;
   record which layer owns which param.
7. **Enum params as index selectors.** Enum-typed params (quoteType,
   entityIdType) often switch backend indices with different field
   whitelists and doc counts. Enumerate each; the totals are evidence of
   scope.
8. **Integer boundary matrix.** For numeric params: `2^31-1` (max int32),
   `2^31`, `2^32`, `2^32+k`, `-(2^31)-1`, and larger wraps. A 200 whose
   echoed value reads back `0` proves int32 wraparound (CWE-190) — the echo
   is the proof, not the 500s.
9. **Unicode case-folding on enum paths.** Java `toUpperCase()` folds `ı`→I,
   `ß`→SS, `ﬁ`→FI. A 200 from `ındex` proves folding before enum lookup.
   Fullwidth does NOT fold (rejected pre-lookup) — the difference tells you
   where normalization happens.
10. **Structural variants.** Compound operators (`and`/`or` with nested query
    objects), duplicate JSON keys (lenient parsers take last-wins), bare
    `NaN`/`Infinity`, trailing commas. Hand-build these as **raw bytes** —
    `json.dumps` drops duplicate keys and rejects bare NaN/Infinity.
11. **Sibling-endpoint comparison.** Parallel endpoints on the same backend
    differ in error verbosity (one leaks full class paths, the other returns
    generic "Server caught an exception"). Test both; report against the
    verbose one and note the other as corroboration.
12. **OPTIONS/WADL disclosure sweep.** Send `OPTIONS` to every API endpoint
    before any auth-gated probing. Jersey/Java backends answer with a WADL
    document listing internal hostnames, framework version, and the full
    parameter surface — no auth required. This is the single highest-yield
    unauthenticated recon call on a Java API estate.
13. **Debug-parameter discovery.** Test `debug=true` on every endpoint, then
    widen to `debug=1/yes/on` (lenient boolean parsing is common). Debug
    output leaks internal field names, scoring internals, base64-encoded
    class paths, and backend routing config. Cross debug with routing flags
    (`forceOSC`, `forceFallback`) — different flags activate different debug
    code paths, each leaking a distinct config surface.
14. **Internal hostname resolution check.** When WADL/errors/debug output
    leak internal hostnames (`*.internal.cloud`, `*-production.*.cloud`),
    resolve them from the public internet with `socket.gethostbyname()`.
    Public resolution of an internal name is CWE-200 and upgrades the
    disclosure finding from "info leak" to "infrastructure exposure".
15. **Response-header topology leak.** Diff response headers between a
    baseline and a debug/routing-flag request. Service-mesh proxies
    (Envoy, Istio) inject headers like `x-envoy-decorator-operation` that
    name the upstream service, namespace, and region — map the backend
    topology from header diffs alone.
16. **HTML error-page triggers.** Some param values bypass the JSON error
    handler and reach the servlet container, returning a raw Jersey/Tomcat
    HTML 500 with stack trace. Probe enum/string params with values that
    are syntactically valid but semantically unexpected (field names used
    as enum values, type mismatches on filter params).

## Escalation ladder

Each rung is a testable hypothesis; stop climbing when a rung fails:

1. Info disclosure via error messages (class paths, stack traces, engine
   errors) — CWE-209 + CWE-20. Almost always reachable on this class.
2. Framework/infrastructure disclosure via OPTIONS/WADL + debug params +
   response headers — CWE-200 + CWE-489. No auth needed on Java/Jersey
   estates; leaks internal hostnames, service topology, config keys.
3. Integer wraparound / boundary mishandling — CWE-190. Needs the echoed
   readback as proof.
4. Type confusion via lenient parsing — needs a 200 with attacker-influenced
   structure, not just a 500.
5. Auth bypass / IDOR — needs a param that actually gates access (most
   echo-only params are ignored; verify with identical totals across values).

## Stopping rule

When the whitelist is enforced at every layer (operator, field, enum, nested),
every breakout returns 500, and no param gates access: **write the Low and
stop.** The deliverable is the full behavior matrix (every probe: request +
status + exact error) — that matrix is what makes an info-disclosure report
credible. Keep digging only while a differential oracle still shows an
unexplored path (an error class you have not seen before).

**Disclosure cluster as a separate deliverable.** When the query-DSL surface
is exhausted but OPTIONS/WADL, debug params, and header diffs have leaked
infrastructure detail, that cluster is its own report — not a footnote to the
query-DSL finding. Group related disclosures (WADL hostnames + debug config +
header topology + public DNS resolution) under one root cause
("unauthenticated framework/debug surface exposed") and number the findings
F1-Fn within it. This is often the stronger report: it needs no exploit
chain, only reproduction.

## LLM-helper hypothesis loop

When testing solo stalls, distill the mechanism + findings + failed-attempts
list into a SHORT prompt (<4k tokens — long prompts time out at CF-fronted
proxies with 524) and ask for ranked hypotheses. Test each with raw bytes.
The productive hypotheses on this class came from exactly this loop:
case-insensitivity, duplicate keys, unicode folding.

**Rate-limit handling.** CF-fronted LLM proxies rate-limit aggressively
(HTTP 429 with `retry after 1s`). Retrying after 5s still 429s — the window
is longer than the header claims. Wait 30s+ between retries, and batch the
findings you want analyzed into ONE prompt rather than sending per-finding.
The helper's value is cross-checking a cluster of findings at once and
getting a ranked list of untested vectors, not per-probe consultation.

**Cluster-then-analyze.** Do not send each new finding to the helper
individually. Accumulate a batch (e.g. 8 new vectors from one deepening
round), send the cluster, execute the recommendations, then send the
results back for a final assessment. Two round-trips per deepening cycle,
not one per finding.

## Evidence discipline

Every number in the report needs its request + raw response. "Operator
whitelist = 16" without the 16 error bodies is an assertion; with them it is
a finding. Save the full probe matrix as data, including dead ends, so the
denominators are auditable.
