---
name: api-security
description: API security testing - GraphQL, REST API, WebSocket, and Web-LLM attack techniques.
---

# API Security

Test API endpoints for security vulnerabilities across REST, GraphQL, WebSocket, and LLM-integrated APIs.

## Techniques

| Type | Key Vectors |
|------|-------------|
| **GraphQL** | Introspection, batching attacks, nested query DoS, field suggestion |
| **REST API** | BOLA/IDOR, mass assignment, rate limiting, auth bypass, versioning |
| **WebSocket** | Cross-site hijacking, message manipulation, auth flaws |
| **Web-LLM** | Prompt injection via API, excessive agency, data exfiltration |

## Workflow

1. Discover API endpoints and documentation (Swagger, GraphQL schema)
2. Map authentication and authorization mechanisms
3. Test per API type using appropriate techniques
4. Validate data exposure and access control flaws
5. Capture evidence with HTTP request/response logs

## API at scale (offline corpus / fixture-driven)

For a large or offline API surface — a 2000+ path Swagger, a Postman corpus, a HAR capture — do NOT hand-build the coverage machinery per engagement. Drive it deterministically:

1. **Ingest the corpus → per-endpoint fixtures:** `python3 tools/fixture_ingest.py <openapi|postman|har> -o fixtures.json` normalizes every operation into a request template (method, url with path params filled, sampled body, `object_ref` for id-like path params, security requirement) and STRIPS baked-in auth (the harness injects tokens). This is what turns a large (thousands-of-operations) OpenAPI/Postman corpus into a resumable matrix instead of an untested pile.
2. **Acquire per-role sessions:** via [`authenticated-session-acquisition`](../authenticated-session-acquisition/SKILL.md) (MFA/OTP/SRP → reusable tokens) into the harness's token store.
3. **Replay the per-role authz matrix:** `python3 tools/auth_replay_harness.py --requests fixtures.json --tokens tokens.json [--proxy <vantage>]` replays every endpoint under every role (and cross-tenant), flags BOLA/BFLA where a role got `authorized` on an object/action it should not, and logs an `evidence_id` per (endpoint × role). Egress-route via the provisioned vantage for allowlisted APIs.
4. **Protocol-specific authz:** OData ([`odata-deep-authz.md`](reference/scenarios/rest/odata-deep-authz.md)), Cognito ([`cognito-unauth-and-srp.md`](reference/scenarios/rest/cognito-unauth-and-srp.md)), authenticated WebSocket ([`authenticated-per-role-authz.md`](reference/scenarios/websocket/authenticated-per-role-authz.md)).

The batch is resumable (checkpoint the harness results) so flapping auth never zeroes the run — the recurring at-scale gap. Run the FULL matrix so a clean result is an evidenced negative, not an untested surface.

## Deep single-endpoint testing (error-oracle method)

When broad recon is clean and a single JSON/query API endpoint is the target,
drive it with **error messages as the oracle** — no source code needed:

1. **Map the server-side template from parser errors.** A lone `"` in a JSON
   field returns the parser's column + JSON path (`MalformedJsonException ...
   col 34 path $.query`); balancing quotes shows whether input lands inside a
   string literal. That reveals naive string-concat re-serialization.
2. **Type-confusion oracles.** Send the wrong JSON type per field (int for a
   string field, array where an object is expected). ClassCastException leaks
   internal class paths and the expected type — feed the correction back in.
3. **Differential enumeration for whitelists.** Compare a known-good value
   against junk: identical error = not whitelisted; a different error class or
   latency = real. One error body is never the whole list.
4. **Map case-sensitivity per parameter.** Inconsistency across params
   (operator case-insensitive, sortField case-sensitive) reveals validation
   layers — probe each param independently.
5. **Integer boundary matrix.** For numeric params test 2^31-1, 2^31, 2^32,
   2^32+k, and negative wraps. A 200 whose echoed value reads back as `0`
   proves int32 wraparound (CWE-190).
6. **Unicode case-folding probes on enum paths.** `ı`→I, `ß`→SS, `ﬁ`→FI via
   `toUpperCase()`; a 200 from `ındex` proves folding before enum lookup.
7. **Hand-build raw JSON bytes** when testing duplicate keys, bare
   `NaN`/`Infinity`, or trailing commas — `json.dumps` drops or rejects them
   while lenient parsers accept them.
8. **Compare sibling endpoints** on the same backend: they often differ in
   error verbosity, and the verbose one is the better oracle.
9. **OPTIONS/WADL + debug-param sweep.** Before deep probing, send OPTIONS to
   every endpoint (Jersey WADL leaks hostnames/version/params) and test
   `debug=true` variants (leaks field names, scoring, config keys). Cross debug
   with routing flags for different debug code paths. Resolve leaked internal
   hostnames publicly — public resolution upgrades CWE-200 to infrastructure
   exposure.

Escalation ladder, the LLM-helper hypothesis loop, and the stopping rule (when
to write the Low and stop digging): `reference/deep-endpoint-error-oracle.md`.

## Reference

- `reference/deep-endpoint-error-oracle.md` - error-oracle methodology for deep
  single-endpoint testing: procedure order, escalation ladder, stopping rule
- `reference/graphql*.md` - GraphQL attack techniques and labs
- `reference/scenarios/rest/*.md` - REST API security testing (BOLA/BOPLA, mass assignment, SSPP, content-type confusion)
  - [`scenarios/rest/odata-deep-authz.md`](reference/scenarios/rest/odata-deep-authz.md) - OData `$metadata` enum + `$filter`/`$orderby`/`$expand` cross-tenant BOLA & injection
  - [`scenarios/rest/cognito-unauth-and-srp.md`](reference/scenarios/rest/cognito-unauth-and-srp.md) - Cognito UNSIGNED unauthenticated posture (self-signup/enumeration) + SRP authenticated session
- `reference/websockets*.md` - WebSocket vulnerability testing
  - [`scenarios/websocket/authenticated-per-role-authz.md`](reference/scenarios/websocket/authenticated-per-role-authz.md) - authenticated per-role relay: BOLA/BFLA/channel-authz over the socket
- `reference/web-llm*.md` - Web-LLM attack techniques and labs
