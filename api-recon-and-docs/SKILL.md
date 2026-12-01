---
name: api-recon-and-docs
description: >-
  API reconnaissance and documentation review playbook. Use when discovering endpoints, schemas, versions, OpenAPI specs, hidden docs, and surface area for API testing.
---

# SKILL: API Recon and Docs — Endpoints, Schemas, and Version Surface

> **AI LOAD INSTRUCTION**: Use this skill first when the target is a REST, mobile, or GraphQL API and you need to enumerate endpoints, documentation, versions, and hidden surface area before exploitation.

## 1. PRIMARY GOALS

1. Discover all reachable API entrypoints.
2. Extract schemas, optional fields, and role differences.
3. Identify old versions, mobile paths, GraphQL endpoints, and undocumented parameters.

## 2. RECON CHECKLIST

### JavaScript and client mining

```bash
curl https://target/app.js | grep -oE '(/api|/rest|/graphql)[^"'\'' ]+' | sort -u
```

### Common documentation and schema paths

```text
/swagger.json
/openapi.json
/api-docs
/docs
/.well-known/
/graphql
/gql
```

### Version and product drift

```text
/api/v1/
/api/v2/
/api/mobile/v1/
/legacy/
```

## 3. WHAT TO EXTRACT FROM DOCS

- optional and undocumented fields
- admin-only request examples
- deprecated endpoints that may still be active
- schema hints like `additionalProperties: true`
- parameter names tied to filtering, sorting, IDs, roles, or tenancy

## 3.5 THE VENDOR'S OWN CONSOLE LEAKS THE ENDPOINT CATALOGUE (do this before fuzzing paths)

When the in-scope asset is an **API host**, `GET /` often returns a human console (HTML) that
fronts the *internal* API. That console loads a **config JSON** (a `<script src>` that is a data
path, not `.js`) defining every endpoint, verb, param and default — no auth required. One file can
be 300+ endpoints, including the back-office writes the program actually prices.

- Parse it (namespace prefix → slice at the marker → strip trailing commas → `json.loads`), flatten
  to `category / name / verb / url / params` and write that table to disk. Re-derive from the table.
- **Normalise the URLs.** Catalogue entries are absolute; joining them onto a base host produces
  `hosthttps://host/...` and every probe dies with `getaddrinfo failed` — an entire sweep of
  identical "failures" that looks like a tooling problem. Fire one request and print its status
  before looping.
- Classify before probing: admin writes (`*/add`, `*/update`, `*/migrate`) = the program's
  "unauthorized access to back-end functionality" clause; reads with an identity param
  (`user_id`, `client_id`, `created_by`, `contact/list`, `*fees*`) = BOLA candidates.
- A public catalogue is **inventory, not data** — P5 at best. Never lead a report with it.

## 3.6 READ THE AUTHZ MODEL OFF A STATUS SWEEP

Sweep every GET unauthenticated (skip paths with `add|update|delete|remove|migrate|generate|create|increase|set_`),
recording status + length + first ~120 bytes. The status *pattern* is the model:

| Status | Meaning |
|---|---|
| 401 auth-required | Auth checked **before** param validation — gate sits in front of the handler |
| 400 `X is a required param` | Params validated **before** auth — intended-public or capability-token endpoint; fill params and re-probe |
| 403 `Not authorized` | Per-endpoint ACL after param validation (own `view_key`/invite token) |
| 404 `Path does not exist` | Strict route table — `//`, `./`, `%2f`, trailing slash and case tricks are all dead; stop |
| 405 | Verb enforced |
| 200 | Public by design — judge impact |

A uniform 401 across a host is a **pass**, not a bug; report the surface as auth-gated and move to
the key ladder. One cheap bypass batch (path variants above, `X-Original-URL`, method swap,
`auth_key` in query/cookie, `Bearer 1`) turns "maybe the gate is weak" into evidence.

**Then name the decisive next question out loud:** on a key-gated API program, does a *normal
customer* key reach the *back-office* endpoints? Read = vertical privesc (P2–P3), write = P1, clean
401/403 = working as designed. The user signs up with the platform alias and sends **the key only** —
never a password or session cookie.

Full worked recipe (config discovery, parser, sweep code shape, probe set):
`references/api-tools-console-catalogue-mining.md`.

## 4. NEXT ROUTING

| Finding | Next Skill |
|---|---|
| object IDs everywhere | [api authorization and bola](../api-authorization-and-bola/SKILL.md) |
| JWT, OAuth, role claims | [api auth and jwt abuse](../api-auth-and-jwt-abuse/SKILL.md) |
| GraphQL or hidden fields | [graphql and hidden parameters](../graphql-and-hidden-parameters/SKILL.md) |
| strong auth boundary but suspicious business flow | [business logic vulnerabilities](../business-logic-vulnerabilities/SKILL.md) |