---
name: api-authorization-and-bola
description: >-
  API authorization and BOLA testing playbook. Use when APIs expose object identifiers, nested resources, hidden writable fields, or weak function-level authorization.
---

# SKILL: API Authorization and BOLA — Object Access, Function Access, and Mass Assignment

> **AI LOAD INSTRUCTION**: Use this skill when an API exposes object IDs, nested resources, or role-sensitive functions and you need a focused authorization test path: BOLA, BFLA, method abuse, and hidden field control.

## 1. CORE TEST LOOP

1. Create Account A and Account B.
2. As Account A, capture create, read, update, and delete flows.
3. Replay with Account B's token.
4. Test sibling endpoints, nested endpoints, and alternate HTTP verbs.

### 1a. Before any vertical/BFLA matrix: prove a lower-privileged principal exists

Enumerate the role model first — `GET <api>/roles` (or the members/team UI) and the invite path. If
the tenant's plan exposes **only the Owner role**, invites are gated and no teammate can be added,
then function-level authz on that tenant is **untestable by construction**, not hardened: there is no
low-privilege caller to compare against. Say so with the evidence (role list, the 403/404 on the
invite route), record it as an environment limit, and move to the second account — never burn a lane
on endpoints that can only answer as Owner.

### 1b. Use the API's own machine principal as the low-privilege account

A read-only, resource-scoped **service token** (CI/SDK token) is a legitimate lowest-privilege
identity and needs no second signup. Mint one scoped to the narrowest resource and run the same
matrix: it should read only its own scope and 403 on tenant-level management. Classify each answer:

| Answer | Meaning |
|---|---|
| `400 This token does not have access to requested config '<x>'` | scope enforced correctly (pass) |
| `403 You do not have access to <team tokens/invites/groups>` | management surface gated (pass) |
| `200` on tenant metadata (`{id,name}`, RBAC permission matrix, audit log of its own resource) | over-permission, but **informational** — name the data it returns before calling it a finding |

Scoping that holds is a **pass to record**, not a warm-up: write "token scoping correct" so a later
pass does not re-test the same boundary.

## 2. TEST SURFACES

| Surface | Example |
|---|---|
| object read | `/api/v1/orders/123` |
| nested object | `/api/v1/users/1/invoices/9` |
| admin or internal function | `/api/v1/admin/users` |
| update path | `PUT`, `PATCH`, `DELETE` variants |
| hidden JSON fields | `role`, `org`, `verified`, `tier` |

## 3. QUICK PAYLOADS

```json
{"role":"admin"}
{"isAdmin":true}
{"org":"target-company"}
{"verified":true}
```

## 4. WHAT TESTERS MISS

- object IDs in headers, cookies, GraphQL args, and nested objects
- alternate methods sharing the same route but weaker authz
- parent check present, child resource check missing
- admin docs revealing extra writable fields
- **the tenant-root PATCH may not exist at all** (`PATCH /api/tenant` → `404 Invalid API endpoint`).
  A 404 on the endpoint you assumed would carry `plan`/`role` is a missing surface, not a blocked
  escalation — pivot to the create paths that do exist.
- **extra fields on create are usually whitelisted away.** `POST /projects {name, workplace:<other
  tenant>, id:<junk>}` answers `200` with `id`/`slug` derived server-side and the foreign field
  silently dropped. Confirm with the list GET (the field is unchanged) before recording anything;
  a 200 means "the request parsed", never "the field was applied".
- **a field's value space is not its permission.** `400 <resource> <uuid> not found` where a human
  slug would pass is an identifier-domain error; re-send the shape the list endpoint prints instead
  of filing it as an authz failure.

## 5. NEXT ROUTING

- For JWT or token-layer abuse: [api auth and jwt abuse](../api-auth-and-jwt-abuse/SKILL.md)
- For GraphQL and hidden parameter discovery: [graphql and hidden parameters](../graphql-and-hidden-parameters/SKILL.md)
- For broader IDOR patterns outside APIs: [idor broken object authorization](../idor-broken-object-authorization/SKILL.md)