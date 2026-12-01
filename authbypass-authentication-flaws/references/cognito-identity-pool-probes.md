# Cognito identity-pool probes — can the identity be minted for someone else?

Use when an app bridges its own customers into AWS identity: a `/…/cognito/session` style endpoint returns
a Cognito `Token`, and the bridge name shows up in the `amr` claim. The question is not "is there a token"
(it is bound to the caller's JWT) — it is **who can make the pool issue credentials, and for which
identity**.

## 1. Get the pool id from the token, not from a guess

Decode both credentials separately — the app JWT and the Cognito token are different objects, and the
pool id rides in the Cognito one.

```
# amr shape seen in the wild:
#   <vendor>.cognito.bridge:<region>:<pool-uuid>:<customerId>
```

- If decoding the app JWT shows `amr` absent or empty (`amr: []`, no `iss`/`aud`), you decoded the wrong
  token: fetch and decode the Cognito `Token` from the session-bridge endpoint instead.
- Extract the pool with a region-aware pattern, e.g. `([a-z]{2}-[a-z]+-\d:\d+-[0-9a-f-]{36})`, and keep
  the developer-provider string before the pool — that name is what step 3 tries to claim.

## 2. Does the pool mint identities for anonymous callers?

These two APIs are callable **unsigned** (no SigV4) with a plain HTTPS POST.

```http
POST https://cognito-identity.<region>.amazonaws.com/
Content-Type: application/x-amz-json-1.1
X-Amz-Target: AWSCognitoIdentityService.GetId

{"IdentityPoolId": "<region>:<uuid>"}
```

then, with the returned `IdentityId`:

```http
X-Amz-Target: AWSCognitoIdentityService.GetCredentialsForIdentity
{"IdentityId": "<identity id>"}
```

| Answer | Reading |
|---|---|
| `400 NotAuthorizedException "Unauthenticated access is not supported for this identity pool."` | pool closed to anonymous — dead end, one request, done |
| `200 GetId`, then `200 GetCredentialsForIdentity` with `Credentials` | pool allows guest identities; only a finding if the resulting role reaches sensitive data — assess impact before claiming anything |
| `200 GetId`, `400` on credentials | identity exists but no unauth role — usually inert |

Issuing guest credentials is normal for many apps: credential issuance alone is not a finding, and the
issued creds must not be used to read any data — proof stops at what the API answered.

## 3. Can a client claim the developer provider for another customer id?

If `amr` names a developer provider (e.g. `<vendor>.cognito.bridge`), test whether the pool accepts a
client-supplied login for it, using **your own** customer id first and a second test id after:

```json
{"IdentityPoolId": "<pool>", "Logins": {"<vendor>.cognito.bridge": "<your customer id>"}}
```

| Answer | Reading |
|---|---|
| `400 InvalidParameterException "Please provide a valid public provider"` | provider is private/backend-only; the pool will not accept client logins for it. Spoofing another customer id is closed — record and move on |
| `200` with an `IdentityId` | identity is addressable by customer id from a client; then request credentials and check whether a developer token is validated or accepted as-is |

If step 3 returns identities deterministically, the decisive follow-up is whether
`GetCredentialsForIdentity` needs a real developer token or accepts the bare id. Only the latter is an
impersonation bug.

## 4. Where this fits the attempt budget

Three requests decide the whole class: `GetId` unauthenticated, `GetCredentialsForIdentity`, developer-
provider `Logins` spoof. If all three are refusals, write them into the dead-end table with the exact
`__type`/message and pivot — do not re-run them against a second host hoping for a different pool config.
