# Auth transport discovery — find what the gateway actually serves

Passwordless / OTP auth on a modern SPA is usually a small REST gateway next to the GraphQL API the
bundle also talks to. The bundle's operation documents are stale more often than they are live.

## 1. Dead-code signature

```
mutation login(...) found in app bundle
POST /graphql  -> 400 Cannot query field "login" on type "Mutation"
                  (same answer for every Origin, x-partner-publishable-key and x-api-key variant)
```

Meaning: the document is dead code, or the account/legacy app it belonged to is retired (its own auth
host may be NXDOMAIN — a strong hint the whole app is dead). This is NOT "the mutation is protected" and
it is not an auth bypass. Pivot, do not keep iterating headers.

## 2. Capture ground truth

Drive one real login in a browser you control (own throwaway mailbox, own OTP), with CDP `Network`
enabled, and record for every matching request:

- URL incl. query string
- method
- **the full request header map** (not a filtered subset — the key is usually in a header)
- `postData` verbatim
- response status + first ~500 bytes of response body

Helper: `scripts/cdp-capture-auth-request.py <PORT> <url-regex> <seconds> <out.json>`.
Do not filter headers down to what you expect to be interesting; the interesting one is the one you did
not think of.

If your capture harness masks secret values (`"apiKey": "***"`, truncated tokens), that file is a
field-name reference only — the request cannot be replayed. Read the field names out of it and write the
minimal request yourself (query/mutation/body) with your own values; do not burn attempts replaying a
masked body and concluding the endpoint rejects you.

One capture-discipline rule that fabricates false negatives: **Network events are only delivered while
the CDP socket is being read.** A driver that sends a command, awaits its response, then `sleep`s to let
the page react collects nothing during the sleep — the page traffic exists but your `events` list stays
empty and you conclude the flow never fired. Either run the capture script as a separate process from
the driver, or give the driver a background reader task that dispatches every message into a queue and
lets commands await their own id.

## 3. Header inventory seen on real auth traffic

| Header | Carries | Why it matters |
|---|---|---|
| `x-partner-publishable-key` | publishable apiKey | apiKey often absent from the body; per-key scoping/gating can change server behaviour |
| `x-device-id`, `x-anonymous-id` | device/fingerprint identity | tokens are sometimes bound to these; replaying from a clean jar can look like a hard failure |
| `X-Auth-Flow-Id` | server-issued auth flow correlation id | test whether code/flow is bound to the email or reusable across flows |
| `X-Captcha-Token` | hCaptcha token (`hcaptcha P1_...`) | single-use, see section 5 |
| `x-moonkit`, `x-application-version` | SDK/app fingerprint | may gate schema — test once, never grind |
| `baggage`, `x-analytics` | tracing | noise, but confirms you are looking at genuine SPA traffic |

## 4. Route map without auth

**Get candidate names from route literals in the bundles, never from imagination.** Extract every
`/vN/...` string from all loaded bundles, normalise path params (`{challengeId}` -> a fixed UUID) and
deduplicate:

```bash
rg -o '"/v[1-9]/[a-zA-Z0-9_/{}$.\-]{2,60}"' -g '*.js' | sort -u > paths_from_js.txt
sed 's|^\(/v[0-9]*/[a-z_-]*\).*|\1|' paths_from_js.txt | sort | uniq -c | sort -rn
```

Expect this to beat guessing by an order of magnitude: plausible hand-written names hit ~3 live routes
with ~22 hard 404s, while the bundle literals surfaced ~18 live routes — including whole families
(partner/*, phone/*, password/*, social/*) that never appeared in the captured flow. Bundle paths are
relative to the API origin; probe both with and without the service prefix.

`POST {}` to each candidate path and read the status:

| Response | Meaning |
|---|---|
| `400 {"type":"OpenApiValidationError","errors":[{"field":"..."}]}` | route LIVE; errors enumerate required body props and required custom headers |
| `404` + `Cannot POST /path` (HTML) | route does not exist |
| `401/403` JSON | route exists, auth/anti-abuse in front |

The validation errors are the cheapest schema disclosure available — they also reveal required custom
headers (e.g. a captcha header that the real SPA sets invisibly) that you would otherwise miss.

## 5. Captcha budget

Observed order: schema validation -> captcha check -> business logic. Consequences:

- Probes that fail schema validation appear to "pass" captcha (token not consumed) but teach you nothing
  about logic.
- The first request that reaches the captcha step consumes the token; the next one returns
  `hCaptcha response invalid` / `5_AUTH_HCAPTCHA_REJECTION`.
- So: one fresh, browser-solved token per business-logic attempt. Decide the single most valuable
  request first (e.g. code issued for mailbox A submitted with account B's email), then spend.

Never script captcha solving or reuse tokens harvested in bulk — that is a bypass, not a test. Solving
inside your own browser session is the intended path.

## 6. What to test once you have ground truth

1. **Flow binding** — does `X-Auth-Flow-Id` issued for email A work with email B?
2. **Code binding** — does a code delivered to mailbox A + account B's email verify?
3. **Code reuse** — after a successful verify, does the same code verify again in a new flow?
4. **Step skip** — does the API hand out a session/JWT before the code step (check the verify response
   body and any `Set-Cookie`, and whether `/me` works with an intermediate credential)?

Each one costs a fresh token, so pick in order of impact and stop at your per-hypothesis attempt budget.

If the flow's own UI automation keeps missing its modal/step, that is a script problem, not evidence of
hardening: re-anchor on the real page (the `buy.`/`app.` host that actually renders, not the dead account
host), set values through the native `HTMLInputElement.prototype.value` setter + `input` event, and
re-check element state between steps instead of relying on fixed sleeps. If two fix attempts still miss
the step, stop and report the blocker rather than recording "flow unreachable".

## 7. Verdict the captcha-free routes first

Routes reachable without a captcha token are the only ones you can reason about at volume. Run each to a
verdict before spending captcha budget:

| Route shape | Test | Closed by | Open by |
|---|---|---|---|
| token/session exchange (`token/exchange`, `/oauth/token`) | Post your own token; decode before/after claims | identity claims (`customerId`, `accountId`, `scopes`) byte-identical and only `sessionId`/`exp` rotate -> no escalation; a foreign publishable key returns 401 | exchanged token carries claims you did not have, or another app's key yields a session |
| social redirect start | Post `redirectUri` matrix: foreign host, the app's own host, `<app>.attacker.tld`, `https://user:pass@foreign` | `*_REDIRECT_URI_NOT_REGISTERED` with an exact-match message ("no wildcards, prefixes or extra query parameters") | any variant returns 2xx with a `Location`/URL toward your host, or leaks `code`/`state` |
| password reset/strength token | Send random token, base64(email), raw email, uuid | one identical error for all four (no oracle) | response differs per input, or returns a strength verdict for an unissued token |
| social/verify | Send a fabricated provider token; check provider allowlist error | `INVALID_SOCIAL_TOKEN` + provider enum error | token accepted without audience check — untestable without a real IdP account, mark [BELUM DIVERIFIKASI], do not claim |

Signing up an account on the target to obtain a real user JWT is acceptable when the program allows it
(no KYC, no payment); that JWT is what makes exchange/authorization routes measurable.

## 8. Pivot rule

If every auth step needs a fresh captcha and only the SPA can produce one, you cannot drive volume probes.
Test the two or three binding properties above, then report the surface, what was proven negative, and
what remains blocked — do not keep grinding header variants or retrying the same verify call.
