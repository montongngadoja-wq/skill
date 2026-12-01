# Auth-funnel enumeration + edge-gateway reality check

Case: **blink.sv (Blink / "Galoy Core")**, 2026-10-09. Target's product source turned out to be public and
active (`blinkbitcoin/blink` monorepo — see the brand-org rule in SKILL.md). Use this file when a live API's
signup/login is gated and you need either (a) a legitimate test account, or (b) to know which web-side
control actually enforces something before calling it missing.

## 1. Map the auth funnel from the LIVE API (no account)

Introspection stayed on for this vendor (`api.blink.sv/graphql`). Inline literals, never variables:
`{__type(name:"Mutation"){fields{name args{name type{kind name ofType{kind name}}}}}}`, then pull the input
types (`UserLoginInput`, `ApiKeyCreateInput`, …). Mine the funnel by grepping those names for
`login|register|initiate|validate|upgrade|delete|totp|email|phone|key`.

Payoff of the *error class*, not the field list — same host, same unauthenticated caller:

| response | meaning |
|---|---|
| `Not authorized` | session-gated (resolver checks `context.domainAccount`) |
| `Permission denied` | reached a resolver whose *scope/permission* check fired (api-keys subgraph) |
| `PARSING_ERROR` / `cannot query field X on type Y` | field names moved — re-introspect, do not file a report |

Two entry points live on that one host: `/graphql` and the REST router mount `app.use("/auth", authRouter)`
in `core/api/src/servers/graphql-server.ts` → so `https://api.blink.sv/auth/<route>`. Always grep the
server file for extra routers; the REST funnel is where registration actually lives.

## 2. Which account-creation routes exist — and why each is closed (evidence, not vibes)

| route | status | evidence |
|---|---|---|
| **Email signup** | does not exist | vendor blog: *"Blink offers two login methods: phone and email. While phone is mandatory upon account creation, email is additional."*; `UserLoginInput{code, phone}` is the only login; `userEmailRegistrationInitiate/Validate` payload has **no authToken** (they attach email to an authenticated session); `createKratosIdentityByPhone()` is the only identity constructor; `removePhoneFromIdentity()` — the only path to an `email_no_password_v0` identity — requires `verifiable_addresses[0].verified === true` **and** an existing phone. Kratos `sendEmailWithCode` (recovery flow) returns a flow id *even for unknown addresses* on purpose (anti-enumeration) ⇒ no code is ever delivered ⇒ no login. |
| **Telegram Passport login** | real, but still needs the number itself | `POST /auth/telegram-passport/request-params {phone}` → `{bot_id, scope:{data:["phone_number"],v:1}, public_key, nonce}` (verified live, HTTP 200); deep link `tg://resolve?domain=telegrampassport&bot_id=…&scope=`+`JSON({"d":["phone_number"],"v":1})`+`&public_key=…&nonce=…&payload=nonce` (encoding from `apps/consent/public/telegram-passport.js` → `packScope`). `POST /auth/telegram-passport/login {nonce, phone}` → `{authToken, totpRequired, id}` and **creates the account if the phone is unknown** (`loginTelegramPassportNonceWithPhone`: `IdentifierNotFoundError` → `createIdentityWithSession` + `createAccountWithPhoneIdentifier`). **Blocker:** Telegram itself OTP-verifies the phone number first, so it is no help to a user whose SIM is gone (confirmed by the user's own attempt). |
| **Device account (truly phone-less)** | needs genuine attestation | `POST /auth/create/device-account` (Basic `uuid:uuid` + `x-appcheck-jti`), `checkedToDeviceId` only checks ≤38 chars, `loginWithDevice` uses the JTI purely as a rate-limit key — **but** the edge verifies the Firebase App Check JWT and injects the header (see SKILL.md edge section). Live: no/forged `Appcheck`/`x-appcheck-jti` → `401 {"error":"missing or invalid appcheck jti"}`. Not forgeable. |
| **Normal signup via OTP** | works, if the code is receivable | `captchaRequestAuthCode(input:{phone, channel, challengeCode, secCode, validationCode})` → `userLogin{phone, code}`; `PhoneCodeChannelType` = `SMS \| WHATSAPP \| TELEGRAM` (`telegramAuthUnsupportedCountries: []`, ID allowed — `checkedToChannel` passed for `+628…`). The mobile app's captcha-free sibling is `POST /auth/phone/code-appcheck` (App Check again). Web registration goes through a **Geetest** captcha → hand it to the user in a browser. |

**The only route that actually works for a SIM-less user:** a number that can receive the code — either the
old number with WhatsApp still alive (WhatsApp works off WiFi, no SIM needed) or **one borrowed number for a
single SMS**, after which the account is decoupled: add email (`userEmailRegistrationInitiate/Validate`) +
2FA and then `userPhoneDelete`. Ask for the channel question *before* building anything: it decides the plan.

## 3. Artifacts from this pass (disk state, so a future session resumes)

- `~/sectools/blink/STEP-C-jalur-tanpa-SIM.md` — the full findings note (evidence per claim).
- `~/sectools/blink/blink_telegram_signup.py` — `--preflight` (region + endpoint liveness), nonce request,
  deep-link builder, 45 s-backoff login loop capped below the per-identifier limit, token → `~/.blink_token`.
- `~/sectools/blink/blink_device_account.py` — the App-Check gate probe (documents the closed route).
- `~/sectools/blink/probe_auth_api.py`, `probe_basic_block.py`, `probe_device_gate.py` — REST auth probes.
- Edge rules to read for any Blink-style target: `dev/config/ory/oathkeeper_rules.yaml` +
  `dev/config/ory/oathkeeper.yml`; rate limits in `core/api/galoy.yaml`; authz tests in `bats/`.

## 4. Pitfalls that cost time here

- **Differencing live introspection against ONE language's tree invents phantom "missing mutations".**
  `apiKeyCreate/Revoke/SetLimit/RemoveLimit` are absent from the JS `core/api/src/graphql/public/mutations.ts`
  because they belong to the Rust subgraph `core/api-keys`. Before writing "N mutations absent from the repo",
  enumerate every subgraph/service in the monorepo (`core/*`, `Cargo.toml`, `pnpm-workspace.yaml`).
- **`Authorization: <anything>` on a proxied host can be answered by the edge, not the app.** Every request to
  that API host carrying `Authorization` (incl. a junk `Bearer xxx`) got nginx `401 Authorization Required`,
  while the same call without the header reached the app (200). Authenticators are per-rule and keyed on their
  own header (`Appcheck`, `X-API-KEY`, `Oauth2-Token`) — read the rule before interpreting the status code.
- **A "missing verification" hypothesis must name the layer that verifies.** Two of this session's three
  candidates (App Check attestation, API-key scope escalation) were edge/dependency concerns, not app bugs;
  both were closed by reading the gateway rules and the dependency's source rather than by writing a report.
