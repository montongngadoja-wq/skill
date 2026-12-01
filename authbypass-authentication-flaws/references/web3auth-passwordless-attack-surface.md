# Web3Auth Passwordless Login — Attack Surface Reference

When a target uses Web3Auth MPC wallet with social/email login, the attack surface
has TWO layers: the Web3Auth passwordless service AND the underlying Auth0 tenant.

## Architecture

```
User → beta.target.io (Next.js SPA)
     → Wallet Login modal (React component)
     → Web3Auth SDK (MPC)
       → passwordless.web3auth.io (hCaptcha-protected OTP UI)
         → api.web3auth.io/passwordless-service/api/v3/auth/passwordless/{start,verify}
       → Auth0 tenant (dev-XXXXX.us.auth0.com) — email OTP delivery backend
```

## Recon: Extracting Config from JS Bundle

Target's Next.js `_app-*.js` bundle contains Web3Auth config as minified constants:

```javascript
// Pattern: named exports from a webpack module (module ID e.g. 31803)
// Look for string assignments near 'verifier', 'auth0', 'clientId'
d="sapphire-1",       // chainId / network
h="https://...",      // rpcTarget
K="BKEMdiei...",      // Web3Auth clientId (iW)
F="fqQuyOyh...",      // Auth0 client_id (p9 / authClientId)
O="215912...apps.googleusercontent.com",  // Google OAuth clientId (Ol)
Q="https://dev-XXX.us.auth0.com",         // Auth0 domain (oI)
H="adena-wallet-testnet",                 // Google verifier (Tc)
G="adena-wallet-testnet-twitter",         // Twitter verifier (FC)
V="email-passwordless-verifier"           // Email verifier (Ql)
```

**Extraction method:** grep for `.us.auth0.com`, `.apps.googleusercontent.com`,
or known verifier patterns. Then read 500 chars around match to get sibling constants.

## Attack Vector 1: Auth0 Tenant Passwordless/Start (No Captcha, No Rate Limit)

Web3Auth's own endpoint enforces hCaptcha. But the Auth0 tenant is directly
accessible and does NOT enforce captcha or rate limits:

```bash
POST https://dev-XXXXX.us.auth0.com/passwordless/start
Content-Type: application/json

{"client_id":"<auth0_client_id>","connection":"email","email":"victim@example.com","send":"code"}
```

- Response 200 for ANY email (registered or not) → no enumeration possible but also no blocking
- Zero rate limit confirmed: 50 serial requests → all HTTP 200
- Each request triggers a real OTP email to the victim
- Email branded as the wallet provider (e.g. "Adena Wallet"), not Auth0

**Impact:** Email bombing / DoS against arbitrary email addresses via the exposed tenant.

## Attack Vector 2: OTP Brute Force Assessment

```bash
POST https://api-passwordless.web3auth.io/api/v3/auth/passwordless/verify
# or: https://api.web3auth.io/passwordless-service/api/v3/auth/passwordless/verify
```

Web3Auth verify endpoint DOES have rate limiting (429 after ~5 attempts).
Auth0 oauth/token grant type `passwordless/otp` is typically disabled for the client.

**Result:** OTP brute-force to full ATO is not feasible due to verify-side rate limits.

## Attack Vector 3: Verifier Misconfiguration

Check if verifier names indicate test/dev usage in production:
- `adena-wallet-testnet` used in prod → potential key/verifier mismatch
- `network:"testnet"` in wallet config passed to Web3Auth

If Web3Auth verifier dashboard has different security settings for testnet vs mainnet
verifiers, this could weaken token validation.

## Severity Matrix (Bug Bounty Context)

| Finding | Severity | Rationale |
|---------|----------|-----------|
| Auth0 /passwordless/start no rate limit | Medium | Email bombing, resource abuse, brand damage |
| Auth0 /passwordless/start no captcha | Low-Medium | Enables automation of above |
| Dev tenant exposed in production | Informational | Unless grants are misconfigured |
| Testnet verifier name in prod | Informational | Cosmetic unless key separation is weak |

## Key URLs to Probe

```
/.well-known/openid-configuration  → confirms tenant, lists endpoints
/.well-known/jwks.json             → public keys for JWT verification
/passwordless/start                → trigger OTP (no auth needed)
/oauth/token                       → exchange OTP (check grant_types_supported)
/oidc/register                     → dynamic client registration (usually restricted)
```

## Pitfalls

- Web3Auth /passwordless/start requires `captcha_token` → E412 without it. Don't waste time.
- Auth0 /passwordless/start accepts any email but OTP is only consumable via Web3Auth verify flow (not Auth0 oauth/token if grant disabled).
- The `tracking_id` from Web3Auth start response is required for verify — without valid tracking_id, verify returns E303.
- OTP expiry is 5 minutes. IMAP fetch must happen fast after triggering.
