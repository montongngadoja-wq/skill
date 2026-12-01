---
name: comps-gg-hunt
description: "comps.gg bounty dossier: API map and closed classes."
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [bug-bounty, comps-gg, target-dossier, api-map, responsible-gaming]
    related_skills: [spa-api-client-mining, unauthenticated-api-surface, web-app-recon]
---

# comps.gg — Target Dossier (hunt 2026-09-27)

## When to Use

Before spending any time on comps.gg: this is the accumulated map of a ~20-class
sweep that returned **0 valid findings**. Read it to avoid re-testing closed classes.
Workspace: `C:\Users\User\compsgg-recon`.

## Scope

- **IN:** `demo.comps.gg` (Nuxt 3 SSR), `api-demo.comps.gg` (**API root: `/api/v1`**)
- **OUT:** production `comps.gg`, `analytics.comps.gg`
- Sandbox is explicitly provided for testing; policy demands **no volume / go easy**,
  and rejects CVSS-only reports with no PoC.

## API map

Public (no auth, `demo.comps.gg/api/*`): `/settings` (132 keys, read-only, public by
design), `/competitions`, `/homepage/competitions`, `/jackpot`, `/stats`, `/tags`,
`/pages/home`, `/winners/{gallery,stats,ticker}`.

Authenticated (`api-demo.comps.gg/api/v1/*`, Bearer token):
`/auth/{login,register,me,refresh,status,verify-email,forgot-password,reset-password,2fa/*,exit-impersonation}`,
`/basket` + `/basket/items[/{id}][/promo-code]` + `/basket/checkout` + `/basket/orders/{id}/complete`,
`/wallet` + `/wallet/purchase`, `/responsible-gaming/{spending-limit,reality-check-settings,session-summary}`,
`/referrals/{my-referrals,my-stats,validate}`, `/auth/me/prizes/{type}/{id}/choose`,
`/admin/*` (403 for USER role).

## Verified CLOSED (do not re-test — each is a wasted report)

| Class | Evidence |
|---|---|
| RBAC | `/admin/*` with USER token → 403 Admin access required |
| Token forgery | `alg:none` / `None` / empty-sig JWT → 401 INVALID_TOKEN |
| Access code (VIP comp) | add without `accessCode` → 403 ACCESS_CODE_REQUIRED |
| Quantity | `0` removes, `-5` → 400 "cannot be negative" |
| Spending limit | enforced on checkout AND top-up; increase blocked 30d; decrease instant |
| Wallet amount | negative/zero/sub-penny/oversize → all 400 |
| Basket IDOR (2 accounts) | PUT/DELETE/promo on other's item → 403 NOT_AUTHORIZED |
| Promo code | empty → required; invalid → INVALID_CODE; spam → 429 rate limit |
| Penny rounding | 0.2075 x 10 → 2.08 (round-half-up, correct) |
| Quantity break re-eval | add 5 (unit .75 QB) then PUT 3 → reverts to .90 EB (correct) |
| Tier vs early-bird | only the better applies, never stacked |
| Cross-competition break | QB does NOT leak between basket lines |
| Referral payout | gated by `referralVerificationGate: ID` |
| Image SSRF | Nuxt `/_ipx/` absent (404); no image proxy |
| Public list filters | `status=DRAFT/ALL` rejected/ignored; `limit` capped at 150 |

## Traps specific to this target

- `/api/pages/home` leaks raw DB row incl. `createdBy`/`updatedBy` admin UUIDs —
  **no demonstrated impact, do not report.**
- `/health` exposes internal `checks` — standard endpoint, not reportable.
- `/auth/status` returns `authenticated:false` while `/auth/me` returns 200 for the
  same token (cookie vs Bearer split). Observed, never proven exploitable.
- Config: `customCssEnabled` true, `walletTopUpBonusPercentage` 10, `referralRewardAmount`
  10, `referralMaxPerUser` 8, `referralQualifyingAmount` 0 — all public-by-design.
- Demo contains **16 `QA0912-A/C/E` fixtures** — the devs' own edge-case matrix
  (EB live/expired, penny split, discount fixed/pct, tier-beats-EB, count-EB straddle,
  capacity cases, draw types). Only `QA0912-A Tier Beats EB` has a quantityBreak
  (min 5, 25%).

## Test accounts (demo sandbox)

- Registered via `POST /api/v1/auth/register` — needs `termsAccepted` (not `terms`)
  and a **UK phone** (`+447700900xxx`, Ofcom fictional range).
- Registration 202 returns the full user object.
- Login works before email verification; checkout/top-up do not.
- Passwords generated inside the script and stored in `DEMO-ACCOUNT*.txt`
  (never echoed) per the user's no-credentials-in-chat rule.

## PITFALL — order of testing (learned the hard way)

**Setting a spending limit is irreversible for 30 days.** Doing it on the only
verified account locked all financial paths (checkout, top-up) for that account and
ended the session's money-path testing. On any target with cool-down controls:
**use a throwaway account for control-state tests**, or test read-only paths first.

## Next, if returning

Untested (needs a funded/stateful account): race conditions on
`/basket/orders/{id}/complete` and `/wallet/purchase` (idempotency), order/ticket IDOR
with real orders, bundle-claim double-redemption. Class with proven payout history
here is **race conditions** — prioritise it.

## Do not

Self-referral farming (fake accounts for referral credit) is **fraud**, explicitly
banned by their terms, and out of bounds — never test it by committing the act.
