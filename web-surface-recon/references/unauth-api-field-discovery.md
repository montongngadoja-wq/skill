# Unauth JSON API: route triage → field discovery → oracle testing

Worked example: `bonkapi.com` (shared backend of BONK AI, `bonkscooper.app`, `bonkswap.io`
via `NEXT_PUBLIC_BONK_API_URL`, `bonkrewards.com`/`bonk.live`), 2026-10-10. Second pass after
the image-proxy pass; result = the full 8-route map, three verdicts, zero new reportable bugs.

## 1. Route-existence triage — a 200 means nothing, a 405/401/500 means everything

On a Next.js/Vercel host with no docs, differencing status codes IS the route inventory:

| Response | Meaning |
|---|---|
| `200` + the SPA HTML on every path (incl. `/api/health`, `/api/admin`) | client-side routing / catch-all — **not** a route |
| `405` (+ `Allow:` via `OPTIONS`) | route EXISTS, wrong verb — the cheapest confirmation there is |
| `401` uniform on every path | global auth filter doing its job (stop probing) |
| `400 {"error":"Missing required fields"}` on `{}` | **handler ran** — now walk the field chain |
| `500` + 0 bytes | handler threw (bad/missing body, unhandled lib error) |
| `404` + framework HTML | absent |

```bash
curl -sS -D - -o /dev/null https://<host>/api/<name> | grep -iE '^(HTTP|allow|x-matched-path)'
curl -sS -X OPTIONS -D - -o /dev/null https://<host>/api/<name> | grep -iE '^(HTTP|allow|access-control)'
```
- `X-Matched-Path: /api/payment` (Vercel) on a 405/500 proves which handler served it.
- The `OPTIONS` **CORS** header is noise — it advertised
  `Access-Control-Allow-Methods: GET,OPTIONS,PATCH,DELETE,POST,PUT` on every route including
  GET-only `/api/verify`. Read the **`Allow:`** header instead (`OPTIONS, POST`).
- Close the set with a wordlist (130+ terms) plus spec probes: `/openapi.json`, `/swagger.json`,
  `/docs`, `/api-docs`, `/robots.txt`, `/.well-known/security.txt`,
  `/_next/static/chunks/<hash>.js.map` (all 404 here ⇒ no maps, no spec). Result: **8 routes**
  (`image-proxy`, `price`, `holders`, `claim`, `payment`, `quote`, `swap`, `verify`) — a closed
  set, which is itself the deliverable ("surface fully mapped, nothing else exists").

## 2. Required fields come from the ERROR CHAIN — and the generic message covers FORMAT too

```
{}                                              -> 400 {"error":"Missing required fields"}
{"wallet":"<valid base58>"}                     -> 200 {"tx":[]}      # claim needs ONLY wallet
{"address":…}/{"owner":…}/{"receipt":…}         -> 400                # bisect the key name
{"wallet":"not-an-address"}                     -> 500 {"error":"Failed to generate claim transaction"}
{"wallet":"0xc07c98…"}                          -> 500                # 20-byte EVM addr rejected
```
- Bisect one candidate key per call; the error changing = you found a required name.
- **The same generic message is reused for malformed VALUES.** `/api/payment` returned
  `Missing required fields` for a kitchen-sink body of 40 guessed keys *and* for a body with the
  8 client fields carrying junk strings. It only answered
  `200 {"swapVerified":false,"stakeVerified":false}` once every value was structurally valid
  (real base58 pubkey + real 87/88-char tx signature pulled from chain). So: send **format-valid**
  values before concluding a field name is not accepted.
- Type-confusion (`"amount":{}`) → `500` (0 bytes) = body parsing threw; a free validation
  fingerprint, not a finding.
- An **unhandled 500 for a malformed address** fingerprints the library and the boundary
  (`new PublicKey()` throwing ⇒ Solana/web3 stack, and the handler never validates input.

## 3. Test a `{verified:false}` oracle with REAL public data, not invented values

`POST /api/payment` is a verification oracle: client sends
`{fromWallet,toWallet,method,amount,bonkAmount,swapSignature,stakeSignature,duration}` and reads
back booleans. Recipe for proving it actually checks the chain (all read-only, no submission):

```python
# 1) real txs from a public program
rpc("getSignaturesForAddress", ["JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4", {"limit": 12}])
# 2) parse one: fee payer = signers[0]; token deltas from meta.pre/postTokenBalances
tx = rpc("getTransaction", [sig, {"maxSupportedTransactionVersion": 0, "encoding": "jsonParsed"}])
# 3) replay it as the "payment" with several fromWallet/toWallet combos
```
Result: a stranger's real Jupiter swap, replayed with the payer as `fromWallet` and with two
other `toWallet` values, still returned `{"swapVerified":false}` on every combo ⇒ the check is
real and there is **no replay bypass**. Verdict: **not a finding** — record it, move on.
(Only if your own input flips the boolean to `true` do you have something.)

## 4. Find which app owns the endpoint: grep the bundles for the base-URL env

`fetch("https://bonkapi.com/api/price?address=")` in one bundle told us the host; the *swap*
endpoint only made sense after grepping for the configurable base:
`let r="https://bonkapi.com/api"; …"quote"===e?`${r}/quote/${t.name}`:`${r}/swap`` next to
`API_URL={}.VITE_API_URL` (build env **not** inlined ⇒ `undefined` at runtime) and the
`NEXT_PUBLIC_BONK_API_URL` throw-guard. That is how a "random" host turns out to be the
backend of four front-ends — and it scopes the impact of any finding there.

## 5. Pitfalls (all three cost real time in this session)

- **A code-search hit is not the target's source.** `gh api search/code` / grep.app matched the
  distinctive string `Failed to generate claim transaction` inside `urukaiko/BonkAPI` — a **C#
  game mod** (`WsDamageDeltaMessage`, `ItemGrantTracker`) with nothing to do with the memecoin
  backend. Check `language` + tree before trusting a hit:
  `gh api repos/<o>/<r> --jq '{language,pushed_at}'` and
  `gh api repos/<o>/<r>/git/trees/HEAD?recursive=1 --jq '.tree[].path'`. Name collisions are
  common (`<brand>API`); a wrong "source repo" would have produced invented findings.
  Use `gh api search/code` (authenticated) as the primary code-search channel.
- **Keep helper names distinct from your local variables.** `pre, post = meta.get("preTokenBalances",…), meta.get("postTokenBalances",…)` shadowed the `post()` POST helper and the run died
  with `TypeError: 'list' object is not callable` *after* the expensive on-chain parse had already
  succeeded. Name helpers `post_payment`/`fetch_json`, or bind vars as `pre_tb`/`post_tb`.
- **Param injection into a proxied endpoint: "unchanged output" is the negative.** `POST /api/quote`
  answered `{"error":"No pool available"}` identically for `dex=jupiter`, `dex=http://169.254.169.254/…`,
  `dex=../../etc/passwd`, `dex=file:///etc/passwd` ⇒ the param is an identifier, never a URL — record
  "checked, not URL-derived", do not draft SSRF. Same for `GET /api/price?address=` (junk → `{"success":true}`).

## 6. Close an unauth tx-builder endpoint: build the eligible set, then DECODE (never submit)

Any claim/airdrop/vesting API has this shape: no auth, one address field, and a payload you must
not blindly trust. The only question that matters is **who has to sign the returned transaction**,
and the bytes answer it. Do all of this read-only.

1. **Build the eligible-wallet set from public chain data** — no app account needed:
   - `getSignaturesForAddress(<app stake pool / program id>, {"limit":100})` → `getTransaction` each
     → collect `accountKeys[].signer` **and** `meta.postTokenBalances[].owner`. The pool id came from
     the app bundle (`9AdEE8AA…`, owned by the staking program `STAKEkKzbdeK…`); 30 txs yielded 27
     candidate wallets, of which 2 were eligible.
   - Holding the token is NOT eligibility: the 16 largest BONK-holder wallets harvested from
     `postTokenBalances` all answered `{"tx":[]}`.
   - **RPC quirk:** `getTokenLargestAccounts` is the call the public RPC rate-limits first
     (`429 Too many requests for a specific RPC call`), while `getSignaturesForAddress` /
     `getTransaction` / `getAccountInfo` keep working. Enumerate holders via **mint-address
     signatures + `postTokenBalances`** instead of retrying the 429, and shell out to `curl` with a
     small retry per call rather than holding one long HTTP session (urllib was the first thing to
     get throttled).
2. **Read the endpoint's response as a 3-way eligibility oracle:**
   `200 {"tx":[]}` = no position · **`200 {"tx":["<base64>",…]}` = eligible**, one tx per receipt ·
   `500 {"error":"Failed to generate claim transaction"}` = eligible but the builder throws
   (deterministic 3/3 at ~1.0 s) — a **functional** bug hitting their own users, not a security one.
3. **Decode the base64 — `scripts/decode_solana_legacy_tx.py`** (compact-u16 sig count, header
   `numRequiredSignatures`, 32-byte account keys, then per-instruction program/accounts/data).
   Observed on the two eligible wallets: `1` signature slot, **all-zero signature bytes**,
   `required=1`, **fee payer == the wallet we queried**, one instruction on the staking program with
   discriminator `c2c250c2ead2d95a` ("claimBase" in the app's own IDL) and accounts
   `[owner, stakePool, StakeDepositReceipt, Tokenkeg…, rewardVault, owner_ATA]`.
4. **Verify the money direction on-chain — this is the theft-vs-no-theft step.** `getAccountInfo`
   (jsonParsed) on the non-wallet instruction accounts showed `rewardVault` = the pool's BONK token
   account (16.9 B BONK) and the last account = a BONK ATA **owned by the queried wallet**; the
   receipt account is 408 bytes owned by the staking program. Reward → the owner's own ATA, and only
   the owner can sign ⇒ an attacker can neither sign nor redirect, so **not a finding**. (The leaked
   receipt list is public chain data anyway.)
5. **Rule:** *no auth* + *returns something only the wallet owner can use* = by design. Never write
   "unauthenticated claim endpoint" from the missing auth header alone — the signature contract IS
   the control, and it is checkable without broadcasting anything. Corollary: an endpoint that
   returns a **fully signed / server-signed** tx for an arbitrary wallet is the version that scores.

## Verdict table recorded on this host (do not re-litigate without new evidence)

| Route | Auth | Verdict |
|---|---|---|
| `POST /api/claim` | none; only `wallet` | **RESOLVED — correct by design** (see §6). Eligible wallets get `{"tx":["<base64>",…]}`; decoding shows UNSIGNED txs, `required_signatures=1`, fee payer == the queried wallet, reward → that wallet's own ATA ⇒ nothing an attacker can use. Not a finding. |
| `POST /api/payment` | none | on-chain verification works (see §3). Not a finding; only a minor unhandled-500 on malformed input. |
| `POST /api/quote`, `POST /api/swap` | none | `No pool available` / `500` for every body — no URL derivation, no bypass. |
| `GET /api/verify` | **401** | correct posture — every header/query guess (`X-Api-Key`, `Bearer`, `?key=`, `?address=&signature=`) stayed 401. |
| `GET /api/price`, `/api/holders` | none | public data, params ignored. |

Also on this property: `bonkforpaws.com/api/payment` (unauth donation endpoint, The Giving Block
widget) leaks its field chain one error at a time — `State is required for non-anonymous
donations` → add `state` → `Zipcode is required…` → … Learn the chain; create nothing.
`ACAO: *` **plus** `Access-Control-Allow-Credentials: true` appears on every one of these routes
and is still not reportable — the browser refuses the credentialed read under `*`.
