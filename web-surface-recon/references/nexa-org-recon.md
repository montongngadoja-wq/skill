# nexa.org — hunt state (started 2026-09-29; PARKED for vendor discussion)

**Status 2026-09-29: user said "simpan dulu temuan nya saya lagi diskusi lagi sama
mereka" — Nexa findings are PARKED as a clean discussion report at
`C:\Users\User\sectools\laporan\TEMUAN_NEXA_2026-09-29_DISKUSI.md`. Do NOT
continue Nexa exploitation/testing unless the user explicitly resumes it; the
active target became phoenixecosystem.xyz (see
`references/nextjs-supabase-vercel-recon.md`).**

Resume-from-here map. All items below were verified live from
`C:\Users\User\sectools` unless noted. Clones live there: `_wnexa_src`,
`_otoplo_src`, `_libnexa_src`, `_faucet_src` (client only), `_explorer_src`
(checkout blocked — see below).

## Program context — BLOCKING

User lobbied Nexa informally ("saya sudah ngeloby sama mereka buat cariin bug") but has
NOT provided: contact email, written scope, or reward terms. Therefore
`sectools\program_context\nexa.txt` does NOT exist and `validate_finding.py` will exit 3.
Ask the user for the lobby details before validating or submitting anything. Criteria
per standing rules: paid + testable + email submission channel.

## Attack surface (verified live 2026-09-29)

| Host | Stack | State |
|---|---|---|
| nexa.org / www | Nuxt SSR + Cloudflare | CSP present but `unsafe-inline`; not yet audited |
| explorer.nexa.org | Express + `connect.sid` | FLAKY: `/` & `/search` consistently 520 (origin crash), `/robots.txt` 200 — their outage, not a claimable finding. Source: `gitlab.com/nexa/explorer`, default branch EMPTY, content on `dev`; Windows checkout ABORTS (`:` in `public/img/tokens/` filenames) — read via `git show <rev>:<path>` or clone in WSL. NOT yet audited |
| faucet.nexa.org | Ktor family (same lineage as w.nexa.org template) | MAINNET faucet, balance ~10,000,000 NEXA. `GET /api/faucet` leaks balance + tdpp QR + receive address. Claim path `POST /api/request-token` + hCaptcha — **server-side verified** (fake/missing token -> 403) = SOLID, do not re-test. Legacy tdpp `/tx` flow DEAD: `session.faucetTx` never set by `/api/faucet`, so every wallet response gets "tx hex decode error" (feature broken for all users; functional bug, low sev). `/api/config` leaks internal topology (Info) |
| testnet-faucet.nexa.org | same app, plain HTTP (no TLS) | `fundAddress` 10000, cooldown 60; NO `/api/request-token` (older code); `/tx` same dead-flow behavior |
| debug.nexa.org | NexaVM Debugger = Kotlin/WASM, VM runs CLIENT-side; Ktor 3.4.0 serves static only | All `/api/*` probes 404; HEAD `/` -> 404 vs GET -> 200 quirk; path traversal blocked (404/400). Origin: direct IP 5.104.84.153 |
| w.nexa.org | "Nexa Example" app (Apache front + Ktor backend) | DIRECT IP 5.104.84.153 (NOT behind Cloudflare — the only such nexa host). Unlisted from the main site; found via no-SNI default-vhost probe. FINDINGS below |
| forum.nexa.org | Discourse latest (2026.9) | Not promising |
| otoplo.com / wallet.otoplo.com | Vite/React landing + web wallet | SOLID — see verdicts |
| release.otoplo.com | open dir listing + signed manifests | Updater Ed25519-verified = SOLID |

DNS: everything above except `debug`/`w` (5.104.84.153) and `wallywallet.org`
(82.197.66.42) resolves to Cloudflare. `5.104.84.153` open ports: 22 (OpenSSH 9.6p1
Ubuntu), 80 (Ktor for Host `debug.nexa.org`, Apache for other Hosts), 443 (Apache;
no-SNI = the w.nexa.org app).

## Proven findings (w.nexa.org, live-tested 2026-09-29)

Source: `gitlab.com/nexa/w.nexa.org` HEAD 8d521b3 (2025-08-18). Controllers:
Faucet/Identity/Misc/ReverseQR/SignMessage/TDPP/Wallet. Routing wires only: `/`,
`/session`, `/_walletRequest`, `/_lp`, `/send-url`, `/static`, webjars — the other
controllers are dead code on this deployment.

1. **Session fixation** — the `appSess` cookie is unsigned; `sessionFromCookie` +
   `findCreateSession` register any client-supplied ID in the server's session map:
   `Cookie: appSess={"id":"FIXATED1234567"}` -> `GET /session` ->
   `{"sessionId":"FIXATED1234567","SERVER_FQDN":"w.nexa.org"}`.
2. **Unauthenticated wallet command channel** (round-trip PROVEN):
   `GET /_walletRequest?cookie=<valid>&req=HACKED_PING_TEST123` -> `{"result":"ok"}`;
   then `GET /_lp?cookie=<valid>` -> hangs 5 s -> returns `HACKED_PING_TEST123`.
   Push to a nonexistent session -> 404 "unknown session". The dev's own comment in
   Routing.kt: "It wouldn't normally be a great idea to just forward anything from the
   client to the wallet...".
   Impact LIMITED: the modern pairing flow (request-token + captcha) never sends wallets
   to these endpoints, so few/no live wallets poll `/_lp`; severity Low-Medium pending a
   wallet-side consumer (Wally source is PRIVATE — not in gitlab nexa/BU groups).
3. `POST /send-url` returns 500 on ~20 KB URL (error path; minor DoS).
4. Stack traces returned verbatim on exceptions (`e.stackTraceToString()` in
   Routing.kt `handleException`) — info disclosure, minor.
5. No rate limiting anywhere on w.nexa.org.

## Ruled SOLID — do NOT re-audit

- Otoplo desktop updater (electron/updater.ts): Ed25519-signed manifest (hardcoded
  pubkey) + SHA-256 per file + HTTPS + version pin. No path.
- Otoplo seed storage: `seed.utils.ts` encrypts mnemonic AES-256-CBC, PBKDF2-SHA512
  100k, random salt, before `storage.provider.ts` persists it. The
  `saveEncryptedSeed`/`getEncryptedSeed` naming is misleading but the data IS
  encrypted at rest. (CBC-no-MAC noted; not a bounty-grade finding.)
- Otoplo React app: no `dangerouslySetInnerHTML`/innerHTML sinks; no deep-link handlers.
- WCP dapp channel (wallet-comms-sdk 0.9.1, npm, from gitlab OneThirtySeven/wcp):
  AES-GCM E2E with 16-byte random secret shared only via the pairing URI
  `wl:1@<relay>?session=<id>&secret=<hex>`; relay never sees the secret; decrypt
  failures silently dropped. Unauthenticated `wl_joinSession`/`wl_revokeSession` are at
  most squat/DoS (sessionId knowledge ~= secret knowledge).
- Faucet hCaptcha: enforced server-side on `/api/request-token` (403 on fake/missing).

## Manual Nexa tx construction (for faucet/wallet PoCs without a wallet)

- Wire format (NexaTransaction): `version(1B) | inputs(compact count + items) |
  outputs(compact count + items) | locktime(uint32 LE)`.
- Output item: `type(1B: 01=TEMPLATE, 00=SATOSCRIPT) | amount(uint64 LE) |
  script(compact len + bytes)`.
- P2PKT fill script (what a wallet substitutes for `TMPL_SCRIPT`):
  `C0 C1 PUSH20 <hash160>` = `00 01 14 <20B>` (23 bytes).
  `hash160 = ripemd160(sha256([0x21 || pubkey33]))`.
- Template tx decodes cleanly, e.g. `0000010161f90100000000000200f200000000`
  = ver 0, 0 inputs, 1 output {type 01, amount 129249, script [C0, TMPL_SCRIPT=0xf2]},
  locktime 0. Faucet payout = `1*KEX + rand(0,10*KEX)` where KEX=100000 sats.
- Host crypto: Python 3.14 has hashlib ripemd160 builtin; `cryptography` and
  pycryptodome installed; `pip install libnexa` has NO wheel for 3.14.
- PoC discipline already proven safe: submitting a hand-built filled tx to
  `/tx?cookie=<fresh>&tx=<hex>` fails with "tx hex decode error" (faucetTx null) on
  BOTH mainnet and testnet — zero funds move. Keep it that way.

## Open leads / next steps

1. Ask user for lobby details (contact email, scope, paid?) -> write
   `program_context\nexa.txt` -> only then validate/submit the w.nexa.org findings.
2. Audit `nexa/explorer` source (dev branch) via WSL clone or `git show`; live instance
   is flaky-520 — retry periodically.
3. `nexa/nexawebtemplate` (2026-05-15) — possibly newer than the deployed w.nexa.org
   code; diff for fixes before writing the report (finding may be already-patched
   upstream = report against deployed version, note the diff).
4. Wally wallet source is private -> wallet-side impact of the `/_walletRequest` push
   stays unproven; scope the report to what is proven.
5. nexa/bu-website, nexa/nexa-org-cms — main-site source, unaudited.
