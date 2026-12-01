# Program & contact discovery — find the OFFICIAL bounty program and the channel to send to

Use this BEFORE any active probing on a big brand / exchange / lobby target. The site tells you
nothing (SPA catch-all 404s, no `security.txt`); the vendor's help center tells you everything:
in-scope assets, reward tiers, the **exclusive** submission channel, its reporting deadline, the
verbatim testing rules, and the full OOS list. That output is exactly what `program_context/<slug>.txt`
needs, and it decides whether a bug is even reportable.

## Step 1 — static site pass (cheap, expect nothing)

```bash
curl -sI https://TARGET/robots.txt          # "Allow: /" tells you nothing about scope
curl -s  https://TARGET/sitemap.xml         # may be a sitemapindex -> fetch the child
curl -s  https://TARGET/.well-known/security.txt
```

Pitfall: on a Next.js/SPA front, **every** path can answer `200` with the app shell — including
`/.well-known/security.txt`. Identical HTML body for unknown paths = client routing / catch-all, NOT a
real file. A real 404 page ("Sorry, the page you visit is not available now") for `/security`,
`/bug-bounty`, `/contact-us` means those routes do not exist. Record "no published security contact"
only after this pass — not as a finding, just as a fact.

## Step 2 — the help center is the program document

Most exchanges run Zendesk (or a same-shaped help center). It has a **public, unauthenticated JSON API**:

```
GET https://<brand>support.zendesk.com/api/v2/help_center/articles/search.json?query=<q>&per_page=50
GET https://<brand>support.zendesk.com/api/v2/help_center/<locale>/articles/<id>.json   # article.body = HTML
GET https://<brand>support.zendesk.com/api/v2/help_center/<locale>/sections.json
```

Triage queries that hit: `bug bounty`, `vulnerability`, `bounty`, `white hat`, `report a bug`,
`security report`, `responsible disclosure`, plus the local-language forms (CJK: `漏洞`, `賞金`, `漏洞赏金`).

Pitfalls that cost real time (all hit on XT.COM, 2026-09-29):

- **The search index is locale-scoped and silently misses articles.** `query=bounty` returned 1 hit
  (an unrelated zh-cn article) and `query=vulnerability` returned 0 — while the program article
  existed in BOTH en-us and zh-cn. Cross-check with a web search (`site:<helpcenter-host> bug bounty`,
  `"<brand>" bug bounty program reward`) and then **fetch by ID directly**; the ID is stable across
  locales (`24405279516953` / `17882128272409` in en-us and zh-cn alike).
- **Non-ASCII query strings must be percent-encoded.** `url?query=漏洞` raises
  `'ascii' codec can't encode characters in position 51-52` in `urllib`. Use `urllib.parse.quote()`.
- **Fetch both locales and diff.** The zh-cn twin often carries program text the en-us copy drops
  (the zh-cn XT article had the complete OOS enumeration; the en-us one was abbreviated).
- **A program article can be an expired EVENT while the standing program lives elsewhere.** XT had a
  2023 Android-only event (16:00 Oct 25 → Nov 9 2023, Google-Form submission, $5–$2,000) *and* a
  standing program. Decide by `created_at`/`updated_at` plus whether the linked channel is live.
- **Handle the JSON shape, not your helper.** The API may hand back `str` or `bytes` depending on your
  fetch wrapper; a blind second `.decode()` raises `'str' object has no attribute 'decode'`. Normalize once.

## Step 3 — verify the channel is live and actually pays

Fetch the named platform program page and read its public stats. Live counters = proof the program is
not a dead announcement. On `https://hackenproof.com/xt/xt` the SSR HTML carried
`280020 Submissions 184 Total rewards $18,400` and `<meta description="...get paid up to $4,000">` —
enough to state "live, paid" with a number instead of a guess. Nuxt/Vite program pages often render the
scope table client-side; grep the SSR HTML for the asset strings (`doc.xt.com`, `com.app.xt`) and the
reward tiers rather than trying to parse the table.

## Step 4 — write `program_context/<slug>.txt` immediately

Extract and quote verbatim: in-scope targets (host + type), reward tiers per severity, the submission
channel sentence, the reporting deadline, the rules (own-account-only, no scanners, no DoS, no public
disclosure), and the OOS enumeration. The validation pipeline gates on this file (missing ⇒ exit 3), and
the verbatim OOS list is what stops you writing an unreportable report later.

## Step 5 — contact channel when there is no `security@`

Two triggers for this: the program demands email, or you must send a lobby opener.
Mine the **production bundle**, not just the pages:

- `mailto:` literals, `[a-z0-9._%+-]+@<brand>\.com`, `t.me/<channel>`, `x.com/<handle>` across
  `app.js`, `pages.js`, `index-*.js`, `wb_index-*.js`.
- The app's own contact/verification component is a strong oracle: a default seeded value such as
  `useState("support@useexchange.com")` names the official support address.
- Privacy policy / ToS "Contact" sections name the legal recipients (`privacy@`, `legal@`).
- A `/api/support/channels?type=email&entry=...` style verification endpoint looks like a channel
  oracle but is usually an empty DB — 17 variants all answering `verified:false` is a dead end, stop
  hammering it.

Then **validate the mailbox is real** and stop there: MX lookup is the cheap proof
(`aspmx.l.google.com` + `alt1..4` + SPF `include:_spf.google.com` ⇒ Google Workspace ⇒ live mailbox).
Do NOT try to enumerate recipients with SMTP probes. WHOIS/RDAP is a dead end on privacy-protected
registrars (TurnCommerce/NameBright redacted the registrant on useexchange.com) — one RDAP call to
confirm redaction, then move on.

## Step 6 — scope gate: CT subdomains are NOT automatically in scope

A CT sweep of a big brand returns hosts the program's in-scope table never mentions
(`webtest`, `api-faucets`, `savingapi`, `activityapi`, `marketingservice`, `dex`, `pool`, `labs`,
`thanos-common-static`, …). Strict reading of a target table that lists only `www.<brand>` + `doc.<brand>`
+ mobile apps puts those hosts OOS. Fingerprint them passively, list them as leads, and **do not run
authenticated probes** until the vendor or user confirms.

Also surface channel conflicts instead of guessing: if the official rules say
*"reported via <platform> within 24 hours of discovery, exclusively through this channel"* while the
user's standing policy is email-only submissions, that is a blocking question for the user — not
something to resolve unilaterally.

## Step 7 — the platform program page is the AUTHORITATIVE scope table (parse it, don't skim it)

A help-center article gives you the narrative; the platform program page gives you the asset list, and
the two disagree — always trust the platform page. Poloniex (2026-09-29) is the worked case: the support
article named only HackerOne, while `hackenproof.com/programs/poloniex-web-and-api` listed **4 web + 7
API hosts**, every one of them additional to what the site hints at.

Parse the SSR HTML with a tag-strip + slice (no headless browser needed):

```python
plain = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body)))
i = plain.find("In scope")
print(plain[i:i+900])          # "… In scope Target Type Severity https://poloniex.com/ … api.poloniex.com …"
hosts = sorted(set(re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:<brand>\.com|<brand>-static\.com)", plain)))
```

The same pass yields the live-payout stats (`175 Submissions`, `total rewards $6,950`) and the banner
budget (`get paid up to $5,000`) — numbers, not adjectives, for "this program pays". Two shape notes:
the Duplicate/"Copy Copied" button text interleaves with the asset names, and the asset rows repeat
(once per layout), so dedupe on the host regex rather than counting table cells. CDN hosts appear in
scope too (`tms.`, `wgc.`, `v3.<brand>-static.com`) — those are the frontend asset hosts, worth mining
for endpoints since they are explicitly authorized.

## Step 8 — when the help-center host now serves the APP, go to the archive

`support.<brand>.com` is frequently re-pointed at the product app, and then the Zendesk JSON API is gone
(Poloniex: `…/api/v2/help_center/en-us/articles/<id>.json` → **503**, while the article URL 200s with the
app shell — you can tell because the body exposes `window.__WEB__.webCore`, a `router-adapter` map, and
the static host, and contains no article text). Do not conclude "no policy exists". Recovery:

```bash
curl -s "http://web.archive.org/cdx/search/cdx?url=support.<brand>.com/hc/en-us/articles/<id>*&output=json&limit=20&filter=statuscode:200"
# take the LAST snapshot row -> timestamp(1), original(2)
curl -s "http://web.archive.org/web/<ts>id_/<original>"
```

**Pitfall that wastes a pass: the `id_` raw snapshot is served gzipped.** Decode it before regexing —
`if data[:2] == b"\x1f\x8b": data = gzip.decompress(data)` — otherwise you print binary garbage and
conclude the snapshot is corrupt. With the body decoded, the archived article text is the authoritative
policy (Poloniex's archived text: *"Please report potential security vulnerabilities to us via our
HackerOne bug bounty program located at https://hackerone.com/poloniex"* — no email, ever).

## Step 9 — prove "there is no email channel" with four cheap checks

When the user's policy is email-only (no platforms) and the program insists on a platform, you owe them a
defensible answer, not a shrug. Four calls, all passive:

1. `/.well-known/security.txt` → 404 / SPA shell (also try `/security.txt`, `/en/security.txt`).
2. Branded 404s for `/security`, `/bug-bounty`, `/contact-us` ⇒ those routes do not exist.
3. NXDOMAIN sweep for the obvious mailboxes-as-subdomains:
   `GET https://dns.google/resolve?name=security|bugbounty|bug-bounty|sec|hackerone|vdp.<brand>&type=A`
   — all empty/NXDOMAIN (Poloniex: 6/6) rules out a hidden reporting portal.
4. MX + SPF: Google Workspace MX (`aspmx.l.google.com` + `alt1..4`) with `-all` and
   `include:mail.zendesk.com` proves mail infrastructure exists — i.e. **the address is unpublished, not
   absent**. Say exactly that, and route the decision back to the user (their lobby contact may be the
   only real channel). Never SMTP-probe for the mailbox.

## Step 10 — a chunk-loader bundle with zero API literals is not "no surface"

Modern exchange frontends ship `entry/index-<hash>.js` (~120 KB loader) + `vendor-<hash>.js` (~1.5 MB) +
hundreds of named chunks (`auth-`, `wallet-`, `fee-`, `card-data-`, `broker-`, `fiat-`, …). Grepping the
loader and vendor for `https://`, `wss://` or `/api/` can legitimately return **0 hits** — the base URL
is resolved at runtime (injected config / `window` global). Do not write "no endpoints found". Enumerate
the chunk names out of the loader, fetch the named ones (grep `[a-zA-Z0-9_\-]+-[0-9a-f]{8}\.js`), and
mine the landed chunk with a request-helper template-literal regex. Report the chunk inventory as the
frontend surface map even when the literals are absent.
