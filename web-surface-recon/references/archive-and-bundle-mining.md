# Archive & bundle mining — the passive-history pass

Zero traffic to the target, no account needed, and it routinely reframes the surface that
CT + DNS + sitemap showed as "small". Run this BEFORE concluding a target has no surface,
and again before writing off a bug class.

## 1. Wayback CDX — routes, session URLs, archived API responses

```bash
# every archived URL for a host (and hosts under it)
curl -s "http://web.archive.org/cdx/search/cdx?url=<host>*&fl=original,timestamp,statuscode&collapse=urlkey&limit=500"

# domain-wide: every subdomain ever archived (catches hosts CT dropped)
curl -s "http://web.archive.org/cdx/search/cdx?url=<domain>&matchType=domain&fl=original,timestamp,statuscode&collapse=urlkey&limit=1000"
```

Parse for three things:

1. **Parameterized routes** the sitemap never lists (`?do=process&provider=Member&searchuser=…`,
   `?goto=newpost`, `/thread/post/<id>?page=N`).
2. **Archived status codes** — they reveal auth enforcement as it was:
   `/api/authorize` → 401, `/api/error` → 401, `/api/log` → 401 = gateway auth working.
   One endpoint archived as `200 {"status":"success"}` says the route *can* answer 200.
   Compare with today's response before drawing a conclusion.
3. **Session / capability URL shapes.** Real case (SquareX, 2026-09): 67 unique archived
   URLs of the form
   `/display/?type=browser&session=au12.sqrxlabs.com/db-<uuid>&country=AU1` and
   `…/dfv-<uuid>…`. Live DNS had shown 11 hosts and **no wildcard**, so nothing else
   exposed this. It revealed: sessions are per-region hosts under a *second, in-scope*
   domain (`sqrxlabs.com`); `db-` = disposable browser, `dfv-` = file viewer; the uuid is
   the capability. Combined with the display bundle (`wss://<session>-sc/ws`,
   `zip_password` + `passcode`) that is the whole multitenancy story — from the archive,
   without touching the target.

Read an archived body (Wayback may store it gzipped even though you sent no
`Accept-Encoding`; `id_` = raw original, no Wayback rewriting — best for archived JSON/JS):

```bash
curl -s "http://web.archive.org/web/<timestamp>id_/<original-url>" -o body.gz
python -c "import gzip;d=open('body.gz','rb').read();print((gzip.decompress(d) if d[:2]==b'\x1f\x8b' else d).decode('utf-8','replace')[:2000])"
```

## 2. Diff the API map across versions

Fetch the current SPA shell + bundles and the archived equivalents; mine both with the same
regex. Endpoints that vanished still describe design intent, and an unchanged grep result
across a year of bundles is a strong refutation (e.g. it killed the "verify_url used to
fetch the URL, so it is SSRF" hypothesis).

## 3. Sitemap inventory (fast, but shallow)

`/sitemap-index.xml` → child sitemaps → flatten to unique paths. Good public inventory;
usually contains **zero** query-param URLs. The parameterized routes come from page
HTML/JS instead: grep `href="…?…"`, `<form action=`, `<input name=`, and the `script src`
bundles (then grep those bundles for `"/api/…"`, `path:"…"`, `axios.post(`, `fetch(`).

## 4. Retired-feature grep — do this FIRST on any SaaS target

```bash
grep -aoiE ".{80}(discontinued|no longer (available|supported)|enterprise|contact sales|contact us at support@).{80}" <current bundle.js>
```

A vendor can retire the exact in-scope class you came for. SquareX's live display bundle:
*"SquareX has discontinued the free version of disposable browser and disposable file
viewer. For enterprise/business use, please contact us at support@sqrx.com"* — the whole
container-breakout / multitenancy class was enterprise-only, later confirmed by
`sessions: []` in the authenticated authorize response. Finding this in minute five beats
building an account and hunting for a class that is administratively unreachable.

## 5. Detect a captcha gate before building an account

Signup endpoints live in the signup chunk (`create-account-production.js` etc.). One probe
answers whether scripted signup is possible at all:

```bash
curl -s -X POST https://<host>/email-verification/send-code \
  -H 'Content-Type: application/json' -H 'Referer: https://<host>/create-account' \
  -d '{"email":"<your mailbox>","password":"..."}'
# → {"code_sent":false,...,"errors":{"main":"reCAPTCHA validation failed, please try again!."}}
```

Gate enforced → **hand the signup to the user** (they solve it in a browser, then you get
credentials or a session cookie via their `.secrets` file). Never try to obtain or replay a
captcha token. Posting `/create-account` with a JSON body anyway is safe and informative:
it creates nothing and returns field-level validation
(`password_confirm`, `agreement`, `email`, `tradingfrom`, `email_verification_failed`).

## 6. Stand up a verified test account via Firebase REST (no inbox click)

If the bundle carries an `AIza…` key with `projectId` / `authDomain`, auth is Firebase and
the whole flow is scriptable:

```bash
# 1) self-owned disposable mailbox (mail.tm)
curl -s https://api.mail.tm/domains                       # pick a domain
curl -s -X POST https://api.mail.tm/accounts -H 'Content-Type: application/json' \
     -d '{"address":"<local>@<domain>","password":"<generated>"}'
curl -s -X POST https://api.mail.tm/token    -H 'Content-Type: application/json' \
     -d '{"address":"<the address the API RETURNED>","password":"<generated>"}'
#    PITFALL: mail.tm strips dots from the local part (and normalizes case). Sign in with
#    the returned address, never the one you sent — a mismatch gives a bare 401.

# 2) create the Firebase user
POST https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=<API key>
     {"email":"…","password":"…","returnSecureToken":true}      # 200 → idToken, localId

# 3) trigger the verification mail
POST https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=<API key>
     {"requestType":"VERIFY_EMAIL","idToken":"<idToken>"}

# 4) read the mailbox (bearer = mail.tm token) → GET /messages → extract oobCode from the link,
#    then apply it — exactly what the app's own /__/auth/action handler does:
POST https://identitytoolkit.googleapis.com/v1/accounts:update?key=<API key> {"oobCode":"<code>"}
     # 200 SetAccountInfoResponse = email verified, no browser click needed

# 5) fresh token + confirm
POST …/accounts:signInWithPassword?key=<API key>   → new idToken
POST …/accounts:lookup?key=<API key> {"idToken":…} → {"emailVerified": true}
```

Then read **the target's own bundle** to learn how its API authenticates — do not guess:
`credentials:"include"` = cookie session, `Authorization:"Bearer "` = header, or a `token`
field in the JSON body. SquareX accepted `POST /api/authorize
{"token":<idToken>,"platform":"webapp","language":"en-US","uid":…}` with **no cookie and no
header at all** — the body token alone authenticated it.

**Hygiene (non-negotiable):** the script generates the password and writes it to
`C:\Users\User\sectools\.secrets\<target>.txt` itself, so the value never appears in a tool
argument, chat message, or log. Print status codes and token **lengths** only. Read
`C:\Users\User\sectools\.secrets\<target>.txt` in the script; never echo it.

## 7. Record the authenticated negatives with their raw evidence

- Unverified account → `401 {"reason":"Unverified Email"}` = the gate works.
- Verified → `200 {"status":"success","sessions":[],"dmail":"…","regions":[…]}`.
- A body `uid` the server ignores (identical response with it absent / changed) = identity
  comes from the token → **not** an IDOR. Say so explicitly.
- `GET /api/org_details/get` → 404 unauth (route masked) while `POST` returned the
  backend's raw object-store XML error (`<Code>InvalidArgument</Code> … "POST object
  expects Content-Type multipart/form-data"`) — proof of a proxy-to-S3 layer, but with no
  client-supplied id to tamper with, so nothing to report.

Program names above are case studies, not the target list.
