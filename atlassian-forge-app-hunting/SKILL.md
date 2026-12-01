---
name: atlassian-forge-app-hunting
description: "Use when hunting a vendor app on Atlassian Marketplace."
---

# Atlassian Forge / Marketplace App Hunting

Use when a bounty program scopes a third-party Atlassian app ("test our Confluence/Jira Cloud app", marketplace vendor programs, Atlassian's own bug bounty for app vendors). The whole attack surface lives inside the Forge runtime, so the work is: identify the app class from Marketplace metadata, stand up a legal test site, then attack authz/gating/injection from inside.

## 0. Read the rules before touching anything

- Almost every such program allows **one namespace only** (e.g. a site named `bugbounty-test-<username>`) and forbids scanners, load tests, and any access to other tenants' data. Using a personal site or a customer's cloud defeats the report.
- The **Atlassian platform itself (Forge runtime, Confluence/Jira Cloud) is out of scope** — platform bugs go to Atlassian's own program, not the vendor's.
- The vendor's marketing/docs site is usually out of scope as a target; reading it is fine, testing it is not.
- Excluded classes are typically boilerplate: P5/informational, clickjacking, username enumeration, missing security headers, known CVEs in outdated libraries. Do not spend a round producing one.
- A brief that explicitly lists **"edition/license handling"** as in-scope is telling you a licence-gate bypass is a wanted report. Plan for it (step 3).
- **Scope is per asset, and assets get REMOVED.** A vendor's Server/DC build is a separate marketplace listing with its own scope row: it can sit in the same vendor's docs, blog and marketplace family while being out of scope, and hunting it wastes a whole lane. Before committing to any listing, diff the dated scope-change history (a public mirror such as `bbscope.com/program/<platform>/<path-encoded-slug>` reproduces Bugcrowd's change log: added/removed, asset URL, timestamp). A removal row is authoritative even when the vendor still advertises the product.
- **Multi-app programs expand in batches.** Vendors add apps to the scope table in groups (a whole product line at one timestamp), which means the newly added ones have the least hunter coverage. Sort the scope table by the change log, not by the vendor's product page.

## 1. Pre-install recon — Marketplace REST, no account needed

```bash
python scripts/mp_recon.py pulse xpress syncup spotlight
```

Per app key it reads `https://marketplace.atlassian.com/rest/2/addons/<key>` and `/versions?limit=1` and prints hosting, `connect`, scopes, payment model and free-tier pricing.

**A program gives you listing URLs (`/apps/<numericId>/<slug>`), not keys — derive the key first.** Fetch the listing HTML with a plain urllib/browser UA and regex the vendor's package namespace out of it (`com\.<vendor>[\w.\-]*`); one listing commonly carries several keys (cloud app, server build, data-centre variant). Disambiguate by pulling `/versions?limit=1` for each and keeping the one whose newest version has a `cloud` object with `connect:false`. Full command chain, including the artifact download and the offline bytecode pass: `references/marketplace-app-recon.md`.

**The vendor's Server/DC build is a code mirror for the Cloud app.** When the same product ships a downloadable jar, its `com/<vendor>/.../common/` package contains the logic both builds share: resolver/op names, payload key names, and the user-controlled parameters worth injecting (JQL fragments, formula strings, saved-object ids). Read it to build correct resolver payloads instead of guessing keys (step 4.5) — but it is a different asset, so confirm it is still in scope and never submit against it.

What each field decides:

- `deployment.cloud` / `server` + `connect` — Forge apps are cloud-only with `connect:false`. There is **no descriptor and no jar to pull offline**; static analysis from outside is a dead end, the bug has to be found in a live install.
- `cloud.appScopes[].key` — the app's declared permissions, i.e. the surface map (see step 2). This is the highest-value pre-install signal.
- `paymentModel` + `/pricing/cloud/live` — free up to N users, `$0/month` plans, 30-day trials. Costs nothing to test even on a zero budget.
- `cloudComplianceBoundaries` / `text` (release notes, ADF dict — flatten `type:"text"` nodes) — how recently the app shipped and what changed. A fresh release is fresh surface.
- Installed version can differ from the REST version (marketplace caches); trust the app's own detail page inside the site.

## 2. Scope → bug class

- `read:jira-work` / `read:jql:jira` (often with `write:jira-work`) — the app reads all issues server-side. If a resolver calls `asApp()` and never checks that the *invoking* `context.accountId` can see that project, a user without project access reads it anyway. **Top bug class; the first thing to test.**
  - Cheap oracle for `asUser` vs `asApp`: as B, ask the app to query a project B cannot see (prompt it in plain language, then read the generated JQL/response). A Jira validation error naming the value — *"The value '<KEY>' does not exist for the field 'project'"* — means the query executed **as B** and the path is permission-aware; record it as a negative and move on. A chart, count, or issue list instead of that error means the resolver ran as the app: that is the leak, and it needs a screenshot plus B's `project/search` baseline in the same report.
- `write:page` / `write:comment` / `write:label` — app writes into Confluence content. Look for stored XSS in banners, bylines, labels, generated comments, and template rendering.
- `read:confluence-content.all` + `write:confluence-file` plus an export/sync feature — export of pages or attachments the caller cannot see, plus template/HTML injection in the export pipeline (PDF/HTML/Markdown generation).
- `storage:app` — Forge key-value storage shared by the installation. Any saved object (chart, report, policy, saved query) whose key is not namespaced per user/account is a plain IDOR: user A opens user B's saved object by id. Test all three scopes a gallery UI exposes: **private** object invisible to B, **shared** object (does B see it at all?), and a **template/parameterised** object where B types the forbidden project key explicitly — filters applied to "all projects" often do not apply to a value the user supplied.
  - A shared object is also a confused-deputy candidate: if the chart is recomputed at render time **as its creator**, B sees data from a project B cannot open. A viewer-scoped recompute answers with an honest "no access" note; capture which one you got, either way it is report-grade evidence.
- AI features on top of any of the above — the reportable bug is the data flow (does prompt/context include content the user cannot read, does it leave the platform), not the prompt wording.

## 3. Build the test site and install — free, no card

See `hermes-browser-config` for the browser mechanics (visible Edge profile, CDP eval, human-in-the-loop for captcha/password), and `references/cdp-ui-driving.md` for driving the app's own UI afterwards (React value setting, in-viewport clicking, wizard stages, reviving a dead tab). The Atlassian-specific flow:

1. Sign up a site with a **free** plan (10 users, no credit card). Add the second product later from `admin.atlassian.com` → Products; one site can host Jira and Confluence both.
2. Install from the Marketplace product page: `https://marketplace.atlassian.com/apps/<appId>` → **Try it free**. The drawer first demands marketplace SSO — if it says *"Log in to see which sites you can install this app"*, sign in at the marketplace nav and retry; SSO then carries through automatically.
3. In the "Select an edition and site" drawer pick **Standard**, not Advanced, unless the program is about a paid feature — installing the trial unlocks the exact gate you meant to test. Drawer test ids: `two-click-plan-selector-radio-standard`, `two-click-app-install-mpac-focused-task-footer-next-button`, then the `Start free trial` button. It redirects to `<site>/wiki|jira/marketplace/discover/app/<key>` and installs asynchronously.
4. Verify installs on the admin hub, not in-product: `https://admin.atlassian.com/s/<cloudId>/user-connected-apps/tab/installed` lists every app with its **edition** and installer (the notification bell is a weaker fallback). Get `<cloudId>` from `/_edge/tenant_info`. The older guesses `/o/<org>/apps`, `/o/<org>/s/<cloudId>/apps/manage` and `/plugins/servlet/upm` are dead ends — UPM now only says *"App management has moved to Administration"* and its "Take me there" link often no-ops; Confluence still lists installs at `/wiki/marketplace/manage`, Jira's equivalent 404s. `marketplace.atlassian.com/manage/apps` throws a **one-time-passcode wall** — never route enumeration through it.

## 4. Static recon of the live install — read the shipped bundle first

An installed Forge app is not a black box: every module is served as a public CDN frame, so its frontend and its gates are readable before you fight the UI. Full recipe (snippets + grep table): `references/live-install-static-recon.md`.

1. Pull the frame URLs off the rendered page (`[...document.querySelectorAll('iframe')].map(f=>f.src)`) — the first `*.cdn.prod.atlassian-dev.net` entry, path shape `/<appId>/<envId>/<resourceId>/<module>/`. Decode the `_ctx_…` blob in that URL (base64url → raw deflate) for `hostname`, `egress[]`, `installationConfig`.
2. Fetch the frame HTML with plain urllib (no cookies), take its `./main.js`, download it, grep `license`, `edition`, `entitlement`, `storage`, `accountId`, `invoke(`, third-party hosts.
3. A gate that only exists in JS (e.g. `license.active === false` → "License Required" view) is a hypothesis, not a finding. The reportable bug is the resolver still answering an unentitled/unprivileged caller — prove it by invoking as B.
4. Identify the render model before scripting the UI: UI Kit 2 apps mount **inside the parent document** (look for `#forge-ui-height-observer-wrapper`; `elementFromPoint` returns the app's own buttons), Custom UI mounts in a cross-origin iframe that can be an empty bridge stub. Attaching to the OOPIF of a UI Kit 2 app yields an empty `body` and every click misses.
5. Inventory the resolvers from **two** greps, not one: `invoke("<name>"` finds only the calls the UI imports by name, while the app's own API wrapper (`u_=e=>y("saveSettings",e)`, `d_=e=>y("getPageVitals",e)`) lists the rest — one wrapper block yielded 19 resolvers where the plain grep showed 11. Then read each resolver's **call site** in the bundle for its exact payload keys (`startRenderExport({pageIds, withChildrenIds, settings, spaceId, entry, …})`); guessing keys wastes a round on `Unknown request`.
6. Baseline the platform boundary before you touch the app: as B, `GET /rest/api/3/project/search` → `total=1` (only B's own project) and `GET /rest/api/3/myself` → 200. With that on record, any app data B later sees is attributable to the vendor app — the only thing a vendor program pays for, since the platform itself is out of scope.

## 5. Two accounts, one browser each

Cross-user/cross-tenant claims are unprovable with a single admin. Before testing:

0. **Confirm the plan can isolate permissions at all.** A Confluence **Free** site refuses every permission-write API — `POST /wiki/rest/api/space/<KEY>/permission` → 403 *"…they are using the Free Edition"*, page restrictions → 403 *"Not enough permissions to alter ContentRestrictions"* — so every licensed user can view **and edit** every page. On such a site no cross-user content finding is provable: baseline it once (as B, `PUT /wiki/rest/api/content/<id>` → 200 means edits are normal, not a bug) and pick a product/plan where a restricted space can exist. The cheapest closing check is A's **personal space** — the most private default on the platform: as B, `GET /wiki/rest/api/content/<page A created there>` and `GET /wiki/rest/api/space/~<accountId-hash>`; 200 on both means the site has zero content isolation, so close the Confluence authz class outright instead of hunting for a fixture. Jira project permission schemes *do* work on the same Free site, so a Jira-scoped app can still be tested.

1. Invite a second address from the admin hub; the user sets that account's password themselves (never type it).
2. Leave the second account **out of** the spaces/projects that hold the test data.
3. Log account B into its own isolated browser profile (separate `--user-data-dir`, separate port) so both sessions stay live at once.
4. Matrix: A-admin sees everything; B-without-access must see nothing. Every leak must be demonstrated from B. Recipe for capturing one session's resolver call and replaying it from the other: `references/resolver-replay.md`.

## 6. Reporting notes

- Evidence is the request/response of the resolver call (Forge bridge invocations appear as `POST /gateway/api/<app>/...` from the app frame) plus what B saw on screen.
- Severity follows data reachability: cross-project issue content or cross-user saved objects = P2/P3; a client-side licence gate = usually P3/P4. Do not inflate a gating bypass to critical.
- State the exact release and edition you tested — vendors fix per version.

## Pitfalls

- **Installing the Advanced trial to "see the features" destroys the licence-bypass test.** Install Standard, then try to reach Advanced-only UI/API.
- **`asApp()` is not a bug by itself** — it is the normal way Forge apps read data. The bug is the missing per-caller authorization check in front of it; show that B, who has no access, gets the data.
- **Do not touch another tenant's content** to prove a point; own sites, own data, own accounts only.
- Marketplace "installs: 7, no reviews" vendors have thin QA — check the newest release notes first, the freshly shipped feature is where the authz check is missing.
- A Jira-only site 404s on `/jira/apps/explore`, `/jira/marketplace/manage`, and `admin.atlassian.com/o/<org>/apps` — probing guessed admin URLs burns rounds. Go straight to the Marketplace product page install flow.
- **When an in-page `fetch` hangs, probe by navigation instead**: set `location.href=<rest url>`, wait, read `document.body.innerText`. Same-origin is not the same product — `/wiki/rest/*` called from a Jira page context returns the Jira dead-link page, so each product's REST must be called from its own path. `/rest/api/3/search` is removed; use `/rest/api/3/search/jql`.
- **Confirm typed input landed inside React, not just on the DOM.** A field that still reads `value.length == 0` after `Input.insertText` / `dispatchKeyEvent` / `execCommand` is a React-controlled field ignoring an untracked change, not a hopeless one — clear `_valueTracker`, set through the prototype setter, dispatch `input`+`change`, then re-query (the old node reads 0 after re-render). Recipe: `references/cdp-ui-driving.md`.
- **A coordinate click below `window.innerHeight` is accepted and silently dropped.** Scroll the target into view, then read its rect, then click; return `innerHeight` with the coordinates so a miss is visible in the log. Buttons that "do nothing" are usually just below the fold.
- **A CDP port returning `[]` from `/json/list` has a live profile and no page** — open one with `PUT /json/new?<url>` instead of relaunching the browser and losing the prepared session.
- **A success flag returned for a foreign id is not an IDOR until a control proves the flag means anything.** `deleteX({id: <A's object>})` from B answering `deleted: true` is usually a silent no-op; run the same mutation on **B's own object** and confirm the object actually disappeared, then re-read A's object. Only with both results (own = really gone, foreign = still intact) is it a negative rather than a false positive in either direction.
- **Installed is not the same as reachable.** A Forge app whose manifest only declares issue-panel/dashboard/project-page modules registers nowhere you can click: it is absent from the Jira `Apps` menu ("Your apps" lists only `globalPage` modules), its project `Settings → Apps` section is blank, and a project with **no issues** cannot render an issue panel at all. With no rendered module there is no frame URL, hence no `envId` and no shipped bundle — step 4 is impossible. Decide early whether the app is testable, and say "not reachable" instead of recording it as a negative.
- **A negative result across every scope is a finding about the app, not a failed round.** Record which scopes were probed (private, shared, explicit-key template, cross-project JQL) and what B saw; it is the coverage that justifies moving to the next app instead of re-testing the same one.
- **A CDP command waiter that loops on `ws.recv()` swallows events.** Network capture then reports zero requests and you wrongly conclude "the app made no resolver call". Use one reader task that resolves futures by message id and appends notifications to a list.
- **A replayed envelope has a shelf life.** The `contextToken` inside a captured body is a short-lived JWT; replaying a stored template returns `FCT_VALIDATION_TOKEN_EXPIRED: Token has expired: <now> > <exp>`. Recapture at the start of every run — never keep the captured JSON as a reusable fixture.
- **`postData` is frequently empty on `Network.requestWillBeSent` even with `Network.enable` on.** Enable with `maxPostDataSize`, and when `request.hasPostData` is true but `postData` is empty, call `Network.getRequestPostData` for that `requestId`; otherwise the capture reports "no relay call" for an app that clearly invoked one.
- **403 `{"code":403,"message":"Invalid CORS request"}` is not an authz result** — the replay is missing the site's `Origin` and `Referer` headers. Send both before recording anything.
- **`{"status":"error","message":"Unknown request."}` means the resolver name or payload shape is not in that app's router.** It is a wiring error, not a refusal: take names from the bundle's wrapper and keys from the call site instead of inventing a convention like `<action>Query`.
- **A gating probe is three calls, all from B**: `getSettings` (watch for `isAdmin:false` with empty config), an admin-only reader (`listGroups`), then a benign `saveSettings`. Explicit refusals (`Only Jira admins can change these settings.`) close the class; four resolvers refusing in a row is a reportable negative, not a dead round.
- **A user-controlled URL field is only SSRF if the server fetches it.** Put a public canary in the field (a `webhook.site` token created anonymously via `POST https://webhook.site/token`, hits read back from `/token/<uuid>/requests`), drive the feature to its terminal success state (`status:"done"`), then poll the canary: completed job + zero hits = the field never left the browser. Record that with the job id as a negative; do not relabel it "blind SSRF" on the assumption the renderer must fetch server-side.
- **When a text-labelled control is not findable by `innerText` matching** (empty candidate list, no `Export` button on a page that obviously exports), stop fighting selectors and replay the resolver with a payload built from its call site — identical evidence, no UI round wasted.
- **A browser-driver script that prints nothing usually never called its entrypoint** (`drive(main)` at the bottom of the file), not a hung browser; check that before re-debugging the page.
- **The app-level listing object's `deployment` is often `null`.** Decide Forge vs Connect from `_embedded.versions[0]`: a `cloud` object carrying `appId: ari:cloud:ecosystem::app/<uuid>` and `connect:false` is Forge; `server`/DC builds sit in separate listing keys entirely.
- **`/rest/2/assets/<uuid>` returns a ~340-byte JSON envelope, not the jar.** Read `_links.binary.href` (`/artifacts/<uuid>/download`) and `fileInfo.size`, then fetch that for the actual artifact — or you will unzip a JSON file and conclude the download failed.
- **A downloaded sibling build is not in scope by default.** Check the scope-change history for a `Removed` row before spending a round on it; analysis of an out-of-scope artifact is background reading, never a finding.

