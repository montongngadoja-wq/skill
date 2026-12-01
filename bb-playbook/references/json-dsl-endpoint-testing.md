# Testing JSON / OpenSearch Query-DSL Endpoints

Applies to un-auth or crumb-gated API endpoints that accept a structured query
body: screener/visualization APIs, search DSL, filter builders — anything with
`operator`/`operands`, `field`/`value`, or Elasticsearch/OpenSearch-style
criteria in the POST body.

## 1. Find the baseline 200 FIRST

- Field placement matters: try the same field top-level vs nested inside the
  query object. Backends often reject one placement silently (400) and accept
  the other. Get a clean 200 before any injection attempt.
- Send `Content-Type: application/json` on every POST — without it many of
  these endpoints answer 415 and you learn nothing.
- If the endpoint needs a session cookie + crumb (Yahoo-style), acquire both
  first: consent cookie → `GET /v1/test/getcrumb` → pass crumb as query param.

## 2. Detect naive string concat (the core bug class)

- Inject a single `"` into any string value. A `MalformedJsonException:
  Unterminated object ... path $.query` means the backend re-serializes your
  input by **string concatenation**, not proper JSON encoding — everything
  after your value lands in the parsed document.
- Balance the quote (`\"`) and the error moves to `EOFException ... path
  $.query.&` — the trailing `&<meta>` suffix is being parsed as a field name.
  That confirms the concat shape: `{"query":<Q>}&<META-suffix>`.

## 3. Error-column oracle (map the template without source)

- The parse error reports a **column number**. Vary one value's length and
  watch the column shift: +N per added char tells you exactly where your value
  lands in the concatenated string. A column that does NOT move means the
  break is elsewhere (template structure, not your value).
- Use this to recover the full template shape, e.g.
  `{"query":{"operator":"<V>","operands":[<O0>,<O1>]}&<META>}`.

## 4. Leak the operator whitelist and internal class paths

- Send an invalid operator name — the error typically enumerates every valid
  operator (Elasticsearch-style: `gt, gte, lt, lte, eq, btwn, gtelt, and, or,
  must_not, match_all, match_phrase, match_any, nested, has_child,
  has_parent, date_hist`). Free attack-surface map.
- Fuzz enum-typed fields with garbage values: `No enum constant
  com.vendor...SomeProtos.EnumName.TICKER` leaks the full internal class path
  (Java + protobuf stack fingerprint). Enumerate the valid set from the error
  variants (`type not supported: INDEX` = valid enum, unsupported value).

## 5. Integer overflow on pagination parameters

- `offset`/`size`/`from` are classic int32 cast points. Test the boundaries:
  - `2147483647` (MAX) → engine error (reached the backend)
  - `2147483648` (MAX+1) → validation error ("less than 0") = wrapped negative
  - `4294967296` (2^32) → 200 with response echoing `offset: 0` = **proof of
    truncation** (the echo is your evidence, not just the error)
  - `-2147483649` → wraps to MAX → passes `>= 0` validation → engine error
- A response echo that shows the truncated value is the strongest evidence —
  capture it. CWE-190.
- Also probe exact limits: size caps (often a round number like 250) and
  parser nesting limits (Gson leaks 255).

## 6. Check every reflection for XSS

- These endpoints often echo your criteria back (`rawCriteria`,
  `criteriaMeta`). Verify the echo context: HTML-escaped output is safe;
  raw reflection inside a JSON API consumed by JS is the real risk.
- Error pages: re-send the failing request with `Content-Type:
  application/json` — without it you get 415 and never see the verbose error.

## 7. What usually fails (document it anyway)

- Operand breakout: operands are typically **quoted** inside the template, so
  `]}` alone fails with "Invalid operand type". Close the string first (`"`),
  then break out — and expect the `&<META>` suffix to swallow most payloads.
- Field-name whitelists are enforced (`symbol` rejected, `sector` accepted) —
  enumerate valid fields from error messages, don't guess.
- URL query params are usually ignored by the DSL parser; the injection
  surface is the JSON body only.
- User-scoped IDs (`userId`, `userIdType`) are frequently ignored entirely by
  the backend — a 200 with an unchanged result total means the field is dead,
  not that IDOR works.
- SSR-rendered frontends (SvelteKit/Next.js) fire zero client fetches when you
  click filters — browser network capture yields nothing. Probe the API
  directly with the body shape you recovered from JS/HTML instead.

## 8. Reporting this class honestly

- Error-message disclosure + weak input validation = **Low** on most programs
  (CWE-209 + CWE-20). Integer overflow on pagination (CWE-190) can nudge it up
  only if you show engine impact (500s at will, resource exhaustion).
- The report's value is the **evidence matrix**: every boundary value with its
  exact response, plus the negative results (fields ignored, whitelists
  enforced, breakouts failed). Negative results prove the surface was
  exhausted, which is what triagers weigh when deciding severity.
- Write a runnable PoC script covering every test case (baseline 200, each
  overflow boundary, each leak) so the triager reproduces with one command.
