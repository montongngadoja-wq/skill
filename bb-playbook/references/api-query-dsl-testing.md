# API Query-DSL / JSON-Body Endpoint Testing

For endpoints that accept a JSON body containing a nested query object
(screener, search, filter, visualization APIs) — especially ones that translate
input into a search-engine DSL (Elasticsearch / OpenSearch / Solr).

## The error-oracle method (map the backend without source code)

1. **Detect naive string concat** — send a single `"` inside every string field
   (query operands AND top-level fields like sortField/quoteType/userId). A 500
   `MalformedJsonException` whose message carries a JSON path
   (`$.query.operands[N]`, `$.quoteType`) proves the backend re-serializes parsed
   input via string concatenation instead of proper JSON encoding.
2. **Map the concat template with the column oracle** — pad a value with filler
   and watch the error column. If the column does not move, the break sits at a
   fixed template position, not inside your value; vary each field in turn to
   recover the template shape (field order, quoting, join characters).
3. **Type-confusion for class-path leaks** — send wrong-typed operands (int,
   bool, object where a string/list is expected). Unhandled `ClassCastException`
   messages leak fully-qualified internal class paths
   (`com.vendor.pkg.Registry$Inner cannot be cast to java.util.List`). Vary the
   injected type to enumerate the cast sites.
4. **Whitelist enumeration** — send an invalid operator or field name; the error
   usually echoes the complete supported list (operators, valid fields, enum
   constants). Use it as a field/operator dictionary for further tests.
5. **Gson LENIENT suffix trap** — when error paths show a bogus field like
   `$.&` or `$.query.&`, the backend concatenates a URL-querystring-style suffix
   (`&size=1&quoteType=...`) onto the JSON and re-parses it leniently. That
   suffix swallows classic breakouts (close-string + inject-field) as one bogus
   field name → expect 500s. Verify empirically; do not assume textbook JSON
   injection lands.
6. **Quoted operands** — if a bare `]}` breakout answers "Invalid operand type",
   operands are quoted inside the template. Close the string with `"` first,
   then `]}`.
7. **Nested/recursive operators** (`and`, `or`, `nested`, `has_child`) often take
   sub-query objects and reach the search engine — a different code path with
   different (sometimes terser, sometimes leakier) errors. Test each operator
   with object, array, string, int, bool, and null operands.

## Recurring-target recipe: Yahoo Finance query API

- **Crumb flow**: `GET https://guce.yahoo.com/consent` (obtains cookie A3) →
  `GET https://query1.finance.yahoo.com/v1/test/getcrumb`.
- **POST requires `Content-Type: application/json`** — without it the request is
  rejected with 415 before reaching the parser.
- **Query-DSL endpoints**: `POST /v1/finance/visualization` and
  `POST /v1/finance/screener` on both `query1.` and `query2.finance.yahoo.com`.
  visualization returns verbose errors; screener returns a generic
  "Server caught an exception". Other `/v1/finance/*` paths are GET-only (405).
- **Backend stack (leaked via errors)**: OpenSearch + Java + protobuf (tachyon)
  + Gson LENIENT parser; internal package
  `com.yahoo.finance.dataregistry.screener.queryoperators`.
- **Required header**: `X-Bug-Bounty: Intigriti-fourstrings14` on every request.
- **Working HTTP approach on this host**: Python `urllib` with a
  `http.cookiejar.CookieJar` opener (cookie + crumb in one session) and an
  SSL context with verification disabled for probing.

## Verdict guidance

Error-handling bugs on these endpoints (verbose 500s, unhandled
ClassCastException, internal class paths, library-version links, operator/field
whitelists) are Low / info-disclosure. Check the program's OOS list for
"information disclosure without exploit" BEFORE investing — most mature programs
exclude exactly this class. Field whitelists are usually enforced, so a clean
breakout rarely yields data access; grade honestly and say so.
