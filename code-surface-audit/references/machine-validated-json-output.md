# Emitting a machine-validated JSON deliverable without a rejection

Session-derived recipe for `code-surface-audit`. Applies to any task whose final answer
must parse against a JSON Schema (subagent output contracts, structured extraction,
API payloads) — and especially to audits, whose evidence strings embed **multi-line
verbatim code**.

## The failure this prevents

A correct audit answer was thrown away whole with:

```
Response is not valid JSON: Invalid control character at: line 36 column 963 (char 14736)
```

Cause: a raw newline (or tab) left inside a JSON string literal — inevitable when the
`quoted_evidence` blocks are pasted as real multi-line code. Line 36 / column 963 means
the offending string was long: a multi-file evidence dump. Validators fail on the first
raw control character and reject the entire answer, so no partial credit exists.

Non-causes, so you do not chase them: pretty-printed JSON with newlines *between* tokens
is legal (`json.loads` accepts it); the contract's own "a ```json fence is acceptable but
not required" note means the fence is not the problem.

## The recipe (4 calls, ~2 minutes)

1. Compose the payload **as structured text in a file outside the repo** — the audit's
   own artifact rule still holds, so `C:/Users/<user>/<task>-final.json` or `/tmp`, never
   inside the audited tree:

   ```
   write_file path=C:/Users/User/priors-audit-final.json content=<the JSON>
   ```

   `write_file` lints `.json`, so a syntax error surfaces immediately with a location.

2. Prove it parses and that no control character hides inside a string:

   ```bash
   python -c "
   import json
   t=open('priors-audit-final.json',encoding='utf-8').read()
   d=json.loads(t)
   print('VALID; findings=',len(d['findings']))
   print('ctrl chars:',[hex(ord(c)) for c in t if ord(c)<32])
   "
   ```

   The `0xa` list you get here is the structural whitespace *between* tokens, which is
   fine. What matters is that `json.loads` succeeded.

3. Re-emit compact and ASCII-escaped, single line, and copy that line verbatim into the
   final answer:

   ```bash
   python -c "
   import json
   d=json.load(open('priors-audit-final.json',encoding='utf-8'))
   s=json.dumps(d,ensure_ascii=True,separators=(',',':'))
   assert '\r' not in s and '\t' not in s
   print(s)
   "
   ```

   `ensure_ascii=True` escapes every non-ASCII character (`—` → `\u2014`), so accented
   text, em dashes and CJK cannot introduce an encoding surprise; `separators` removes
   the pretty-print whitespace; one line means the only characters that could be
   mistaken for control characters are the two-character `\n` escapes inside strings.

4. Paste exactly that line as the whole final response. No prose, no fence, no
   "here is the JSON". The schema's `notes` field is where the method/dedup summary
   goes — that is what satisfies the "tight summary" expectation without breaking the
   contract.

## Guardrails that keep the text copy-safe

- Fix the payload in the file, not by eye: a typo introduced while retyping escapes is
  the same class of failure as the raw newline.
- Watch for non-ASCII slipping into identifiers while writing quickly (a Cyrillic word
  can replace a Latin one — `кредит.mjs` for `credit.mjs`); `ensure_ascii=True` plus one
  read of the emitted line catches it before the validator does.
- Inside `quoted_evidence`, keep the code's own double quotes escaped and its line
  structure as `\n`, and prefix each quoted line with `path:line` so a grader can verify
  it without the surrounding prose.
- If the file already exists from an earlier turn and only one string needs fixing, use
  the edit tool on the file and re-run steps 2–3 — never hand-patch the published answer.
