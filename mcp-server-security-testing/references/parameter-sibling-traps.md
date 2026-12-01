# Parameter-sibling traps: when one param's validator hides another's hole

Session-derived (DigitalOcean GenAI MCP, Oct 2026). The lesson generalises to any
tool schema with sibling parameters that describe the *same* resource.

## The trap

A tool exposed three mutually-exclusive inputs for one dataset:

```
name        (string)
file_path   (local path, "for local MCP only")
file_content(string)
file_url    (remote URL)
```

Probing `file_path` alone gave:

```
{"file_path": "/etc/passwd"}                -> "file must have .csv extension"
{"file_path": "/etc/passwd.csv"}            -> "open ...: no such file or directory"
```

Correct conclusion at that moment: *extension check runs before open, zero files read,
LFI is dead.* **That conclusion was wrong** — and it was wrong for a reason that will
recur: the extension gate was reading a **sibling parameter**, not the path.

The working payload supplied the filename separately:

```
{"name": "a", "file_path": "/etc/passwd", "file_name": "x.csv"}
-> "dataset validation failed: CSV must contain a 'query' column"     # file WAS opened
```

`/etc/shadow`, `/root/.bashrc`, `/proc/1/environ` all opened the same way. A
non-existent control path still returned `no such file or directory`, proving the read
is real rather than a canned error.

## Rules this produces

1. **Never conclude "sink is closed" from one parameter.** Enumerate every parameter in
   the tool's `inputSchema` and vary them independently. An extension/type gate is
   frequently keyed on a *name* field while the *content* field is unvalidated.
2. **Find the validator's actual input.** When an error mentions a property ("file must
   have .csv extension"), determine *which* argument that check consumed. The natural
   assumption — that it inspected the path you sent — is the one that burns you.
3. **Always include a positive + negative control pair** on the same code path:
   - positive: real path + correct sibling param → content-derived error
   - negative: nonexistent path + same sibling param → ENOENT
   Only the pair distinguishes "read happened" from "string validation happened".
4. **Mutual exclusivity is a masking bug.** Tools that demand "exactly one of A, B, C"
   will hide A's weakness if you fill B. Sweep one parameter per request.
5. **Re-test a "closed" sink after reading any third-party report on the same target.**
   Another researcher's payload shape (extra param, different method, different
   filename extension) may be the entire bypass.

## Companion trap: the harness that lies about what it omits

A request harness hardcoded `Authorization: Bearer <token>` in its header builder.
Every "no auth header" row it produced was silently authenticated, so a whole
auth-matrix conclusion was fabricated by the tool rather than observed.

Before trusting any negative-control result, read the harness source and confirm the
thing you claim to omit is genuinely omitted. Add an explicit parameter
(`auth=None` → drop header) and re-run; do not infer from the label string.
