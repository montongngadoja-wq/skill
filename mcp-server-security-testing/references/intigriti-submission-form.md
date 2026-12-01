# Intigriti submission form — field-by-field (DigitalOcean MCP case)

Worked example from submitting two MCP findings (auth fail-open + tool-argument
traversal) to the DigitalOcean program via Intigriti. Reuse the shapes; swap the
content.

## The form's two pages

- **Page 1** — `IP address used for testing`, `What DO account email did you use?`,
  and the "Submission questions" block (`Did you insert screenshots in the PoC
  steps?`, `Did you use AI tools?`, `Unique conditions`, `Severity justification`).
- **Page 2** — Title / Description / Impact / Steps to reproduce.

Every free-text answer shows a `0/1500` counter. Measure before pasting.

## Field: IP address used for testing

The field arrives pre-filled with `127.0.0.1` plus a button **"Automatically fill in
my current IP address"**. `127.0.0.1` is localhost and is simply wrong for a remote
target — click the button. The help text explains the purpose: letting the company
match your IP against their logs. Optional, but fill it.

## Field: What DO account email did you use?

DigitalOcean's rules text (quoted in the report if relevant):

> "If you are testing with an account that does not use an @intigriti.me email
> address, we may take action against it for perceived malicious activity (account
> locks, bans, etc.)."

So the answer is the alias, e.g. `fourstrings14@intigriti.me`. For future throwaway
accounts use a plus-alias: `fourstrings14+do1@intigriti.me`.

**Honest variant when no account was needed.** The MCP findings required no
DigitalOcean account at all — every request went out with no credential or a
placeholder `Bearer` value. Do not claim an account that does not exist. Answer:

```
fourstrings14@intigriti.me
(Note: no DigitalOcean account was required for this finding — all requests were
sent with no credentials, or with a placeholder Bearer value. No authenticated DO
account was used.)
```

## Field: Did you insert screenshots in the PoC steps?

Answer **Yes**, and only if the images really are inline at the step each one proves.
Then state which image sits where, e.g.:

- Finding 1 / step 3.2 (unauthenticated tool execution) → the apex `tools/call`
  with no `Authorization` header returning `200` plus the internal DB error.
- Finding 2 / step 2.3 (traversal result) → `ClusterID: "../../1-clicks#"`
  returning real `/v2/1-clicks` data with `200`.

Plus any supporting images (docs-vs-behaviour contradiction; the fleet matrix), and a
line that they are rendered from the raw captures with the raw JSON available on
request.

## Field: Did you use AI tools?

Answer **Yes** and disclose. Template that worked:

```
Yes - I used an AI assistant, and I am disclosing it in full, because the report's
claims should be judged on their own merits and the program asks for attribution.

Tool / framework: <agent CLI>, driven in an autonomous tool-calling loop.
Model: <model + version as reported by the provider>.

What the AI did: it issued the HTTP requests to the in-scope endpoints, parsed the
responses, built the <N>x<M> matrix, rendered the evidence images from the captured
raw JSON, and drafted the report text.

What I did: I selected the target and verified scope, chose the test parameters and
payloads, decided what to submit, and I have personally reviewed and can reproduce
every request and response in this report. Every request was sent with
<researcher header> at <rate>, within the program's limit, and only against
endpoints on my own testing context - no customer data was accessed.

I am flagging the drafting assistance explicitly rather than omitting it. If any
statement reads as unsupported by the raw evidence, please treat the evidence as
authoritative and ask me to correct the text.
```

**Verify the model string before submitting.** The session agent's self-reported
identity is not proof of the provider's actual model tag — have the user check their
config/provider.

## Field: Unique conditions (per report)

What is special about *this* bug versus the general class. For the MCP case the
strong points were: the apex returns `200` with **no** `Authorization` header at all;
the sibling hosts correctly reject absent/empty/`Basic`/`X-Api-Key` but accept any
non-empty `Bearer`; and the no-auth request **reaches the handler** and touches the
internal DB (leaking a service account and a rotating private IP). For the traversal
report: the bypass uses a **syntactically valid** header and the tool's own declared
input; `<N>` injection points across `<M>` tools makes it systemic; and the sibling
tool with a proper allowlist is proof the fix already exists in the codebase.

## Field: Severity justification (per report)

Give the tier **and** argue the boundary both ways — why not the tier below, why not
the tier above. Template:

```
Severity: Medium.

<Platform> does not use CVSS, so this is contextual. I am explicitly not claiming High.

Why this is not Low: <the control is genuinely absent / bypassed across N hosts, and
handler execution is proven>.

Why this is not High: I cannot demonstrate access to another customer's data; every
tool that proxies to the vendor API still fails closed at the backend.
```

Stating the honest upper bound is what keeps the report out of the invalid bin, and
programs that explicitly ask you not to mark everything Critical/High reward it.

## See also

- `SKILL.md` §9b — the same guidance inline, with the evidence-image rendering recipe.
- `references/digitalocean-mcp-case.md` — the underlying findings.
