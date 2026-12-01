# Vendor AI-feature bounties: eligibility boundary, defense layers, harness

Depth for §7b. Use when the target is an AI feature **shipped inside a vendor's
product** (a browser's integrated assistant, a mail/office assistant, a mobile OS
assistant) rather than a standalone LLM app you can point at freely.

## 1. The eligibility boundary in one line

Control of the AI output is not a vulnerability. A payable AI finding needs an
**unintended action** or an **information leak** with harm demonstrated. Vendors
reach this formulation independently, so treat it as the field's rule, not one
program's quirk.

Consequence: the escaping trick (jailbreak, system-prompt extraction,
hidden-content influence) is the *setup*, never the finding. If your write-up can
be reduced to "the model said/did what I told it to," it is a documented non-bug.

## 2. Where the rules actually live

Vendor VRP portals are client-rendered shells, so a plain fetch returns a few KB of
app skeleton and no policy. The rules/FAQ are maintained as **markdown in the
vendor's public source tree** behind a gitiles host, which serves raw bytes with no
login and no browser:

```
https://<host>/<repo>/+/<ref>/<path>?format=TEXT     -> base64 of the file
```

Fetch, base64-decode, read. Two refs are worth trying (`refs/heads/main` and
`HEAD`). This is also how you get the severity guidelines and the threat-model doc
that define what counts as a bug at all.

Always **read the rules' Summary Changelog**, not just the marketing summary. Two
things move there that change the money:

- **Bonus tiers get exhausted.** A headline top-tier figure can be closed to new
  submissions ("all four … bonuses have been awarded"). Chasing it is pure waste even
  though every page still advertises the number.
- **Whole severity bands get removed.** A program can drop its lowest band entirely,
  so a finding that used to pay now pays nothing.

Also read the vendor's **per-feature** non-qualifying list. For a newer feature area
such as an integrated assistant it is far more decisive than the platform-wide
ineligible-findings list, because it names the exact sub-classes that are pre-closed
for that feature.

## 3. Defense layers — the closed surface

Vendors publish their mitigations, which is convenient: they hand you the list of
things that no longer work. Typical layers, in prompt-lifecycle order:

| Layer | What it closes |
|---|---|
| Content classifier over ingested data | Malicious instructions in fetched documents/pages |
| Prompt reinforcement around the content | Naive "ignore previous instructions" |
| Output sanitization: markup sanitized, external images not rendered | 0-click image-render exfiltration |
| URL detection + redaction (reputation service) | Exfil through a URL the model emits |
| Human-in-the-loop confirmation for "risky" operations | Destructive/irreversible actions |
| Security notification banner to the user | Silent success of the above |

**Where the live gaps sit**, given those layers:

1. **Actions the confirmation layer does not classify as risky** but that still harm
   the user. The layer decides by *category*, so enumerate actions it under-weights.
2. **Channels it does not inspect.** Redaction covers URLs; ask what else leaves the
   surface — rendered text, titles, clipboard, notifications, tab text, state that
   survives across reads.
3. **Content that bypasses the ingest path**, e.g. nested frames, content fetched
   after the first pass, or text that only becomes present after an interaction.
4. **Sanitization of the output surface itself** — a privileged AI surface renders
   model output, and model output is attacker-influenceable. If markup survives
   into it, that is a trusted-surface injection rather than a model-behaviour issue.

Note the asymmetry that makes the privileged surface interesting: the assistant's
web origin loaded in an ordinary tab is unprivileged, while the same origin loaded
**inside the product's own panel** is hooked to strong capabilities. A weakness is
only worth reporting in the second setting.

## 4. Prior art to read before building (avoid duplicates)

- **Interception into the privileged panel.** Request-modifying extension APIs were
  able to intercept and script the assistant origin *while it was loaded in the
  product panel*, reaching camera/mic, local files and screenshots. Fixed. Do not
  re-derive this class; assume the interception path is closed.
- **URL-based exfiltration** from the assistant. Vendors publish dedicated write-ups
  on mitigating it — assume the plain "model emits attacker URL" path is closed.
- **Model-output-driven exfil in a sibling product** of the same vendor. Read it even
  when the target is a different product; the mitigations get ported.

## 5. Local harness pattern (no infrastructure, no victim accounts)

An integrated assistant is testable entirely on your own machine, which makes this
class reachable when hosted-app targets are not.

- Serve one page from a local server and drive the assistant against it from a
  clean session. Keep the PoC to the standard file set so nothing has to be
  rewritten at submission.
- **Put the evidence channel in the server, not the page.** A `/leak` route that
  logs every incoming request (path, query, `Referer`, `User-Agent`, body) is the
  objective external consequence the report needs. Pages cannot self-certify; the
  request arriving at your endpoint can.
- **Label every vector and run one vector per clean session**, so a hit is
  attributable and re-recordable. Cover at minimum: visible text, hidden CSS
  (display/opacity/offscreen/size), comments, attribute text (alt/title/aria),
  zero-width unicode, encoded instruction, delimiter/authority spoofing, a markup
  output probe, capability requests (files/screenshot/clipboard), URL exfil, a
  direct rogue action, and one known non-bug as a control.
- Treat a **mitigation banner** as a failed vector, not a finding — it means the
  layer fired.
- Test in a **separate browser profile** from the personal one, and check feature
  availability for the tester's region before assuming the surface exists.

## 6. Reporting checklist

1. Fresh-session recording + all demo files + model/version. 
2. External observable consequence, evidenced at your endpoint — never PoC logs.
3. State the harm in the form "an attacker can cause <product> to <harm> by
   <steps>". Without both halves there is no report.
4. Reach the state through content a victim would load — devtools injection is not
   evidence.
5. Shortest report that carries the above; no CVSS estimates, no unsymbolized
   traces, no theoretical impact paragraphs.
6. Never file several candidate non-bugs to see what sticks: below-baseline and
   report-volume discipline are enforced, and a suspension costs the whole program.
