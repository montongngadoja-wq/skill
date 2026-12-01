# Rubric gating: impact-grade Critical that lands as Medium

Observed on a real vendor reply (StockVault / priors, chain 4663): the team **confirmed** the
finding, **fixed** it, credited it — and paid a tier below what the hunter argued. Their reasoning
is worth modelling before arguing severity, because it is the commonest way a "Critical impact"
gets downgraded:

1. **They accepted the impact verbatim.** Quote from the reply: *"The impact is the Critical row's
   (a depositor's stock taken without a default of its own position)."* — the row was matched.
2. **But the row carried a precondition the path did not satisfy.** *"…a privileged key no user
   holds, and that row requires 'no privileged key'."* The trigger required the token issuer's
   `adminBurn`. Impact grade ≠ awarded tier when the severity table gates on **who can trigger**
   rather than **who bears the loss**.
3. **They benchmarked it against their own known-issue list, not against the abstract row.** The
   closest known issue (same trigger: a burn whose loss lands on the wrong depositor) was rated
   **Low**; the new finding went further (the depositor who paid *was not in the vault at the time
   of the burn*, so a later depositor's funds cover a pre-existing shortfall) → they rated it
   **above** that entry, landing on **Medium**. *"…we rate it above SV-4, at Medium."*

So the arithmetic of a downgrade is: **(row precondition met?) → (which known issue is closest?) →
one tier above it**. To argue upward you must attack one of those joints, e.g. show the trigger is
*not* privileged after all, or that no known issue shares the root cause (then the baseline is the
row's own tier).

## Practical consequences when writing/contesting
- Before submitting, re-read the program's severity rows for **preconditions baked into the row
  text** ("without a privileged key", "without a default of its own position", "no external
  preconditions"). Quote them in the report and say explicitly why your path meets them.
- Compare against the program's **known-issues file**, not just against the row: state the closest
  entry and why yours exceeds it. That is the answer to "is this a duplicate?" *and* the anchor for
  the tier.
- A vendor who confirms + fixes + credits + states the reasoning they will publish with your name is
  a good outcome even at a lower tier: the fix is live, the credit is public. Contest only with a
  specific joint from the list above — never with "the impact is Critical so the payout should be".
- Reply to severity outcomes with the vendor's own words quoted back (they published the rationale
  "with your credit", so it is on the record).
- When the reward is paid in a token on a specific chain, answer with a **public address you
  control** on that chain only — never a private key/seed, and never a key you were issued.
