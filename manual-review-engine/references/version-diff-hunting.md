# Auditing a new release of an already-audited protocol

Use when scope is "Wallets v1.5.0", "Staking v0.1.0", "<module> vX.Y.Z" and every
older version plus the core has 2+ audits. You are not looking for new classes —
you are looking for what the *new* hunks broke. Cheap order:

## 1. Prove the artifact you are reading IS the deployed one

Before any logic work, resolve deployed source and diff it against the tag you
downloaded. Sourcify v2 (no key needed):

```
GET https://sourcify.dev/server/v2/contract/1/<addr>?fields=sources,compilation
```

Compare source basenames + bytecode; if the deployed source differs from the tag,
the whole plan changes (findings in the tag are not findings in the deployed code).
Also try the reverse check: `cast code <addr> --rpc-url <rpc>` then
`cast keccak <bytecode>` versus `forge inspect <C> deployedBytecode` of the local build.

## 2. Logic-only diff, never raw diff

Raw diffs are drowned in comment/natspec/import churn (a 1.4.1→1.5.0 core diff is
hundreds of `+` lines that are only imports and `@inheritdoc`). Strip first:

```python
import re, difflib
def strip(p):
    s = open(p, encoding='utf-8').read()
    s = re.sub(r'/\*.*?\*/', '', s, flags=re.S)
    s = re.sub(r'//[^\n]*', '', s)
    return [l.rstrip() for l in s.splitlines() if l.strip()]
for l in difflib.unified_diff(strip(old), strip(new), 'old', 'new', lineterm='', n=2):
    if l[:1] in '+-' and not l.startswith(('+++','---')):
        print(l[:160])
```

Read only hunks that change an expression, an order of statements, an authz check,
or a call target. Renames, `require → revertWithError`, `i++ → ++i`, `uint8 → uint256`
of a byte read, and `x - 1 >= y` → `--x < y` are equivalent when the function still
reverts (state rolls back) — say so in the log and move on.

## 3. Recompute every slot constant you see

`cast keccak "<namespace>.<field>"` and compare with the literal. Safe-style
contracts use `keccak(key)` with **no** `-1` for fallback/guard/module-guard slots
while some modules use `keccak(key) - 1`; get the convention from a constant whose
meaning is already proven, then check the new one against it. Report a collision only
if some *mapping base* or declared storage var can land on it.

## 4. Verify hand-written assembly by hand, not by eye

For `getTransactionHash`-style rewrites check three things literally:
- word count: `abi.encode(typehash, ...fields, nonce)` = N*32 bytes passed to keccak;
- prefix placement: `mstore(ptr, 0x1901)` then `keccak256(add(ptr, 30), 66)` — the 2
  prefix bytes must be the LAST 2 bytes of the first word, so offset = +30, length 66;
- free-memory-pointer discipline: writing past `mload(0x40)` without advancing it is
  fine in a `view` that returns immediately, a bug if anything allocates after.

## 5. Use the formal-verification inventory to decide when to STOP

```
grep -rn "^rule\|^invariant" <repo>/certora/specs/*.spec
```

One spec per property (authz, owner-update-after-recovery, signature validity) means
that property is machine-checked; do not spend a session re-deriving it. Read the
spec *names*, note them in state.md as coverage, and spend the time on code the specs
do not mention (queue ordering, view functions, config timelocks).

## Traps that look like findings and are not

- **Fix already present in the vendor repo (even unreleased) = known to the team.**
  A missing length check that upstream `main` already guards with a comment naming
  the attack is ineligible under "already fixed / known" clauses — no newer release
  needs to exist. Read the repo's current default branch *before* writing up.
- **A hook called before the authz check.** If `emit` happens before the
  `isModuleEnabled`-style revert, the log is discarded by that revert — not forgeable.
  Always ask whether the later revert rolls the emission back.
- **Passing `dataHash` instead of full `data` to ERC-1271.** A v1.5.0-style switch
  from the `bytes` variant to `bytes32` is a documented breaking change (standard
  says hash); nested-Safe owners work via `approveHash`, not 1271 recursion, so
  "nested Safes break" is not a paid finding.
- **`send` → `call{value:}` for a refund.** Wider gas for the refund receiver; a
  reentrant `execTransaction` still needs a signature for the incremented nonce.
- **Unbounded traversal in a per-`msg.sender` queue.** Self-inflicted gas only —
  confirm every mapping is keyed by the caller before calling it a DoS.
- **Linked-list insertion that always derives `nextId = prev.next`** cannot build a
  cycle; `prev.claimableAt <= new <= next.claimableAt` plus that derivation is the
  whole proof. State it once, then stop.

## Closing a 0-finding pass

Write the verdict + the exact dead-ends (with the mechanism) into `state.md`; do not
create a report/txt file when nothing is reportable. The deliverable for a clean pass
is "which surfaces were read, which were machine-checked, why each candidate died".
