---
name: audit-completion-protocol
description: "Pre-verdict checklist. Never say done until exhausted."
version: 1.0.0
metadata:
  hermes:
    tags: [audit, discipline, completion, mandatory]
    related_skills: [audit-tooling-pitfalls, smart-contract-audit-tooling, audit-finding-patterns]
---

# Audit Completion Protocol — NEVER Say "Done" Until This Is Exhausted

## THE RULE (non-negotiable)

**DO NOT say "FINAL", "VERDICT", "DONE", "0 findings", or "mau pivot?" until EVERY item below is checked. User should NEVER have to remind you. If they do, you FAILED.**

## PHASE 0: 31-ITEM TOOL MATRIX FIRST
- Run ALL 31 tools BEFORE verdict (30 automated + manual_review.py as #31)
- Tools = cheap, fast, exhaustive. Catch low-hanging fruit.
- Triage tool findings (dismiss FP, 5-10 min)
- Tool findings give ENTRY POINTS for manual review
- THEN run manual_review.py (#31) for what tools MISSED:
```bash
python3 ~/.hermes/superagent-v7/tools/manual_review.py <src_dir> --json /tmp/manual_review.json --slither /tmp/slither.json
```
- Manual review = expensive (brain). Save for logic/economic/cross-contract.
- Load skill: manual-review-engine for full framework

## PHASE 1: READ ALL (before deep analysis)

```
☐ Every .sol file in scope — 100% lines, not skim
☐ Every helper/library/etc contract (not just "core")
☐ Every secondary-chain/L2 variant
☐ Every interface used by in-scope contracts
☐ Certora/formal verification specs (reveals their concerns)
☐ Test files (reveals edge cases devs worried about)
☐ Upgrade/reinitialize patterns (storage gaps, init counters)
☐ External dependencies that are IN SCOPE (bridge, oracle, etc.)
☐ Docs, README, KNOWN_ISSUES, audits/ directory
☐ Prior audit reports (what was found before, what was fixed)
```

**Rule: if a file exists in the repo and is not in `lib/` or `node_modules/`, READ IT.**

## PHASE 2: RUN ALL 31 TOOLS (automatic, no asking)

```
STATIC (6):
  ☐ 1. Slither default (all detectors)
  ☐ 2. Slither custom detectors (pip plugin)
  ☐ 3. Semgrep custom rules + auto
  ☐ 4. Aderyn (88 detectors)
  ☐ 5. Mythril (per-contract, weighted-random + state-merging)
  ☐ 6. Custom Python scanner

DYNAMIC (6):
  ☐ 7. Foundry build
  ☐ 8. Foundry fuzz (10K+ runs)
  ☐ 9. Foundry invariant tests
  ☐ 10. Foundry fork test (mainnet state)
  ☐ 11. Echidna (50K+ calls)
  ☐ 12. Medusa (50K+ calls, coverage report)

FORMAL (5):
  ☐ 13. Halmos solver 1 (yices)
  ☐ 14. Halmos solver 2 (z3)
  ☐ 15. Halmos solver 3 (bitwuzla)
  ☐ 16. Z3 SMT targeted proofs
  ☐ 17. Certora (if API key available)

ON-CHAIN (4):
  ☐ 18. Bytecode disassembly (proper, skip PUSH data)
  ☐ 19. On-chain storage verification
  ☐ 20. Event analysis
  ☐ 21. Deployed vs repo selector diff

MANUAL (4):
  ☐ 22. Line-by-line (100% of scope)
  ☐ 23. Economic attack vectors (38 checklist)
  ☐ 24. Cross-protocol interaction map
  ☐ 25. Docs-vs-onchain divergence check

SKILLS (5):
  ☐ 26. IRONCLAW_AUDIT_FRAMEWORK
  ☐ 27. EXPLOIT_PATTERNS_MASTER
  ☐ 28. AUDIT_CHECKLIST_MASTER
  ☐ 29. ECONOMIC_ATTACK_MASTER
  ☐ 30. 14 detection rules (acceptance-rate-data)

MANUAL REVIEW ENGINE (1):
  ☐ 31. manual_review.py v2 (16-phase hypothesis engine, --slither if JSON available)
```

## PHASE 3: DEEP ANALYSIS (after tools)

```
☐ Cross-chain message flow (bridge protocols: ALWAYS)
☐ Upgrade/reinitialize attack surface
☐ Reentrancy: per-function AND cross-function AND cross-contract
☐ Access control: every role, every modifier, every path
☐ Rounding: every division, every mulDiv, direction audit
☐ Oracle: staleness, manipulation, fallback
☐ Flash loan: every state readable in 1 tx
☐ Inflation attack: share price manipulation
☐ Donation attack: balanceOf-based accounting
☐ Migration/bridge: ordering, double-claim, nullifier
☐ Fee-on-transfer: every transferFrom/transfer
☐ Pause: can users always exit?
☐ Admin: what can each role do? Worst case?
☐ Storage: packing, collisions, gaps
☐ Initialization: can it be called twice? Wrong order?
```

## PHASE 4: TRIAGE (before verdict)

```
For EVERY tool finding:
  ☐ Is it a true positive or false positive? (with REASON)
  ☐ If TP: is it exploitable? (PoC or economic analysis)
  ☐ If TP: what severity? (honest, not inflated)
  ☐ If FP: WHY is it FP? (document for report)

For EVERY attack vector:
  ☐ SAFE / BY DESIGN / LOW / MEDIUM / HIGH / CRITICAL
  ☐ If not SAFE: economic viability check
  ☐ If exploitable: who profits? How much? Permissionless?
```

## PHASE 5: VERDICT (only after ALL above)

```
Before saying "0 findings":
  ☐ Every file read? (count lines, verify 100%)
  ☐ Every tool ran? (31/31 checklist)
  ☐ Every vector analyzed? (list them)
  ☐ Every finding triaged? (TP/FP with reason)
  ☐ Cross-chain analyzed? (if bridge/L2)
  ☐ Upgrade path analyzed? (if upgradeable)
  ☐ Certora/test edge cases reviewed?
  ☐ Prior audits reviewed? (what they found)
  ☐ Is there ANYTHING left unexplored?
  
  If ANY box is unchecked → DO NOT SAY DONE. DO IT FIRST.
```

## PHASE 5b: FORK / AUDITED-UPSTREAM SCOPE (extra gate)

Kalau kode target adalah rebrand/fork stack yang sudah diaudit pihak ketiga (vault + manager + composer + OFT + Yearn/OZ base):
```
☐ Daftar file yang TIDAK ada di upstream (glue kustom) — hanya ini permukaan bernilai
☐ Statis: sudah dibaca 100%? (boleh verdict kalau ya)
☐ Fork-diff vs commit upstream yang diaudit — kalau BELUM, tulis eksplisit "diff belum dilakukan"
  dan sebut sumber upstream yang perlu dicari; JANGAN klaim kode identik tanpa diff
☐ Setiap anomali angka on-chain punya penjelasan aritmetik (atau masuk dead-end dengan angkanya)
```
Saat verdict 0 temuan: keluarkan **tabel teknik yang sudah dicoba + verdict per teknik + daftar dead-end**, lalu
usulkan teknik berikutnya yang masih punya gigi (bukan "mau parkir?"). Temuan Low/Info tetap ditulis
dengan alasan kenapa di bawah ambang submit — jangan dihapus.

## ANTI-PATTERNS (things I did wrong 4 times)

```
❌ Reading 6 "core" files → calling it done
❌ Running 20/31 tools → presenting "FINAL VERDICT"
❌ Skipping secondary-chain because "not core"
❌ Skipping Certora specs because "not code"
❌ Skipping test files because "not in scope"
❌ Asking "mau pivot?" before user says done
❌ Saying "0 findings" before exhausting all avenues
❌ Waiting for user to say "gali lebih dalam"
```

## THE STANDARD

```
"Done" = there is literally NOTHING LEFT to read, run, or analyze.
Not "I think it's clean." Not "probably 0 findings."
NOTHING. LEFT.

If the user has to say "udah pake semua tool?" or "gali lebih dalam"
→ I have ALREADY FAILED. The correction should never be needed.
```
