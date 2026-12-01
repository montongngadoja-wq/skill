# Auditing Mature / Multi-Audited Protocols

Lesson from auditing Aave V4 ($2.5M bounty, 127 files, 23K lines, multiple prior audits):
a mature protocol yields 0 HIGH/CRITICAL to a junior+ auditor. This is expected, not failure.

## Realistic Expectations

```
Mature protocol (Aave, Uniswap, Morpho, Reserve):
  → Junior+: 0 submittable HIGH/CRITICAL (normal)
  → Mid (Spearbit): 1-2 HIGH
  → Needs domain instinct + 100+ audits of similar code

New protocol (<3 months, never audited):
  → Junior+ can find HIGH/CRITICAL
  → MUCH better ROI for time spent
```

**Strategic takeaway: target new/unaudited protocols, not mature ones.**
Use mature protocols as LEARNING material, not bounty targets.

## What Mature Protocols Get Right (defenses to recognize)

- Virtual offset in ERC4626 (blocks inflation attack) — Aave V4 SharesMath
- Accrue-before-operate (consistent state across all entry points)
- `require(shares > 0)` on all mint paths
- Amount capping on all signature operations (min(signed, available))
- Documented non-atomicity (multicall tradeoffs stated explicitly)
- Rounding directions ALL favor protocol
- EIP712 + NoncesKeyed + chainId for replay protection

## Where Bugs Still Hide in Mature Code

Even hardened codebases have these — focus here:
1. **New features** — intent systems, tokenization wrappers, signature gateways
   (Aave V4 SignatureGateway/TokenizationSpoke = newest, least-battle-tested)
2. **Cross-contract interactions** — Hub ↔ Spoke ↔ Oracle state assumptions
3. **Rounding at boundaries** — preview (view, no accrue) vs execute (accrue first) gap
4. **Admin/controller trust** — reinvestmentController sweep, emergency functions
5. **Dust accumulation** — phantom shares from floor division in repay

## Z3 Application on Mature Code

Z3 is highly effective for VERIFYING/DISPROVING suspected properties fast:
- Encode the math (SharesMath, WadRayMath, Premium, bonus calc)
- 15+ properties checkable in minutes
- Counterexamples = instant leads (but verify reachability!)
- Aave V4 result: all critical properties PROVEN safe → confirms codebase strength

## Honest Reporting

When a mature audit yields only LOW/INFO:
- Do NOT overclaim severity to force a submission
- Most bounties only reward Medium+ → LOW bundle likely out-of-scope
- Recommendation: SKIP submit, keep as learning
- Report findings honestly with severity rationale
