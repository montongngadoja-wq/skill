# 8 Audit Firm Methodologies + Red Team Practice

## Firm Comparison (studied from websites, reports, tools)

| Firm | Specialty | Key Tools | Model | Mastery |
|------|-----------|-----------|-------|---------|
| Consensys Diligence | Ethereum infra, state machines | Scribble, Mythril | In-house | 85% |
| Trail of Bits | Tool building | Slither, Echidna, Medusa, Manticore | In-house | 80% |
| Spearbit/Cantina | Elite specialists, AI+Human hybrid | AI-native + manual | Freelance network | 80% |
| Cyfrin | Education + tools | Aderyn, Solodit | In-house | 80% |
| Sherlock | Competitive audit + insurance | Community (9000 researchers) | Platform | 80% |
| Hacken | Compliance + monitoring | Extractor, A3, HackenProof | In-house | 75% |
| Quantstamp | Formal verification + research | Custom FV tools | In-house | 70% |
| Halborn | Enterprise + red team | Pentest, red team | In-house | 70% |

## Key Insights Per Firm

### Spearbit/Cantina
- SPECIALIZATION: DeFi→DeFi specialist, ZK→ZK specialist, bridge→bridge specialist
- AI+Human hybrid: AI catches patterns, humans catch logic
- "The researchers everyone wants on their code"
- Always-on model: audit + bug bounty + monitoring (not one-time)

### Cyfrin
- Aderyn: Rust-based static analyzer (88 detectors, faster than Slither)
- Solodit: 52,697 findings database from ALL audit firms (solodit.xyz)
- Use Solodit BEFORE auditing: search known patterns for protocol type
- Updraft: developer education platform

### Quantstamp
- Monthly Security Beat: free attack pattern database
- Q2 2026: $770M lost. 88% from OPERATIONAL failures (not code bugs!)
- Top vectors: social engineering > code exploits > supply chain
- Team from Ethereum Foundation + Big Tech

### Halborn
- RED TEAM: "Think like attacker, not reviewer"
- Enterprise focus: banks, CBDCs, institutions
- AI security: LLM prompt injection, agent tool abuse, MCP security
- Compliance: MiCA, DORA, VARA, ISO 27001

### Sherlock
- Judging: expert judges evaluate severity + validity
- Duplicate splitting: same root cause = split prize (fair)
- Severity: HIGH = direct fund loss, MEDIUM = conditional, LOW = best practice
- Check trust assumptions FIRST (don't report "admin can rug")

### Hacken
- DOUBLE COVERAGE: two senior auditors in parallel (fewer blind spots)
- HackenProof: $5-7 fee, duplicate = $0 (fee lost)
- Monitoring: Extractor (24/7 AI detection + auto-pause)
- Compliance: MiCA, DORA, VARA

## Red Team Practice (Monetrix — 6 attack paths)

### PATH 1: Operator Key Compromise → CRITICAL
- Operator has delay=0, no timelock, no multi-sig
- keeperBridge drains ALL vault USDC to L1 in <1 minute
- Mitigation gap: no amount limits, no multi-sig

### PATH 2: Governor Key Compromise → HIGH
- 24h timelock mitigates (community reaction time)
- emergencyRawAction sends arbitrary data to HyperCore
- If guardian also compromised → game over

### PATH 3: Reentrancy → FALSE POSITIVE
- Aderyn flagged 13 instances, but all have nonReentrant modifier
- Aderyn doesn't check for modifier context

### PATH 4: Oracle Manipulation → MEDIUM (griefing only)
- HyperEVM precompiles (0x801, 0x807, 0x808, 0x811)
- Manipulation blocks yield (Gate 3), doesn't enable theft

### PATH 5: Social Engineering → CRITICAL (most likely)
- Drift Protocol: $285M via 6-month DPRK infiltration
- Fake trading firm identity, in-person meetings, blind-signing
- 88% of losses from operational failures

### PATH 6: Supply Chain → HIGH
- Axios npm: 600K installs compromised in 3 hours
- Mini Shai-Hulud: 1000+ malicious npm packages
- Crypto frontends, signing servers, oracle relayers all use npm

## Updated IRONCLAW Pipeline (8 firms integrated)

```
Step 0: Security Spec (CD) — actors, trust model, invariants, state machine
Step 1: Recon + Solodit check (Cyfrin) — known patterns for protocol type
Step 2: Semgrep + Slither + Aderyn (ToB + Cyfrin) — automated triage
Step 3: Medusa + Echidna fuzz (ToB) — invariants + coverage reports
Step 4: Manual review — specialist depth (Spearbit)
Step 5: Red team — think like attacker (Halborn)
Step 6: Formal verification (Quantstamp + Certora)
Step 7: Report — CD + Sherlock format
Step 8: Post-audit monitoring (Hacken)
```

## Q2 2026 Attack Trends (Quantstamp Security Beat)

1. Social engineering > code exploits (Drift $285M, Humanity $32M)
2. Supply chain attacks exploding (Axios, Mini Shai-Hulud, Vercel)
3. AI agent attacks emerging (prompt injection +32%, Copilot RCE)
4. Cross-chain bridges still highest risk (Kelp $293M via LayerZero)
5. Zero-days in infrastructure (Linux kernel, Fortinet)
