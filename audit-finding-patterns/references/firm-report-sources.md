# Public Audit Report Sources + Bulk-Extraction Workflow

Where to get real, validated audit findings to study (all public, no login), and how
to mass-extract them into a studyable knowledge base. Used to build a 351-report /
6,500+-finding corpus across 8 firms.

## Public report repos (no auth)

| Firm | Source | Count | Notes |
|------|--------|-------|-------|
| Sigma Prime | `github.com/sigp/public-audits` | 146 PDFs | Richest DeFi source. `reports/<project>/*.pdf`. Aave, EigenLayer, Chainlink, Rocket Pool, Term Finance, Taiko, Symbiotic, Optimism, Berachain, etc. |
| Halborn | `github.com/HalbornSecurity/PublicReports` | 190 Solidity + many more | Under `Solidity Smart Contract Audits/`. Also CosmWasm, Move, Solana, Substrate, ZK dirs. |
| Trail of Bits | `github.com/trailofbits/publications` → `reviews/` | many PDFs | e.g. `2024-07-uniswap-v4-core.pdf`. |
| OpenZeppelin | `github.com/OpenZeppelin/openzeppelin-contracts` → `audits/` | PDFs | `2026-02-v5.6.pdf` etc. |
| Code4rena | `github.com/code-423n4/<contest>-findings` | per-contest | `report.md` (curated) + `data/*.md` (raw warden submissions). |

## Access patterns that work / don't

- ✅ `raw.githubusercontent.com/<org>/<repo>/master/<path>` — direct PDF download, no key.
- ✅ GitHub contents API `api.github.com/repos/<org>/<repo>/contents/<dir>` — list dir, returns name+type. No key needed for public (rate-limited ~60/hr unauth).
- ✅ `git clone --depth 1` for whole repos (sigp/public-audits, c4 findings).
- ❌ Immunefi blog — Cloudflare-blocked, cannot scrape.
- ❌ Solodit — needs login for deep findings.
- ❌ Spearbit — NO public reports (only `spearbit/armory` educational repo).
- ❌ Quantstamp / Zellic — no public report repo found.
- ⚠️ Sherlock `/api/contests` returns contest metadata only, NOT finding bodies.

## Bulk-extraction workflow (PDF → findings)

PDFs are binary; `read_file`/`grep` won't work. Use pymupdf (`pip install pymupdf`, import as `fitz`):

```python
import fitz, os
doc = fitz.open(path)
text = "".join(p.get_text() for p in doc)
doc.close()
# Extract finding titles: scan lines for severity/attack keywords
for line in text.split('\n'):
    l = line.strip()
    if 15 < len(l) < 160 and any(w in l.lower() for w in
        ['can ','could ','missing ','incorrect ','lack ','potential ','allow',
         'drain','loss','fail','bypass','reentran','overflow','unauthorized',
         'front-run','manipulat','inflation','oracle','liquidat']):
        print(l)
```

Halborn filenames are opaque when downloaded by hash; map md5(filename)[:12] back to the
original name from the contents-API listing to recover project names.

## Download at scale (avoid `&` backgrounding — Hermes blocks it)

Sequential `while read` loop with per-file `curl --max-time 10`, batched 50 at a time:

```bash
BASE="https://raw.githubusercontent.com/HalbornSecurity/PublicReports/master/Solidity%20Smart%20Contract%20Audits"
tail -n +2 list.txt | head -50 | while IFS= read -r file; do
  [ -z "$file" ] && continue
  encoded=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))" "$file")
  out=$(echo "$file" | md5sum | cut -c1-12)
  curl -sL --max-time 10 "$BASE/$encoded" -o "out/${out}.pdf"
done
```

URL-encode filenames (they contain spaces) via `urllib.parse.quote`. Do NOT use shell
`&` for parallelism — the terminal tool rejects it; run sequential batches instead.

## Halborn recurring-pattern frequency (from 190 reports, 5,913 findings)

```
1. Missing zero address check          ~40% of reports
2. Missing reentrancy guard            ~35%
3. Floating pragma                     ~30%
4. Unchecked transfer return values    ~25%
5. block.timestamp usage               ~20%
6. Owner can renounce ownership        ~15%
7. Division before multiplication      ~10%
8. Inflation attack on empty vaults    ~8%
9. Oracle staleness/manipulation       ~8%
10. Flash-loan voting manipulation     ~5%
```

These low/mid patterns are noise for bug-bounty payout (most platforms reward Medium+
only) but useful as a completeness checklist. The HIGH/CRITICAL signal lives in patterns
7–14 of the main SKILL.md (upgrade gaps, rounding-to-zero, context leak, liquidation
failure, inflation attack, internal≠external balance, cross-chain replay, gov manipulation).
