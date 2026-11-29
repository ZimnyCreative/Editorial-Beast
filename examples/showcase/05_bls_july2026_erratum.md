# Erratum & Self-Audit — Flagship #5 (`05_bls_july2026_double_reversal_columnist.md`)

**Date:** 2026-11-29  
**Subject Essay (Preserved Sealed & Unmodified):** `examples/showcase/05_bls_july2026_double_reversal_columnist.md`  
**Audit Mechanism:** Automated `$0.00` pre-publication copy-desk (`frontier redline` schedule-vs-completion lint + sentence-span Editor's X-Ray) run against `examples/corpus_bls_2026_oct/` and `examples/showcase/bls-2026-oct/`.

---

## Summary of Corrections

Flagship #5's central thesis—that July 2026's `-23,000 -> +21,000 -> -10,000` nonfarm payroll double-reversal stays inside the Bureau of Labor Statistics' `±122,000` 90-percent confidence interval—**holds intact**. However, our deterministic M14-C self-audit identified **two provenance slips in Paragraph 5** that would not survive a hostile copy-desk check:

### 1. Schedule-vs-Completion Tense Slip (Paragraph 5, Sentence 2)

- **Original sealed text (¶5):**
  > *"On August 28, 2026, the Bureau published its preliminary annual benchmark estimate anchored to March counts from the Quarterly Census of Employment and Wages, derived from state unemployment insurance tax filings, yet official monthly payroll series are not updated from that preliminary notice."*
- **What the local corpus actually supported:**
  - The three-release corpus (`examples/corpus_bls_2026_oct/`) contains the July, August, and September 2026 Employment Situation releases (`01..03`). Its only mention of August 28, 2026 is the prospective announcement inside the **August 7, 2026** release (`01_employment_situation_july_2026_payroll_release.txt`, lines 157–163, `[S001:L162]`):
    > *"At 10:00 a.m. (ET) on August 28, 2026, the Bureau of Labor Statistics (BLS) **will publish** the preliminary estimate of the upcoming annual benchmark revision to the establishment survey data."*
  - Neither the September 4 nor October 2 Employment Situation releases in that corpus reprint or verify the August 28 preliminary benchmark release itself. Converting a future-tense schedule notice (`will publish`) into past-tense completion (`published`) without ingesting the August 28 release overstates what the local dossier proves.
- **Authentic Primary Source Clarification:**
  - The actual BLS Preliminary Benchmark Revision notice for August 28, 2026 is published separately by BLS at `https://www.bls.gov/web/empsit/prebmk_08282026.htm` (and documented alongside BLS's annual benchmark methodology at `https://www.bls.gov/web/empsit/cesbmart.htm`).
- **Corrected wording for future editions:**
  > *"BLS scheduled its preliminary annual benchmark estimate for August 28, 2026 (`bls.gov/web/empsit/prebmk_08282026.htm`), anchored to March counts from the Quarterly Census of Employment and Wages (`[S001:L162]`); official monthly payroll series are not updated from that preliminary notice (`[S001:L164]`)."*

### 2. Uncited Precision Statistic & Dropped Qualifier (`0.2 percent`, Paragraph 5, Sentence 3)

- **Original sealed text (¶5):**
  > *"...when the January 2027 Employment Situation release re-anchors the series, an annual adjustment that has averaged 0.2 percent of total nonfarm employment over the prior decade."*
- **What the audit caught:**
  1. **Zero inline attribution:** Paragraph 5 contained zero `[S00x]` citations for the `0.2 percent` statistic (triggering Editor's X-Ray `Unsourced Assertion` and `redline` `UNSOURCED_NUMERIC_ASSERTION`).
  2. **Dropped technical qualifier:** The BLS technical note in all three releases (`[S001:L1064]`, `[S002:L1031]`, `[S003:L1030]`) specifies **absolute average**, not signed average:
     > *"The absolute average benchmark revision for total nonfarm employment over the prior 10 years is 0.2 percent."*
- **Corrected wording for future editions:**
  > *"...an annual benchmark adjustment whose absolute average over the prior 10 years is 0.2 percent of total nonfarm employment (`[S003:L1030]`)."*

---

## Closed-Loop Self-Learning Action Taken

Rather than silently editing the sealed Flagship #5 specimen (whose SHA-256 remains byte-identical), Editorial Beast logged both defect classes (`schedule_vs_completion_tense` and `unsourced_numeric_assertion`) into its SHA-256 hash-chained `editorial_lessons.jsonl` self-learning ledger. Subsequent runs automatically inject both counter-rules into the Revision Desk prompt and escalate repeats to a hard `SPIKE` block.
