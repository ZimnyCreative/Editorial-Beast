# Standalone Cross-Lab Blind Cold-Read & Known Galley Defects — Flagship #6

- **Subject Essay (Unedited Automated Galley):** `examples/showcase/06-bls-dissent-correction/draft.md` (*Late Filers Acquitted the Sample, Not the Baseline*)
- **Subject `draft.md` SHA-256:** `5eb8696a3e9c761ddada6608f6a9b32ac4ce720fd366b30659a4fb385c903326`
- **Reviewer:** Standalone Anthropic `claude-sonnet-5-5` (`--effort high`, `--mode judge --kind judgment`, tool-free blind read stripped of `PRIVATE DRAFT` banner and `Sources & Provenance` footer)
- **Transcript SHA-256:** `4f1af1a0cc1be63b8d71bb549d28695242a433b65b60d9b7a51f1a5efbf01b33`
- **Date (UTC):** `2026-11-29T09:01:26Z`

## Blind Cold-Read Scorecard

| Axis | Score |
| --- | --- |
| 1. Opening Hook & Clarity | **5.0 / 10** |
| 2. Polemical Voice & Cadence | **5.5 / 10** |
| 3. Intellectual Honesty & Steelmanning | **5.5 / 10** |
| 4. Analytical Rigor & Precision | **3.5 / 10** |
| **5. Overall Cold-Read Score** | **4.5 / 10** |

## Verbatim Blind Reviewer Notes

**Strengths:** The best move is an open retraction. You state the earlier test, report that it failed, withdraw the thesis, and admit that September cleared by only 1,000 jobs. The main revision arithmetic adds up: 165 + 84 = 249, the May–August changes reconcile, and the –79/–178/+99 benchmark split works. Separating sample completion from reconciliation to administrative counts is a worthwhile idea. "Sample finality arrives in sixty days; universe truth waits until winter" is a memorable line, although its timing is wrong for the months at issue.

**Criticisms:** The surviving thesis rests on a calendar error. A March 2026 benchmark published in February 2027 cannot reconcile August–October hiring to universe counts. The piece also calls the autumn sample complete when, among those months, only August is final. It dismisses the minimalists' best objection, that the benchmark window closed before autumn, without answering it. A 178,000 preliminary gap at March says nothing by itself about the size or direction of autumn error. The "minimalists" are unnamed, and the claim that they treat survey levels as "settled truth" goes beyond the position you give them. The opening is badly overloaded, with a first body sentence that is nearly unreadable. Later paragraphs read like a technical memo with periodic slogans. I would not run this without a structural rewrite.

## Known Factual, Attribution & Analytical Errors in the Unedited `PRIVATE DRAFT`

Flagship #6 is preserved **unedited** (`PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW ONLY — NOT PUBLISHED`) so readers and judges can inspect both what the deterministic pipeline proved (`verify_m14.py --offline --json`: live Keenable gather + monitors, `Decimal` falsifier verification, `EditorialMemory` reversal `dissent -> retraction`, `0` learned-redline repeats, `"0.2 percent absolute average"` preservation, deterministic zero-JS X-Ray broadsheet, and `$0.00` offline replay) **and** the real factual/attribution errors that still slipped past the `50/50` internal voice score and automated copy-desk checks (caught by cross-lab Claude review):

1. **Unsupported actor cited to BLS (`draft.md:7`, `:11`, `:15`):** Attributes an argument by "Strict benchmark minimalists" (originating as a synthetic Stage 3 red-team steelman in `editorial_memo.md`) to `[S002]`, which contains no such group; opening/closing market-pricing lines ("Families budgeting paychecks...", "borrowers and rate-setters are pricing...") also go beyond corpus evidence.
2. **False `"three consecutive releases"` & bundled revision causes (`draft.md:9`):** Calls August 7, October 2, and November 6 "three consecutive releases," omitting the early-September release (`S004:L7` records +11,000 June / +44,000 July on Sept 4); also attributes monthly revisions solely to late-filing respondents without noting recalculated seasonal adjustment factors (`S003:L149-151`).
3. **Benchmark window & completion mismatch (`draft.md:5`, `:11`, `:15`; `memory_live/positions.jsonl:2`; `editorial_memo.md:9`, `:41`):** Combines the March 2026 final benchmark (due Feb 2027, covering March 2025–March 2026) with subsequent Q3–Q4 2026 QCEW counts to test August–October 2026 gains, and loosely implies the autumn sample is complete even though September has had only one revision and October none.
4. **Scope, direction & method phrasing slips (`draft.md:7`, `:11`, `:13`):** Sets October's `159,000` *private* gain directly beside `S005`'s `~60,000` *total nonfarm* expectation; phrases the `-178,000` preliminary benchmark revision (universe minus CES, meaning CES ran preliminarily *above* the tax count) as "178,000 private-sector jobs sit missing"; and adds "until annual benchmarking" to the birth-death description without `S003` using that phrasing or detailing how closed units receive the surviving-sample trend.
5. **Spliced `S006` tally and `S005` quote (`draft.md:7`):** Merges First Trust's `249,000` net addition (`[S006]`) with Fiscal Lab's verbatim quote `"All three of these estimates now indicate significant labor market strength."` (`[S005]`) under one generic `"Commentators"` subject, obscuring that in `S005` `"all three"` refers to October's estimate and the revised August and September estimates rather than `165,000`, `84,000`, and `249,000`.

## Editorial Transparency Disclosure

We publish this unedited `$0.2692` live `gemini-4-carbon` galley alongside this documented defect inventory rather than hand-editing model prose or disguising automated errors as publication-ready journalism. General copy-desk prompt refinements in `frontier/pipeline.py` and a dot-leader ASCII table parser fix in `frontier/corpus.py` preceded this final live run; secondary open-web sources also report different October 2026 consensus forecasts (`~60,000` in `S005` vs `70,000` in `S006`, disclosed in `TRIAL_MANIFEST.json`). The contrast between the green automated mechanics and the five documented galley defects above is the concrete reason Editorial Beast stamps every packet `PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW ONLY`.
