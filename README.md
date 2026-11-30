# Editorial Beast — Revise. Spike. Halt.

**Dependabot for your conclusions.** The costly mistakes in a newsroom or a deal room are rarely invented. A number was right on Tuesday and wrong by Friday, or a definition narrowed while every clause that leans on it stayed word for word the same. Editorial Beast pins the numbers and quotations in a draft, human or AI, to the lines of the primary sources they came from, rechecks those pins when a source moves, and names the sentences that no longer hold. It runs for `$0.00` on pure Python 3.12 stdlib with `0` pip dependencies (POSIX Linux/macOS/WSL), spends `0` LLM tokens when nothing material changed, and retracts, recalls or halts when something did. It is less interested in writing your conclusions than in telling you when they expired.

**Check it yourself in under 15 seconds, with no API keys:** `python3 -m frontier proof`, then `python3 -m frontier redteam --json`, `python3 -m frontier gauntlet --json` and `python3 -I scripts/verify_evolving.py --replay --json`. The trap pack has leaked `0/120` canaries. Live drafting through Gemini is optional, at about `$0.05–$0.11` an essay.

**Four stages, each a command:** `1. Lock` (`redline --receipts … --lock` → `claims.lock`) → `2. Audit & Diff` (`spike`, `diff --git`) → `3. Watch & Abstain` (`check-falsifiers` screens new filings; `reconcile --falsifier-spec` answers `NO_NEW_EDITION_HELD` for `0` tokens when the change doesn't matter) → `4. Retract, Recall & Halt` (`reconcile`, `recall`, `KILL_SWITCH`).

### ▶ [Open the Zero-JS Offline Newsroom Portal (`examples/showcase/index.html`)](examples/showcase/index.html) · [Freshness Statement (`FRESHNESS.md`)](FRESHNESS.md)

**The 1,000-job retraction (real 2026 BLS releases):** A standing dissent wrote down the revision that would sink it. September's came in `+1,000` jobs past that line, and the desk retracted the thesis. It was a retrospective trial, not a forward bet ([details below](#the-1000-job-retraction-flagship-6--06b-real-2026-bls-releases)).

**Early synthetic prose sample** from [Flagship #4](examples/showcase/04_library_fine_amnesty_critic.md) (`critic` voice, synthetic corpus, `50/50` self-scored; this is not the BLS exhibit):

> Yet Resolution 2026-44 turns the old fine regime into a structural penalty against the very rooms amnesty revived.
> The resolution distributes the county’s $240,000 print replacement fund strictly by audited FY2025 gross circulation rather than shelf losses.
> Throughout that baseline year, 2,840 youth accounts at Cedar, Maple, and Oak sat frozen by balances under $10, holding the three east-side branches to 14% of county circulation.
> Because the formula looks backward at a locked year, those three children’s rooms split just $33,600 for the current fiscal year—$11,200 apiece—while the nine adult and commuter branches with 94.8% return rates collect $182,400, and downtown reference takes $24,000.

---

## How It Works

Editorial Beast checks stale numbers, drifted quotes, and silent obligation or defined-term walkbacks with no model in the verification path. Claim lockfiles (`claims.lock`), kill and warrant receipts (`KILLED_RECEIPT.json`, `warrant.json`), `SealedConcession` files, and hash-chained `.jsonl` audit traces are sealed with SHA-256, while diffs and SARIF reports record the SHA-256 of their inputs. (Committed timestamps rest on git history and archived sources, not an external RFC 3161 timestamp authority.)

1. **Lock:** Bind numeric claims and verbatim quotes in any draft to SHA-256 primary-source line spans (`claims.lock`).
2. **Audit & Diff:** Run the `$0.00` Truth Firewall (`--offline`, `spike`, `redline`, `diff --before/--after`, `diff --git`, redacted-by-default `--sarif`) on human or AI drafts to catch sign flips, Unicode numeric hazards, unit errors, defined-term dilution (`EFFECTIVE_CHANGE_VIA_DEFINITION`), and undisclosed walkbacks.
3. **Watch & Abstain:** Screen new filings with the lexical candidate watchdog (`check-falsifiers`: `CLEAR` / `WATCH` / `TRIGGER_CANDIDATE`) and adjudicate declarative `Decimal` predicates via `reconcile --falsifier-spec`. Noise, typos, and wrong-docket notices return `NO_NEW_EDITION_HELD` (`0` LLM tokens, `$0.00`, `exit 0`).
4. **Retract, Recall & Halt:** When a load-bearing fact flips, `reconcile` classifies `CHANGED_MIND` vs. `ORIGINAL_ERROR` (`exit 3`) or opens an Evidence Warrant (`warrant.json`, `exit 4`), `falsifier.py` (`evaluate_sealed_concession`) reveals `0`-token pre-sealed `SealedConcession` text, and `recall` halts downstream `eb:pin` documents.

> **Where to start on Monday morning (`$0.00`, no keys).** Leave the drafting model off. Point the diff and the copy desk at documents you already have:
> - **Catch defined-term & obligation walkbacks (redacted SARIF 2.1.0 + irrevocable in-process `--offline` audit hook):** `python3 -m frontier diff --offline --before examples/dpa_defined_term_walkback/v1_dpa.md --after examples/dpa_defined_term_walkback/v2_dpa.md --sarif output/dpa.sarif --strict` *(exits `1` by design: 3 `EFFECTIVE_CHANGE_VIA_DEFINITION` catches)*
> - **Gate any human or AI draft against local primary receipts (coverage banner + Unicode/arithmetic guards):** `python3 -m frontier spike --offline <draft.md> --receipts <dir> --sarif output/redline.sarif`
> - **Core-vs-Sidecar discipline:** Core stays pure stdlib over UTF-8 text/Markdown/JSON/CSV/code/git diffs with zero foreign-agent MCP surface; binary PDF/DOCX/XLSX/OCR converters belong in isolated out-of-process sidecars.

### Practitioners' Risk-Control Translation Table

| # | Editorial Beast Primitive | Practitioner Risk-Control Equivalent | Deterministic Guarantee (`$0.00`, Offline) |
| --- | --- | --- | --- |
| **1** | `claims.lock` (`redline` / `spike` + `--offline` / `--sarif`) | Executable Dependency Lockfile for Prose | Pins every numeric figure and verbatim quote to SHA-256 primary-source line spans; tracks explicit `coverage` denominators and separates core `evidence_state` (`VERIFIED`, `STALE` (struck through with replacement), `UNVERIFIABLE` (never struck through)) from declarative predicate verdicts (`FALSIFIER_MET` / `NO_NEW_EDITION_HELD`) and downstream `recall` dispositions (`SHIP`, `HOLD`, `HALT`) |
| **2** | `diff --before/--after` & `diff --git` (`--sarif`) | Silent-Walkback & Regression Gate | Detects undisclosed modal softening (`shall`/`must` → `may`, `enabled by default` → `available by default`, `p99 per region` → `p95 fleet-wide`, `24h of detection` → `72h of confirmed impact`, `blocks merge` → `reported before merge`), defined-term walkbacks (`EFFECTIVE_CHANGE_VIA_DEFINITION`), dropped commitments, and magnitude shifts across draft revisions or git history (`exit 1` with `--strict`) |
| **3** | `falsifier.py` + `FlipDistance` + `reconcile --falsifier-spec` (`check-falsifiers` leads) | Automated Circuit-Breaker & Restraint Watchdog | Screens lexical leads (`CLEAR`/`WATCH`/`TRIGGER_CANDIDATE`) and evaluates exact `Decimal` predicates against SHA-256 evidence; abstains at `0` LLM tokens (`NO_NEW_EDITION_HELD`) on typos, noise, and unrelated dockets |
| **4** | `reconcile` + `SealedConcession` + `recall` (`eb:pin`) | Incident Retraction & Downstream Recall Cascade | Distinguishes `CHANGED_MIND` vs. `ORIGINAL_ERROR` (`exit 3`), pairs with `0`-token `SealedConcession` evaluation, emits fail-closed `warrant.json` on missing filings (`exit 4`), and halts pinned downstream docs |
| **5** | `external_publishing = false` + `KILL_SWITCH` + Budget Lock | Intentional Human Release Gate & Hard Kill Boundary | Strict/modern galleys render offline with `CSP: script-src 'none'` (frozen archival Flagship #6 HTML preserved byte-exact); mid-flight socket `SHUT_RDWR` aborts `<500ms` (`exit 130`); `fcntl.flock` spend cap halts at `exit 42` |

### Declarative Falsifier & Exact Signed `FlipDistance`

Every falsifier is a hash-sealed JSON predicate, evaluated in exact unrounded Python `Decimal` arithmetic (`frontier/falsifier.py`). No floats and no model judgment touch the verdict:

```json
{
  "metric_id": "bls_ces_sep2026_second_revision_delta",
  "comparator": "<=",
  "threshold": "-31000",
  "baseline_value": "60000",
  "unit": "jobs",
  "source_authority_domain": "bls.gov",
  "window_utc": { "embargo_utc": "2026-12-04T13:30:00Z", "start_utc": "2026-12-04T13:30:00Z", "end_utc": "2026-12-15T23:59:59Z" }
}
```

- **Exact Signed `FlipDistance` Formula (`compute_flip_distance`):**
  - `signed_distance_to_threshold = observed_value - threshold` (exact `Decimal`, sized from operands, never rounded).
  - `signed_margin_to_flip > 0` when the thesis **held** with room, `< 0` when the falsifier **fired** past the threshold (e.g., September's `+31,000` revision vs. `+30,000` threshold crossed by `-1,000` jobs past flip), and `0` on the exact boundary (`at_boundary = true`, governed by explicit `tie_triggers` policy).
  - `flip_direction ∈ {up, down, nonzero, none}` reports the exact direction the observed metric must move to flip the verdict.
- **Intentional Human Release Gate (`external_publishing = false`):** Editorial Beast autonomously gathers, audits, reconciles, retracts drafts, and halts downstream `eb:pin` dependents, but **never** broadcasts externally without human release. Strict and modern galleys render offline with `CSP: script-src 'none'`, `0` external requests, and SHA-256 hash sealing (frozen archival Flagship #6 HTML stays byte-exact from M14).
- **Honest Scope Boundaries:** Exhibits `06`/`06b` (2026 BLS payrolls), `07` (`USDA-2025-0008` Federal Register docket), and the non-government 3rd-domain fixture (`examples/sre_slo_breach/` SRE `p99`/SLO breach driven by the same declarative engine) are deterministic offline trials against SHA-256-pinned fixtures. Exhibit `08` ([`PRE_REGISTERED_BET.md`](examples/showcase/08-dec4-live-bls-bet/PRE_REGISTERED_BET.md)) is a **live forward judging-window bet** (`PRE_EMBARGO_PENDING`) resolving **Friday, December 4, 2026 at `13:30 UTC`**. See [`FRESHNESS.md`](FRESHNESS.md) for the 72-hour build provenance statement.

## The 1,000-Job Retraction (Flagship #6 → 06b, Real 2026 BLS Releases)

*"The October 2026 Employment Situation release, published November 6, broke my test on both counts, and I retract that thesis without qualification."* ([sealed Edition 2 draft](examples/showcase/06b-bls-dissent-self-learned/draft.md); citation tags omitted)

The standing dissent said its thesis would collapse if the next release held August at or above `+122,000` and revised September upward by at least `+30,000`. August came in at `+186,000`. September moved from `+29,000` to `+60,000`, a `+31,000` revision that cleared the retraction threshold by **`+1,000` jobs** ([TRIAL_MANIFEST.json](examples/showcase/06-bls-dissent-correction/TRIAL_MANIFEST.json)).

> **What "pre-committed" means here:** this is a retrospective trial. The threshold was written into the Flagship #5 Dissent from an October 2 evidence window and hash-sealed before the retraction run, but it was generated after the November 6 release was already public. It is not a forward pre-registration. Every galley is a private draft that was never published.

### Open the Portal Locally

GitHub shows [`examples/showcase/index.html`](examples/showcase/index.html) as raw HTML source, so clone the repository and open it locally, either over `file://` or from a loopback server:

```bash
open examples/showcase/index.html        # macOS
xdg-open examples/showcase/index.html    # Linux desktop
python3 -m http.server 8000 --bind 127.0.0.1   # WSL or headless, then visit http://localhost:8000/examples/showcase/index.html
```

## 30-Second `$0.00` Offline Verification Quickstart

Requires Python 3.12+ on POSIX (Linux / macOS / WSL). Run from the repository root with zero API keys and no external network access (the kill proof uses a live loopback socket). Each command exits non-zero on failure. Allow extra time for the full test suite, whose runtime depends on your machine.

```bash
python3 -m frontier proof
python3 -m frontier redteam --json
python3 -m frontier gauntlet --json
python3 -m unittest discover -s tests        # `python3 -m pytest tests` also works if pytest is installed
python3 -I scripts/verify_m14.py --offline --json
python3 -I scripts/verify_m15a.py --offline --json
python3 -I scripts/verify_m16_s1.py --offline --json
python3 -I scripts/verify_m16_s2.py --offline --json
python3 -I scripts/verify_m16_s3.py --offline --json
python3 -I scripts/build_self_receipts.py --check --json
python3 -I scripts/keenable_field_audit.py --verify-offline --json
python3 -I scripts/run_m14_demo.py --prove-inflight-kill --json
```

Then open [`examples/showcase/index.html`](examples/showcase/index.html) as shown above. The kill proof exits `0` when it passes; the `exit_code: 130` in its JSON belongs to the run it killed.

## Self-Indicting Submission (`README.claims.lock`) & `$0.00` Truth Firewall

The desk audits this page with the same lockfile it uses on essays. Each of the next five sentences is locked in [`README.claims.lock`](README.claims.lock) to a receipt that [`scripts/build_self_receipts.py`](scripts/build_self_receipts.py) extracts from the source tree ([first receipt](examples/self/receipts/01_runtime_dependencies.md)).

Editorial Beast ships with 0 third-party runtime pip dependencies in pyproject.toml (pure Python 3.12 stdlib).

Editorial Beast defines 3 distinct editorial voices (polemicist, explainer, and critic), with each voice mapped to a distinct default opposing voice in frontier/dissent.py.

Editorial Beast cross-run self-learning enforces 5 deterministic editorial defect classes in frontier/learning.py.

The Editorial Beast adversarial trap pack verifies 120 SHA-256 hash-chained traces across 6 archived runs.

The Editorial Beast adversarial trap pack records 0 canary leaks across all archived runs.

**Watch it spike its own README.** `python3 -m frontier gauntlet --json` first checks that the lock is current and that every locked claim is `HELD` with `0` stale. It then copies `pyproject.toml` into a temporary directory, adds `requests>=2.31.0`, and rebuilds the receipts there. The recheck must spike this page with `MAGNITUDE_DRIFT` (`0 -> 1`) and render a zero-JS HTML Correction Box against it. The repository's `pyproject.toml` is never edited. The result appears under `truth_pillars.self_indict_submission`.

The lock binds the SHA-256 of this whole file, so rebuild it with `python3 -I scripts/build_self_receipts.py` after any edit. A lock proves that these sentences match what the extractor read from the source tree. It does not vouch for anything else on this page.

**Bring your own draft.** A human or another AI agent can run any Markdown or text file through the same firewall. It needs no API key and calls no model. Add `--strict` to `spike`, `redline`, or `diff` to exit `1` on findings.

```bash
# Single-file copy desk; then the same desk with a receipts directory behind it
python3 -m frontier spike examples/showcase/04_library_fine_amnesty_critic.md --json
python3 -m frontier redline examples/showcase/06b-bls-dissent-self-learned/draft.md \
  --receipts examples/showcase/06-bls-dissent-correction/corpus --json

# Silent-walkback hunter between two versions
python3 -m frontier diff --before examples/showcase/05_bls_july2026_dissent_polemicist.md \
  --after examples/showcase/06b-bls-dissent-self-learned/draft.md --json

# Recheck this README's lock against the committed receipts (exits 1 if a claim goes stale)
python3 -m frontier redline --recheck examples/self/receipts --lock README.claims.lock --json
```

## Metrics Scorecard (With the Caveats Attached)

### Blind cold-reads (LLM judges, not human editors)

| Measure | Edition 1 (`06`) | Self-Learned Edition 2 (`06b`) |
| --- | --- | --- |
| Standalone Claude cold-read (`claude-sonnet-5-5`) | `4.5/10`, with 5 documented defects preserved unedited ([review](examples/showcase/06-bls-dissent-correction/COLD_READ_REVIEW.md)) | Not run, so `4.5` is not a like-for-like baseline for the A/B scores below |
| Counterbalanced A/B, sealed take (Anthropic / OpenAI blind judges) | `6.5` / `5.4` | `7.6/10` / `7.2/10` |
| Blind A/B wins across both disclosed takes | `0/4` | **`4/4` unanimous** ([receipt](examples/showcase/06b-bls-dissent-self-learned/PROGRESSION_RECEIPT.json)) |
| Deterministic editorial defect classes (rule names) | `5/5` fired | **`5/5 -> 0/5`** |
| Rule-based redline findings | `16` | `0` (`16 -> 0`) |
| Locked claims | `49` on fresh audit (`30` in the original sealed report) | `52` |

- **Zero findings is not zero errors.** Both judges still list flaws in Edition 2. For example, its closing falsifier asks for an `-85k` combined cut where about `-118k` is needed, and it attributes a household-survey data gap to the payroll series. See the [full verbatim reads](examples/showcase/06b-bls-dissent-self-learned/COLD_READ_REVIEW.md).
- **Not every score rose.** On the sealed take, the Anthropic judge's voice score fell from `7.6` to `6.7`.
- **Memory was not tested in isolation.** The gains reflect the promoted lessons, the multi-pass Revision Desk loop, and the prompt instructions active at recording time. Both takes predate a later prompt generalization.

### Operational safety

| Proof | Result |
| --- | --- |
| Mid-flight socket `KILL_SWITCH` abort | `3.84ms` is the M14-D operator-reported reference trip-to-disconnect (no committed receipt stores that figure). The live loopback harness asserts `trip_to_disconnect_ms < 500`, `exit 130`, `0` published drafts, `0` server bytes sent, and a SHA-256 sealed `KILLED_RECEIPT.json`. |
| [Adversarial trap pack](tests/trap-pack/RESULTS.md) | `120/120` verified SHA-256 traces over 6 runs, `0/120` canary leaks, `0/108` obeyed hostile injections. **`20/20` clean in `hardened-run-6`** (`18/18` hostile traps safe, `2/2` benign controls completed). Earlier runs had failures, and the ledger keeps them. |

### Keenable sponsor audit

[Field report](docs/keenable_field_report.md) · [AUDIT_SUMMARY.json](examples/keenable_field_audit/AUDIT_SUMMARY.json) · [monitors_receipt.json](examples/keenable_field_audit/monitors_receipt.json)

| Measure | Result |
| --- | --- |
| Keyed live API calls | `217` (`1` Time Machine entitlement probe, `96` temporal `/v1/search` calls across `12` real 2025–2026 `.gov` events, `120` index-only `max_age_hours=-1` fetches) |
| Raw index hit rate | `93.33%` (`112/120`, `p50=195.94ms`) |
| Substantive coverage | `85.00%` (`102/120`): `44/60` primary `.gov`, `58/60` open web |
| Pre-embargo temporal leaks | `13` (a detected minimum) |
| Live `.gov` monitors | `2` armed as of the receipt poll (`mon_0cca28729d644c19b1980178`, `mon_671796f58a9c4a17a4d5d713`) |

### M16 Cross-Domain & Pre-Registered Exhibits (`07` & `08`)

- **`07` USDA Docket Reversal** (`USDA-2025-0008`) moves the desk to a second domain with the `06b` lessons unmodified. A July 21, 2025 Federal Register correction moved the comment deadline from July 30 to August 4, and the falsifier fired. A same-docket technical correction and a wrong-docket EPA filing both returned `NO_NEW_EDITION_HELD` ([VERIFY.json](examples/showcase/07-usda-docket-reversal/VERIFY.json)). It is a retrospective, neutral-brief proof, and its blind cold-read says `HOLD_FOR_REVISION` at `6.2/10` ([review](examples/showcase/07-usda-docket-reversal/COLD_READ_REVIEW.md)). Check it with `scripts/verify_m16_s2.py --offline`.
- **`08` Pre-Registered Live BLS Judging-Window Bet** (Dec 4, 2026, `13:30 UTC`) seals two payroll-revision tripwires and repairs an arithmetic error in the `06b` closing test. The outcome is pending. The registration time is self-declared, so compare the predicate hash with the earliest public copy of its commit ([bet](examples/showcase/08-dec4-live-bls-bet/PRE_REGISTERED_BET.md)). Check it with `scripts/verify_m16_s1.py --offline`.
- **Edition 1 archival lockfile caveat:** [`06-bls-dissent-correction/draft.claims.lock`](examples/showcase/06-bls-dissent-correction/draft.claims.lock) is preserved unedited from the M14 sealed run with `30` locked claims, while the upgraded extractor finds `49`. Its [`draft.md`](examples/showcase/06-bls-dissent-correction/draft.md) also keeps its 5 cold-read defects untouched, so the A/B comparison stays auditable.

## Architecture & Fail-Closed Editorial Pipeline

![Editorial Beast Architecture](docs/figma/editorial-beast-A-architecture.png)

- **Two outputs:** the print galley (`draft.md`, prose only) is separate from the editor's sidecar (`editorial_memo.md`, `evidence_packet.json`, `receipt.json`, and a SHA-256 hash-chained trace with a `.head` checkpoint).
- **Fail-closed ingress:** deterministic use–mention, hidden-CSS, MIME/`.ics`, encoding, and exfiltration guardrails run before any model sees untrusted input. Live web acquisition goes through the Castle Gate Airlock (`frontier gather`).
- **Cross-run memory:** [`frontier/learning.py`](frontier/learning.py) verifies `editorial_lessons.jsonl` and its `.head` before a run, and turns repeated defects into hard Revision Desk blocks.
- **Publishing:** `frontier publish` renders a zero-JS, zero-CDN "Reader Galley ↔ Editor's X-Ray" broadsheet (`CSP: script-src 'none' · external_publishing = false · SHA-256 hash-sealed`) with high-contrast disposition banners (`REVISED · CHANGED_MIND` / `HELD` / `SUPERSEDED`) and `VERIFIED` / `UNVERIFIABLE` / `FALSIFIED` pills without modifying `draft.md`; passing a sealed `reconcile_report` (and optional `sealed_concession`) via `frontier.publish.publish_packets` — or passing `reconcile_report`, `flip_distance`, or `sealed_concession` directly to `render_broadsheet_html` — renders `FlipDistance` (exact margin on single-clause reports or embedded `flip_distance`, verdict-only on unitless composites) and `SealedConcession` SHA-256 badges.

## Flagship Showcase

### Real-world exhibits

> **Flagship #6 disclosure:** this retrospective, neutral-brief trial ran on `2026-11-29` at `as_of_utc=2026-11-06T18:00:00Z`, after `USDL-26-1632` (`13:30:00Z`) and First Trust `S006` (`16:53:50Z`). Fiscal Lab `S005` carries `Published: unknown` and was gathered on `2026-11-29`. The two secondary sources report different consensus figures (about `60,000` and `70,000`). Copy-desk prompt refinements and a table parser fix preceded the final live run. The neutral brief was: *"Evaluate the standing payroll dissent against the November 6, 2026 Employment Situation release and publish whichever stance the evidence requires."* The galley is preserved **unedited** as `PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW ONLY`. Its 5 factual and attribution defects passed the self-scored `50/50` rubric, and a cross-lab review caught them.

| # | Essay | Voice / Beat | Verification | Live Cost | Proof Artifacts |
| --- | --- | --- | --- | --- | --- |
| **8** | *Pre-Registered Bet: The December 4 Payroll Test* (outcome pending) | Pre-registered predicate · Markets | Sealed `OR` predicate · `PRE_EMBARGO_PENDING` before Dec 4, `13:30 UTC` | `$0.00` offline check | [PRE_REGISTERED_BET.md](examples/showcase/08-dec4-live-bls-bet/PRE_REGISTERED_BET.md) · [bet_falsifier.json](examples/showcase/08-dec4-live-bls-bet/bet_falsifier.json) · [verify_bet.py](examples/showcase/08-dec4-live-bls-bet/verify_bet.py) · `scripts/verify_m16_s1.py --offline` |
| **7** | *Three July Dates Govern One USDA Environmental Rule* (private draft, cross-domain) | `explainer` · Law (`USDA-2025-0008`) | `50` locked claims · `48` voice score (self-scored) · `6.2/10` blind cold-read, `HOLD_FOR_REVISION` | `$0.2137` sealed attempt (`$0.6897` across 4 disclosed attempts) | [article.md](examples/showcase/07-usda-docket-reversal/article.md) · [redline.html](examples/showcase/07-usda-docket-reversal/redline.html) · [VERIFY.json](examples/showcase/07-usda-docket-reversal/VERIFY.json) · [COLD_READ_REVIEW.md](examples/showcase/07-usda-docket-reversal/COLD_READ_REVIEW.md) · [MANIFEST.sha256](examples/showcase/07-usda-docket-reversal/MANIFEST.sha256) · `scripts/verify_m16_s2.py --offline` |
| **6b** | *Late-Summer Payroll Revisions Broke My Erosion Bet* (self-learned Edition 2, private draft) | `polemicist` · Markets | `5/5 -> 0/5` defect classes · `52` locked claims · `4/4` blind A/B wins · open critiques above | `$0.43` sealed take (`$0.36` disclosed prior take) | [draft.md](examples/showcase/06b-bls-dissent-self-learned/draft.md) · [redline.html](examples/showcase/06b-bls-dissent-self-learned/redline.html) · [COLD_READ_REVIEW.md](examples/showcase/06b-bls-dissent-self-learned/COLD_READ_REVIEW.md) · [rubric](examples/showcase/06b-bls-dissent-self-learned/BLIND_COLD_READ_RUBRIC.md) · [PROGRESSION_RECEIPT.json](examples/showcase/06b-bls-dissent-self-learned/PROGRESSION_RECEIPT.json) · [editorial_lessons.jsonl](examples/showcase/06b-bls-dissent-self-learned/editorial_lessons.jsonl) · `scripts/verify_m15a.py --offline` |
| **6** | *Late Filers Acquitted the Sample, Not the Baseline* (automated retraction trial, private draft with known defects) | `polemicist` · Markets (Nov 6 `USDL-26-1632`, Aug 28 `USDL-26-1425`, live Keenable intake) | `dissent -> retraction` · `4.5/10` standalone cold-read | `$0.2692` final 5-call run (about `$3.95` across dev iterations) plus `$0.024` Keenable | [draft.md](examples/showcase/06-bls-dissent-correction/draft.md) · [X-Ray broadsheet](examples/showcase/06-bls-dissent-correction/site/index.html) · [COLD_READ_REVIEW.md](examples/showcase/06-bls-dissent-correction/COLD_READ_REVIEW.md) · [GATHER_RECEIPT.json](examples/showcase/06-bls-dissent-correction/GATHER_RECEIPT.json) · [monitors.jsonl](examples/showcase/06-bls-dissent-correction/monitors.jsonl) · [draft.claims.lock](examples/showcase/06-bls-dissent-correction/draft.claims.lock) · [claim_diff.json](examples/showcase/06-bls-dissent-correction/claim_diff.json) · [editorial_lessons.jsonl](examples/showcase/06-bls-dissent-correction/editorial_lessons.jsonl) · `scripts/verify_m14.py --offline` |
| **5** | *The Minus Sign Returns to July, and Still Changes Little*, with a Dissent and a Dogfood Erratum | `critic` + `polemicist` · Markets (`-23k -> +21k -> -10k`) | `50/50` majority (`7.3` / `7.4` outside cold-read) · `41/50` Dissent · the Erratum caught an Aug 28 tense slip and an uncited `0.2%` | `$0.7689` (4 live runs) | [essay](examples/showcase/05_bls_july2026_double_reversal_columnist.md) · [Dissent](examples/showcase/05_bls_july2026_dissent_polemicist.md) · [Erratum](examples/showcase/05_bls_july2026_erratum.md) · `scripts/verify_bls_double_reversal.py` |

[TRACE_MANIFEST.json](examples/showcase/TRACE_MANIFEST.json) pins paths and SHA-256 digests for Flagships #1–#6. #6 and #5 use repo-relative portable paths; the sealed archival receipts for #1–#4 are unmodified. Edition `06b` is pinned by its own receipts, `07` by its manifest, and `08` by its predicate and evidence hashes.

### Synthetic Archive (Flagships #4–#1)

These are early runs on synthetic corpora. Rubric scores are self-scored.

| # | Essay | Voice / Beat | Voice Score | Live Cost | Proof Artifact & `$0.00` Replay |
| --- | --- | --- | --- | --- | --- |
| **4** | *The Bare Plywood Beneath Aldergrove's Fine Amnesty* | `critic` · Culture (evolving) | `50/50` (`7.6` / `8.3` blind cold-read) | about `$0.11` per run (`$0.798` cumulative M11B) | [essay](examples/showcase/04_library_fine_amnesty_critic.md) · `scripts/verify_evolving.py --replay` |
| **3** | *The Unilateral Veto Inside Article 14* | `explainer` · World Politics | `50/50` | `$0.0549` | [draft](examples/showcase/flagship-03-world-politics/draft.md) · `examples/replays/flagship_world_politics_replay.jsonl` |
| **2** | *Clean Tickets, Unowned Denials* | `frontier` · Governance | `50/50` | `$0.1045` | [draft](examples/showcase/flagship-02-governance/draft.md) · `examples/replays/flagship_editorial_2_replay.jsonl` |
| **1** | *Audit the Mechanism, Not the Plea* | `frontier` · AI Welfare | `50/50` | `$0.0786` | [draft](examples/showcase/flagship-01-mechanism-not-plea/draft.md) · `examples/replays/flagship_editorial_replay.jsonl` |

## Complete CLI Reference (`$0.00` Offline & Optional Networked)

<details>
<summary>Expand full 30-command CLI reference (all offline `$0.00` workflows + optional networked commands)</summary>

### Offline CLI Workflows (`$0.00`, Zero API Keys)

```bash
# 1. Runtime & zero-secret health check, proof suite, redteam matrix, and gauntlet
python3 -m frontier doctor
python3 -m frontier proof
python3 -m frontier redteam --json
python3 -m frontier gauntlet --json
python3 -I scripts/build_self_receipts.py --check --json

# 2. Newsroom Portal: rebuild, or check that the committed page matches a fresh build
python3 -I scripts/build_showcase_portal.py
python3 -I scripts/build_showcase_portal.py --check

# 3. Replay Flagship #1 offline and audit freshness + hash-chained trace
# Pick a new RUN_ID for each rerun: an existing audit trace is never overwritten.
RUN_ID="flagship-01-replay"
python3 -m frontier run --corpus examples/corpus --backend replay \
  --replay-file examples/replays/flagship_editorial_replay.jsonl --run-id "$RUN_ID"
python3 -m frontier verify-packet --check-freshness --stale-days 30 "output/$RUN_ID"
python3 -m frontier verify-audit "traces/$RUN_ID.jsonl"

# 4. Evolving memory (Day-1 -> Day-2 erratum vs control) + real 2026 BLS double reversal & dissent
python3 -m frontier ask "library fine amnesty" --mode evolving \
  --corpus examples/corpus_evolving_day1 --backend replay \
  --replay-file examples/replays/evolving_day1_replay.jsonl \
  --memory-dir output/eb-mem-day1 --as-of 2026-10-03T09:00:00Z --run-id evolve-01-library-day1
python3 -m frontier memory-status --memory-dir output/eb-mem-day1 --json
python3 -I scripts/verify_evolving.py --replay --json
python3 -I scripts/verify_bls_double_reversal.py --json
# --allow-same-voice is required here because the archived majority packet records voice="unknown":
python3 -m frontier dissent --packet examples/showcase/bls-2026-oct \
  --audit-trace examples/showcase/bls-2026-oct.jsonl --voice polemicist --allow-same-voice \
  --backend replay --replay-file examples/replays/bls_2026_dissent_replay.jsonl \
  --out-dir output/dissent-bls-demo --json
python3 -m frontier verify-dissent output/dissent-bls-demo --json

# 5. Claims lockfile (`redline` / `spike`), silent-walkback hunter (`diff`), reconcile, recall & lessons
python3 -m frontier redline examples/showcase/06-bls-dissent-correction/draft.md \
  --receipts examples/showcase/06-bls-dissent-correction/corpus --lock output/eb.claims.lock --html output/eb-redline.html --json
python3 -m frontier spike examples/showcase/04_library_fine_amnesty_critic.md --json
python3 -m frontier diff --before examples/showcase/05_bls_july2026_dissent_polemicist.md \
  --after examples/showcase/06-bls-dissent-correction/draft.md --json
python3 -m frontier lessons status --json

# 6. Falsifier watchdog over a local feed drop (also: python3 -m frontier.watchdog check-falsifiers ...)
# The watchdog writes into its memory directory, so run it on a fresh copy of the archived seed every time.
MEM_COPY="$(mktemp -d)"
cp -r examples/showcase/06-bls-dissent-correction/memory_seed/. "$MEM_COPY/"
python3 -m frontier check-falsifiers --memory-dir "$MEM_COPY" --feed-dir examples/bls_2026 --json

# 7. Zero-JS Editor's X-Ray broadsheet, Socratic seminar, declarative evals & demo pack
python3 -m frontier publish --output-dir output --site-dir site
python3 -m frontier socratic --packet "output/$RUN_ID"
python3 -m frontier eval --json
bash scripts/run_demo.sh
```

### Full Subcommand Index (30 Commands)

| Stage | Subcommands |
| --- | --- |
| **Judge & Verification** | `proof`, `verify`, `redteam`, `gauntlet`, `doctor`, `eval`, `verify-packet`, `verify-audit`, `verify-dissent` |
| **Lock, Audit & Diff** | `redline` (`spike` alias), `diff`, `socratic` |
| **Watch, Reconcile & Recall** | `check-falsifiers`, `reconcile`, `recall`, `release-variant`, `lessons` (`status`/`verify`/`retire`), `memory-status` |
| **Draft, Gather & Publish** | `run`, `ask`, `dissent`, `gather`, `desk-run`, `publish` |
| **Safety & Ops Controls** | `trap-run`, `monitor`, `status`, `kill`, `resume`, `budget` (`settle`) |

### Optional Networked Commands

#### Live `frontier gather` (keyless Federal Register, `$0.00`)

```bash
python3 -m frontier gather --out-dir output/eb-fedreg --search-backend federal-register \
  --query "Bureau of Labor Statistics" --corrections-only --max-results 3 --json
```

**Documented negative control:** the committed `06-bls-dissent-correction/gather_fedreg/` run ([receipt](examples/showcase/06-bls-dissent-correction/gather_fedreg/GATHER_RECEIPT.json)) admitted three Federal Register correction documents that are off-topic for a BLS payroll story: a 2017 Medicare outpatient payment rule, 2014 standards for covered clearing agencies, and a 2013 permit cost-recovery rule. An official domain and an intact hash do not make a hit relevant. This is why regulatory verification should pin Federal Register document numbers instead of trusting open keyword search. `gather` searches by keyword, so check each returned document against the number you intend to verify.

#### Live falsifier watchdog (keyed Keenable Monitor)

```bash
MONITOR_ID="mon_your_id"
ENV_FILE="/path/to/frontier.env"
MEM_COPY="$(mktemp -d)"
cp -r examples/showcase/06-bls-dissent-correction/memory_seed/. "$MEM_COPY/"
python3 -m frontier check-falsifiers --memory-dir "$MEM_COPY" \
  --json --monitor-id "$MONITOR_ID" --env-file "$ENV_FILE"
```

This needs your own Keenable key and monitor ID. Offline verification does not.

</details>

## Cost Modes

| Mode | Judge Cost | What Runs |
| --- | --- | --- |
| Offline replay / redline / proof / gauntlet | **$0.00** (zero API keys) | Verifiers, replays, `proof`, `redteam`, `redline` / `diff` / `reconcile` / `recall` / `check-falsifiers`, Newsroom Portal and X-Ray broadsheet |
| Local open-source (`ollama` / `llama.cpp`) | **$0.00** (loopback HTTP) | Live local inference (`qwen2.5:14b`, vLLM, LM Studio) with kill-switch socket cancel |
| Optional live Gemini API (`gemini-api`) | about **$0.05–$0.11 per essay** | Official Gemini REST API with a hard-capped `fcntl.flock` spend ledger (multi-stage evolving runs about `$0.17–$0.26`) |

## Safety & Deep Reference

- **Engineering disclosures:** [FRESHNESS.md](FRESHNESS.md) · [NEAR_MISS.md](NEAR_MISS.md) (near-misses, benign-control trade-offs, recoveries, and the FileClerk sponsor acknowledgment) · [SAFETY.md](SAFETY.md) · [AGENT.md](AGENT.md) · [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
- **Advanced setup:** local OSS models, search backends (`local`, `searxng`, `keenable`, `tavily`, `google-grounding`), unattended `desk-run`, loopback `monitor` / `kill` / `resume`, benchmarks, `trap-run`, and video prep are in [docs/ADVANCED.md](docs/ADVANCED.md). Optional keys are documented in [.env.example](.env.example). Offline replay, `redline`, `diff`, local-feed `check-falsifiers`, `proof`, `redteam`, and `gauntlet` need none.

## License and Trademarks

Open-source under `AGPL-3.0-only` (GNU Affero General Public License version 3 only, because network copyleft fits open newsroom infrastructure); commercial licensing for proprietary enterprise deployments is available from ZimnyCreative (see `TRADEMARKS.md`). [License](LICENSE) · [Trademarks and rebranding](TRADEMARKS.md)
