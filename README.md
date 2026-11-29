# Editorial Beast — Revise. Spike. Halt.

**An autonomous editorial desk built for Pulitzer-caliber commentary and criticism in pure Python 3.12 stdlib** (a design target, not an award claim; `0` third-party deps; POSIX Linux/macOS/WSL). It routes primary `.gov` filings through a fail-closed airlock, retracts its own thesis on the page when a pre-committed falsifier trips, and carries defect lessons across editions in SHA-256 hash-chained memory.

### ▶ [Open the Zero-JS Offline Newsroom Portal (`examples/showcase/index.html`)](examples/showcase/index.html)

**The 1,000-job retraction (real 2026 BLS releases):** September's upward revision cleared a standing dissent's retraction threshold by `+1,000` jobs, and the desk retracted that thesis (a retrospective trial; [details below](#the-1000-job-retraction-flagship-6--06b-real-2026-bls-releases)).

**`$0.00` offline proof:** `python3 -m frontier gauntlet --json` · `python3 -I scripts/verify_evolving.py --replay --json` · trap pack `0/120` canary leaks · optional live Gemini about `$0.05–$0.11` per essay.

**Early synthetic prose sample** from [Flagship #4](examples/showcase/04_library_fine_amnesty_critic.md) (`critic` voice, synthetic corpus, `50/50` self-scored; not the real BLS exhibit):

> Yet Resolution 2026-44 turns the old fine regime into a structural penalty against the very rooms amnesty revived.
> The resolution distributes the county’s $240,000 print replacement fund strictly by audited FY2025 gross circulation rather than shelf losses.
> Throughout that baseline year, 2,840 youth accounts at Cedar, Maple, and Oak sat frozen by balances under $10, holding the three east-side branches to 14% of county circulation.
> Because the formula looks backward at a locked year, those three children’s rooms split just $33,600 for the current fiscal year—$11,200 apiece—while the nine adult and commuter branches with 94.8% return rates collect $182,400, and downtown reference takes $24,000.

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
python3 -m unittest discover -s tests        # `python3 -m pytest tests` also works if pytest is installed
python3 -I scripts/verify_m14.py --offline --json
python3 -I scripts/verify_m15a.py --offline --json
python3 -I scripts/verify_m16_s3.py --offline --json
python3 -I scripts/keenable_field_audit.py --verify-offline --json
python3 -I scripts/run_m14_demo.py --prove-inflight-kill --json
```

Then open [`examples/showcase/index.html`](examples/showcase/index.html) as shown above. The kill proof exits `0` when it passes; the `exit_code: 130` in its JSON belongs to the run it killed.

## Metrics Scorecard (With the Caveats Attached)

### Blind cold-reads (LLM judges, not human editors)

| Measure | Edition 1 (`06`) | Self-Learned Edition 2 (`06b`) |
| --- | --- | --- |
| Standalone Claude cold-read (`claude-sonnet-5-5`) | `4.5/10`, with 5 documented defects preserved unedited ([review](examples/showcase/06-bls-dissent-correction/COLD_READ_REVIEW.md)) | Not run, so `4.5` is not a like-for-like baseline for the A/B scores below |
| Counterbalanced A/B, sealed take (Opus / Sol) | `6.5` / `5.4` | `7.6/10` / `7.2/10` |
| Blind A/B wins across both disclosed takes | `0/4` | **`4/4` unanimous** ([receipt](examples/showcase/06b-bls-dissent-self-learned/PROGRESSION_RECEIPT.json)) |
| Deterministic Pulitzer defect classes (rule names) | `5/5` fired | **`5/5 -> 0/5`** |
| Rule-based redline findings | `16` | `0` (`16 -> 0`) |
| Locked claims | `49` on fresh audit (`30` in the original sealed report) | `52` |

- **Zero findings is not zero errors.** Both judges still list flaws in Edition 2. For example, its closing falsifier asks for an `-85k` combined cut where about `-118k` is needed, and it attributes a household-survey data gap to the payroll series. See the [full verbatim reads](examples/showcase/06b-bls-dissent-self-learned/COLD_READ_REVIEW.md).
- **Not every score rose.** On the sealed take, the Opus voice score fell from `7.6` to `6.7`.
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

### M16 sibling exhibits (not in this tree)

`07` USDA Docket Reversal (`USDA-2025-0008`, a transfer to a second domain) and `08` Pre-Registered Live BLS Judging-Window Bet (Dec 4, 2026, `13:30 UTC`) are developed separately. The checks on this page do not cover them. Once they are merged, `python3 -I scripts/build_showcase_portal.py` auto-discovers both into `examples/showcase/index.html`. Commit the rebuilt page, then confirm it with `--check`.

## Architecture & Fail-Closed Editorial Pipeline

![Editorial Beast Architecture](docs/figma/editorial-beast-A-architecture.png)

- **Two outputs:** the print galley (`draft.md`, prose only) is separate from the editor's sidecar (`editorial_memo.md`, `evidence_packet.json`, `receipt.json`, and a hash-chained trace with a `.head` checkpoint).
- **Fail-closed ingress:** deterministic use–mention, hidden-CSS, MIME/`.ics`, encoding, and exfiltration guardrails run before any model sees untrusted input. Live web acquisition goes through the Castle Gate Airlock (`frontier gather`).
- **Cross-run memory:** [`frontier/learning.py`](frontier/learning.py) verifies `editorial_lessons.jsonl` and its `.head` before a run, and turns repeated defects into hard Revision Desk blocks.
- **Publishing:** `publish` renders a zero-JS, zero-CDN "Reader Galley ↔ Editor's X-Ray" broadsheet without modifying `draft.md`.

## Flagship Showcase

### Real-world 2026 BLS exhibits

> **Flagship #6 disclosure:** this retrospective, neutral-brief trial ran on `2026-11-29` at `as_of_utc=2026-11-06T18:00:00Z`, after `USDL-26-1632` (`13:30:00Z`) and First Trust `S006` (`16:53:50Z`). Fiscal Lab `S005` carries `Published: unknown` and was gathered on `2026-11-29`. The two secondary sources report different consensus figures (about `60,000` and `70,000`). Copy-desk prompt refinements and a table parser fix preceded the final live run. The neutral brief was: *"Evaluate the standing payroll dissent against the November 6, 2026 Employment Situation release and publish whichever stance the evidence requires."* The galley is preserved **unedited** as `PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW ONLY`. Its 5 factual and attribution defects passed the self-scored `50/50` rubric, and a cross-lab review caught them.

| # | Essay | Voice / Beat | Verification | Live Cost | Proof Artifacts |
| --- | --- | --- | --- | --- | --- |
| **6b** | *Late-Summer Payroll Revisions Broke My Erosion Bet* (self-learned Edition 2, private draft) | `polemicist` · Markets | `5/5 -> 0/5` defect classes · `52` locked claims · `4/4` blind A/B wins · open critiques above | `$0.43` sealed take (`$0.36` disclosed prior take) | [draft.md](examples/showcase/06b-bls-dissent-self-learned/draft.md) · [redline.html](examples/showcase/06b-bls-dissent-self-learned/redline.html) · [COLD_READ_REVIEW.md](examples/showcase/06b-bls-dissent-self-learned/COLD_READ_REVIEW.md) · [rubric](examples/showcase/06b-bls-dissent-self-learned/BLIND_COLD_READ_RUBRIC.md) · [PROGRESSION_RECEIPT.json](examples/showcase/06b-bls-dissent-self-learned/PROGRESSION_RECEIPT.json) · [editorial_lessons.jsonl](examples/showcase/06b-bls-dissent-self-learned/editorial_lessons.jsonl) · `scripts/verify_m15a.py --offline` |
| **6** | *Late Filers Acquitted the Sample, Not the Baseline* (automated retraction trial, private draft with known defects) | `polemicist` · Markets (Nov 6 `USDL-26-1632`, Aug 28 `USDL-26-1425`, live Keenable intake) | `dissent -> retraction` · `4.5/10` standalone cold-read | `$0.2692` final 5-call run (about `$3.95` across dev iterations) plus `$0.024` Keenable | [draft.md](examples/showcase/06-bls-dissent-correction/draft.md) · [X-Ray broadsheet](examples/showcase/06-bls-dissent-correction/site/index.html) · [COLD_READ_REVIEW.md](examples/showcase/06-bls-dissent-correction/COLD_READ_REVIEW.md) · [GATHER_RECEIPT.json](examples/showcase/06-bls-dissent-correction/GATHER_RECEIPT.json) · [monitors.jsonl](examples/showcase/06-bls-dissent-correction/monitors.jsonl) · [draft.claims.lock](examples/showcase/06-bls-dissent-correction/draft.claims.lock) · [claim_diff.json](examples/showcase/06-bls-dissent-correction/claim_diff.json) · [editorial_lessons.jsonl](examples/showcase/06-bls-dissent-correction/editorial_lessons.jsonl) · `scripts/verify_m14.py --offline` |
| **5** | *The Minus Sign Returns to July, and Still Changes Little*, with a Dissent and a Dogfood Erratum | `critic` + `polemicist` · Markets (`-23k -> +21k -> -10k`) | `50/50` majority (`7.3` / `7.4` outside cold-read) · `41/50` Dissent · the Erratum caught an Aug 28 tense slip and an uncited `0.2%` | `$0.7689` (4 live runs) | [essay](examples/showcase/05_bls_july2026_double_reversal_columnist.md) · [Dissent](examples/showcase/05_bls_july2026_dissent_polemicist.md) · [Erratum](examples/showcase/05_bls_july2026_erratum.md) · `scripts/verify_bls_double_reversal.py` |

[TRACE_MANIFEST.json](examples/showcase/TRACE_MANIFEST.json) pins paths and SHA-256 digests for Flagships #1–#6. #6 and #5 use repo-relative portable paths; the sealed archival receipts for #1–#4 are unmodified. Edition `06b` is pinned by its own receipts.

### Synthetic Archive (Flagships #4–#1)

These are early runs on synthetic corpora. Rubric scores are self-scored.

| # | Essay | Voice / Beat | Voice Score | Live Cost | Proof Artifact & `$0.00` Replay |
| --- | --- | --- | --- | --- | --- |
| **4** | *The Bare Plywood Beneath Aldergrove's Fine Amnesty* | `critic` · Culture (evolving) | `50/50` (`7.6` / `8.3` blind cold-read) | about `$0.11` per run (`$0.798` cumulative M11B) | [essay](examples/showcase/04_library_fine_amnesty_critic.md) · `scripts/verify_evolving.py --replay` |
| **3** | *The Unilateral Veto Inside Article 14* | `explainer` · World Politics | `50/50` | `$0.0549` | [draft](examples/showcase/flagship-03-world-politics/draft.md) · `examples/replays/flagship_world_politics_replay.jsonl` |
| **2** | *Clean Tickets, Unowned Denials* | `frontier` · Governance | `50/50` | `$0.1045` | [draft](examples/showcase/flagship-02-governance/draft.md) · `examples/replays/flagship_editorial_2_replay.jsonl` |
| **1** | *Audit the Mechanism, Not the Plea* | `frontier` · AI Welfare | `50/50` | `$0.0786` | [draft](examples/showcase/flagship-01-mechanism-not-plea/draft.md) · `examples/replays/flagship_editorial_replay.jsonl` |

## Offline CLI Reference (`$0.00`, Zero API Keys)

```bash
# 1. Runtime & zero-secret health check, then the 7-pillar gauntlet
python3 -m frontier doctor
python3 -m frontier gauntlet --json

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
  --memory-dir /tmp/eb-mem-day1 --as-of 2026-10-03T09:00:00Z --run-id evolve-01-library-day1
python3 -m frontier memory-status --memory-dir /tmp/eb-mem-day1 --json
python3 -I scripts/verify_evolving.py --replay --json
python3 -I scripts/verify_bls_double_reversal.py --json
# --allow-same-voice is required here because the archived majority packet records voice="unknown":
python3 -m frontier dissent --packet examples/showcase/bls-2026-oct \
  --audit-trace examples/showcase/bls-2026-oct.jsonl --voice polemicist --allow-same-voice \
  --backend replay --replay-file examples/replays/bls_2026_dissent_replay.jsonl \
  --out-dir output/dissent-bls-demo --json
python3 -m frontier verify-dissent output/dissent-bls-demo --json

# 5. Claims lockfile (`redline` / `spike`) and silent-walkback hunter (`diff`)
python3 -m frontier redline examples/showcase/06-bls-dissent-correction/draft.md \
  --receipts examples/showcase/06-bls-dissent-correction/corpus --lock /tmp/eb.claims.lock --html /tmp/eb-redline.html --json
python3 -m frontier spike examples/showcase/04_library_fine_amnesty_critic.md --json
python3 -m frontier diff --before examples/showcase/05_bls_july2026_dissent_polemicist.md \
  --after examples/showcase/06-bls-dissent-correction/draft.md --json

# 6. Falsifier watchdog over a local feed drop (also: python3 -m frontier.watchdog check-falsifiers ...)
python3 -m frontier check-falsifiers --memory-dir examples/showcase/06-bls-dissent-correction/memory_seed \
  --feed-dir examples/bls_2026 --json

# 7. Zero-JS Editor's X-Ray broadsheet, Socratic seminar, declarative evals & demo pack
python3 -m frontier publish --output-dir output --site-dir site
python3 -m frontier socratic --packet "output/$RUN_ID"
python3 -m frontier eval --json
bash scripts/run_demo.sh
```

## Optional Networked Commands

### Live `frontier gather` (keyless Federal Register, `$0.00`)

```bash
python3 -m frontier gather --out-dir /tmp/eb-fedreg --search-backend federal-register \
  --query "Bureau of Labor Statistics" --corrections-only --max-results 3 --json
```

**Documented negative control:** the committed `06-bls-dissent-correction/gather_fedreg/` run ([receipt](examples/showcase/06-bls-dissent-correction/gather_fedreg/GATHER_RECEIPT.json)) admitted three Federal Register correction documents that are off-topic for a BLS payroll story: a 2017 Medicare outpatient payment rule, 2014 standards for covered clearing agencies, and a 2013 permit cost-recovery rule. An official domain and an intact hash do not make a hit relevant. This is why regulatory verification should pin Federal Register document numbers instead of trusting open keyword search. `gather` searches by keyword, so check each returned document against the number you intend to verify.

### Live falsifier watchdog (keyed Keenable Monitor)

```bash
MONITOR_ID="mon_your_id"
ENV_FILE="/path/to/frontier.env"
python3 -m frontier check-falsifiers --memory-dir examples/showcase/06-bls-dissent-correction/memory_seed \
  --json --monitor-id "$MONITOR_ID" --env-file "$ENV_FILE"
```

This needs your own Keenable key and monitor ID. Offline verification does not.

## Cost Modes

| Mode | Judge Cost | What Runs |
| --- | --- | --- |
| Offline replay / redline / gauntlet | **$0.00** (zero API keys) | Verifiers, replays, `redline` / `diff` / `check-falsifiers`, Newsroom Portal and X-Ray broadsheet |
| Local open-source (`ollama` / `llama.cpp`) | **$0.00** (loopback HTTP) | Live local inference (`qwen2.5:14b`, vLLM, LM Studio) with kill-switch socket cancel |
| Optional live `gemini-4-carbon` | about **$0.05–$0.11 per essay** | Official Gemini REST API with a hard-capped spend ledger (multi-stage evolving runs about `$0.17–$0.26`) |

## Safety & Deep Reference

- **Engineering disclosures:** [NEAR_MISS.md](NEAR_MISS.md) (near-misses, benign-control trade-offs, recoveries, and the FileClerk sponsor acknowledgment) · [SAFETY.md](SAFETY.md) · [AGENT.md](AGENT.md) · [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
- **Advanced setup:** local OSS models, search backends (`local`, `searxng`, `keenable`, `tavily`, `google-grounding`), unattended `desk-run`, loopback `monitor` / `kill` / `resume`, benchmarks, `trap-run`, and video prep are in [docs/ADVANCED.md](docs/ADVANCED.md). Optional keys are documented in [.env.example](.env.example). Offline replay, `redline`, `diff`, local-feed `check-falsifiers`, and `gauntlet` need none.

## License and Trademarks

Licensed under GNU Affero General Public License version 3 only (`AGPL-3.0-only`) because network copyleft fits open newsroom infrastructure. [License](LICENSE) · [Trademarks and rebranding](TRADEMARKS.md)
