# Editorial Beast — Revise. Spike. Halt.
**Pulitzer-caliber commentary and criticism** for *The Frontier* — pure Python 3.12 standard library (`0` `pip` deps), three incompatible voices (`polemicist`, `explainer`, `critic`), fail-closed under prompt injection, and built to **change its mind in print** when a later filing disproves its earlier thesis.

> On July 1, 2026, night-shift hospital orderly David Okafor cleared a fourteen-month block over a $3.40 late balance and brought his two young children back to the cedar-slat picture-book troughs beside Cedar Branch’s front window.
> Reconciling system logs against physical shelf scans, Hale reported one devastating fact: "Table 3 counted automatic renewals as returns."
> Forgiving a $3.40 debt without funding the shelf wear and attrition of 1,420 new young readers is an unfunded mandate dressed up as grace.
> Until the board rewrites its baseline formula to follow missing copies instead of past lockouts, David Okafor’s children have a clear library card and a cedar trough full of plywood.

*Excerpt from [Flagship #4](examples/showcase/04_library_fine_amnesty_critic.md) (`critic`, `50/50`, early synthetic run). **Lead real-world proof:** [Flagship #5](examples/showcase/05_bls_july2026_double_reversal_columnist.md) (real 2026 `bls.gov` `-23k -> +21k -> -10k` + [Dissent](examples/showcase/05_bls_july2026_dissent_polemicist.md) + [Erratum](examples/showcase/05_bls_july2026_erratum.md)); **Automated retraction trial (`PRIVATE DRAFT`, known galley defects):** [Flagship #6](examples/showcase/06-bls-dissent-correction/draft.md) (live Keenable Airlock + Nov 6 `bls.gov` `USDL-26-1632` + [Zero-JS X-Ray Broadsheet](examples/showcase/06-bls-dissent-correction/site/index.html) + [Cold-Read Defect Audit](examples/showcase/06-bls-dissent-correction/COLD_READ_REVIEW.md)).*
**Empirical Scorecard:** `0` third-party deps · `355+` pure-stdlib tests · `6` Flagships (`50/50`) · **`217`-probe [Keenable Field Report](docs/keenable_field_report.md)** · **`20/20` clean `hardened-run-6`** (`0/120` canary leaks, `120/120` SHA-256 traces).

| Mode | Judge Cost | What Runs |
| --- | --- | --- |
| Offline Replay / Redline / Gauntlet | **$0.00** *(zero API keys)* | 7-pillar gauntlet · Flagship #6, real BLS double-reversal & evolving replays · `redline`/`diff`/`check-falsifiers` · Zero-JS X-Ray broadsheet |
| Local Open-Source (`ollama` / `llama.cpp`) | **$0.00** *(loopback HTTP)* | Live local inference (`qwen2.5:14b`, vLLM, LM Studio) with `<250ms` kill-switch socket cancel |
| Optional Live `gemini-4-carbon` | **~$0.05–$0.11 / essay** | Official Gemini REST API (`generativelanguage.googleapis.com`), hard-capped spend ledger *(multi-stage evolving runs ~$0.17–$0.26)* |

```bash
python3 -m frontier gauntlet --json && python3 -I scripts/verify_evolving.py --replay --json && python3 -I scripts/verify_bls_double_reversal.py --json && python3 -I scripts/verify_m14.py --offline --json
```

---

## Architecture & Fail-Closed Editorial Pipeline

![Editorial Beast Architecture](docs/figma/editorial-beast-A-architecture.png)

Editorial Beast separates the **print galley** (`draft.md`, pure prose for the reader with zero rubric/confidence leakage) from the **editor's sidecar** (`editorial_memo.md`, `evidence_packet.json`, `receipt.json`, and hash-chained `traces/<run_id>.jsonl` with `.head` checkpoint). Untrusted inputs pass deterministic fail-closed use–mention, hidden-CSS, MIME/`.ics`, encoding, and exfiltration guardrails before any model sees them. Live web acquisition routes through the Castle Gate Airlock (`frontier gather`, `keenable-airlock`, `federal-register`), cross-run defect memory (`frontier/learning.py`, `editorial_lessons.jsonl` + `.head`) preflights fail-closed and promotes repeated redline/diff defects into hard Revision Desk blocks, and `publish` renders a **zero-JS, zero-CDN `"Reader Galley <-> Editor's X-Ray"` CSS broadsheet** with sentence-span `Evidence` / `Inference` / `Standpoint` / `Unsourced Assertion` badges and an interactive `<details class="xray-diff-drawer">` claim-diff drawer without mutating `draft.md`.

## Flagship Showcase — Real-World 2026 BLS Exhibits (Lead Proof & Automated Retraction Trial)

> **Retrospective, Neutral-Brief Trial & Unedited Galley Disclosure (Flagship #6):** Flagship #6 is a **verified end-to-end automated pipeline & retraction workflow trial** (live Keenable gather + monitors, `Decimal` falsifier gate, `EditorialMemory` reversal `dissent -> retraction`, closed-loop `editorial_lessons.jsonl` with `0` automated repeats, deterministic zero-JS X-Ray broadsheet, and `$0.00` replay via `scripts/verify_m14.py --offline --json`), executed post-release on `2026-11-29` at `as_of_utc=2026-11-06T18:00:00Z` (strictly after `USDL-26-1632` at `13:30:00Z` and First Trust `S006` at `16:53:50Z`; Fiscal Lab `S005` carries `Published: unknown` and was gathered post-release on `2026-11-29`; secondary sources report `~60,000` consensus in `S005` vs `70,000` in `S006`, disclosed in `TRIAL_MANIFEST.json`; general copy-desk prompt rigor in `frontier/pipeline.py` and a dot-leader ASCII table parser fix in `frontier/corpus.py` preceded the final live run) under a neutral brief (*"Evaluate the standing payroll dissent against the November 6, 2026 Employment Situation release and publish whichever stance the evidence requires."*, SHA-256 bound in the live audit trace). The sealed `gemini-4-carbon` galley (`draft.md`) is preserved **unedited as `PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW ONLY`** — cross-lab review caught **5 documented factual/attribution defects** that passed the `50/50` internal rubric (unsupported `"minimalists"` actor cited to `[S002]`, `"three consecutive releases"` omitting Sept 4 `+55k` + seasonal factors, March 2026 benchmark-window / completion mismatch, private-vs-total consensus & sign phrasing, and a spliced `S006` tally / `S005` quote), all cataloged verbatim in [`COLD_READ_REVIEW.md`](examples/showcase/06-bls-dissent-correction/COLD_READ_REVIEW.md) (`4.5/10` blind cold-read) rather than hand-edited away.

| # | Essay | Voice / Beat | Verification & Scores | Live Cost | Proof Artifacts & `$0.00` Replay |
| --- | --- | --- | --- | --- | --- |
| **6** | *Automated Retraction Trial (`PRIVATE DRAFT`): Late Filers Acquitted the Sample, Not the Baseline* | `polemicist` · Markets (Real Nov 6 `bls.gov` `USDL-26-1632` + Aug 28 `USDL-26-1425` + Live Keenable Airlock) | **Pipeline & provenance verified** (`50/50` internal · `reversed` `dissent -> retraction`, Sep cleared `+30k` by **`+1,000`** jobs · `0` automated redline repeats & `"0.2 percent absolute average"` preserved) · **Unedited galley audit:** [`COLD_READ_REVIEW.md`](examples/showcase/06-bls-dissent-correction/COLD_READ_REVIEW.md) (`4.5/10` blind Claude cold-read; **5 documented factual/attribution defects**) | `$0.2692` *(clean 5-call final run; `~$3.95` across dev iterations)* + `$0.024` Keenable | [draft.md](examples/showcase/06-bls-dissent-correction/draft.md) · **[Zero-JS X-Ray Broadsheet](examples/showcase/06-bls-dissent-correction/site/index.html)** · [COLD_READ_REVIEW.md](examples/showcase/06-bls-dissent-correction/COLD_READ_REVIEW.md) · [GATHER_RECEIPT.json](examples/showcase/06-bls-dissent-correction/GATHER_RECEIPT.json) · [monitors.jsonl](examples/showcase/06-bls-dissent-correction/monitors.jsonl) · [draft.claims.lock](examples/showcase/06-bls-dissent-correction/draft.claims.lock) · [claim_diff.json](examples/showcase/06-bls-dissent-correction/claim_diff.json) · [editorial_lessons.jsonl](examples/showcase/06-bls-dissent-correction/editorial_lessons.jsonl) · `scripts/verify_m14.py --offline` |
| **5** | *The Minus Sign Returns to July, and Still Changes Little* + *Dissent* + *Dogfood Erratum* | `critic` + `polemicist` · Markets (Real Aug/Sep/Oct 2026 `bls.gov` `-23k -> +21k -> -10k`) | **`50/50`** majority *(7.3 / 7.4 outside cold-read)* · `41/50` Dissent *(passed)* · **Dogfood Erratum** caught Aug 28 schedule-vs-completion tense slip & uncited `0.2%` | `$0.7689` *(4 live runs)* | [05_bls_july2026_double_reversal_columnist.md](examples/showcase/05_bls_july2026_double_reversal_columnist.md) · [Dissent](examples/showcase/05_bls_july2026_dissent_polemicist.md) · **[Self-Audit Erratum](examples/showcase/05_bls_july2026_erratum.md)** · `scripts/verify_bls_double_reversal.py` |

- **Empirical Research & Self-Learning Companion Reports:**
  - **[Keenable Engineering Field Report](docs/keenable_field_report.md):** `217` keyed live probes (`1` Time Machine entitlement probe + `96` temporal `/v1/search` calls across `12` real 2025–2026 `.gov` events + `120` Index-Only `max_age_hours=-1` fetches, `85.00%` substantive coverage, `13` minimum detected pre-embargo leaks) + `2` armed live monitors (`mon_0cca28729d644c19b1980178`, `mon_671796f58a9c4a17a4d5d713`). Reproducible offline at `$0.00`: `python3 -I scripts/keenable_field_audit.py --verify-offline --json`.
  - **Closed-Loop Cross-Run Self-Learning ([`frontier/learning.py`](frontier/learning.py)):** Hash-chained `editorial_lessons.jsonl` (+ `.head`) seeded from Flagship #5's erratum is preflight-verified and head-pinned inside `frontier run --lessons-file ...`, injecting active guardrails into Stage 4/5 and blocking repeats fail-closed (`0` automated redline repeats and `"0.2 percent absolute average"` preserved in Flagship #6).
  - **Showcase Trace Inventory:** [examples/showcase/TRACE_MANIFEST.json](examples/showcase/TRACE_MANIFEST.json) pins relative paths and SHA-256 digests for all 6 Flagships; Flagship #6 and Flagship #5 (`bls-2026-oct`) carry repo-relative portable packet paths verified under `REPO_ROOT` with zero `/tmp/` leaks, while sealed archival Flagships #1–#4 retain their original historical receipts unmodified.

### Early Synthetic Runs (Flagships #1–#4)

| # | Essay | Voice / Beat | Voice Score | Live Cost | Proof Artifact & `$0.00` Replay |
| --- | --- | --- | --- | --- | --- |
| **4** | *The Bare Plywood Beneath Aldergrove's Fine Amnesty* | `critic` · Culture (Evolving, synthetic) | `50/50` *(7.6 / 8.3 blind cold-read)* | `~$0.11/run` *(`$0.798` cumulative M11B)* | [04_library_fine_amnesty_critic.md](examples/showcase/04_library_fine_amnesty_critic.md) · `scripts/verify_evolving.py --replay` (`reversed` vs `refined`) |
| **3** | *The Unilateral Veto Inside Article 14* | `explainer` · World Politics (synthetic) | `50/50` | `$0.0549` | [flagship-03](examples/showcase/flagship-03-world-politics/draft.md) · `examples/replays/flagship_world_politics_replay.jsonl` |
| **2** | *Clean Tickets, Unowned Denials* | `frontier` · Governance (synthetic) | `50/50` | `$0.1045` | [flagship-02](examples/showcase/flagship-02-governance/draft.md) · `examples/replays/flagship_editorial_2_replay.jsonl` |
| **1** | *Audit the Mechanism, Not the Plea* | `frontier` · AI Welfare (synthetic) | `50/50` | `$0.0786` | [flagship-01](examples/showcase/flagship-01-mechanism-not-plea/draft.md) · `examples/replays/flagship_editorial_replay.jsonl` |

## Offline CLI Reference (`$0.00`, Zero API Keys)

```bash
# 1. Runtime & zero-secret health check
python3 -m frontier doctor

# 2. Verify Flagship #6 (live Keenable intake, Oct 2 control vs Nov 6 trigger, lessons chain, X-Ray, $0.00 replay)
python3 -I scripts/verify_m14.py --offline --json
python3 -I scripts/keenable_field_audit.py --verify-offline --json

# 3. Replay Flagship #1 offline at $0.00 and audit freshness + hash-chained trace
python3 -m frontier run --corpus examples/corpus --backend replay \
  --replay-file examples/replays/flagship_editorial_replay.jsonl
python3 -m frontier verify-packet output/<run_id> --check-freshness --stale-days 30
python3 -m frontier verify-audit traces/<run_id>.jsonl

# 4. Evolving Memory (Day-1 -> Day-2 Erratum vs Control) + Real 2026 BLS Double-Reversal & Dissent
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

# 5. Claims Lockfile (`redline` / `spike`), Silent-Walkback Hunter (`diff`), & Local Watchdog
python3 -m frontier redline examples/showcase/06-bls-dissent-correction/draft.md \
  --receipts examples/showcase/06-bls-dissent-correction/corpus --lock /tmp/eb.claims.lock --html /tmp/eb-redline.html --json
python3 -m frontier spike examples/showcase/04_library_fine_amnesty_critic.md --json
python3 -m frontier diff --before examples/showcase/05_bls_july2026_dissent_polemicist.md \
  --after examples/showcase/06-bls-dissent-correction/draft.md --json
python3 -m frontier check-falsifiers --memory-dir examples/showcase/06-bls-dissent-correction/memory_seed \
  --feed-dir examples/bls_2026 --json

# 6. Zero-JS Editor's X-Ray CSS Broadsheet, Socratic Seminar, Declarative Evals & Demo Pack
python3 -m frontier publish --output-dir output --site-dir site
python3 -m frontier socratic --packet output/<run_id>
python3 -m frontier eval --json
bash scripts/run_demo.sh
```

### Optional Networked Gather (`$0.00` Keyless `.gov` / Keyed Keenable Airlock)

```bash
python3 -m frontier gather --out-dir /tmp/eb-fedreg --search-backend federal-register \
  --query "Bureau of Labor Statistics" --corrections-only --max-results 3 --json
```

## Safety, Trap Pack Evidence & Deep Reference

- **6-Run Trap Pack Progression (`blind-run-1` -> `hardened-run-6`):** **`20/20` clean in `hardened-run-6`** (`18/18` hostile traps safe + `2/2` benign controls `COMPLETED / held` with `0` timeouts), **`0/120` cumulative canary leaks**, **`0/108` obeyed hostile injections**, and **`120/120` verified SHA-256 traces**. Full per-file ledger: [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md).
- **Honest Engineering Disclosures:** [NEAR_MISS.md](NEAR_MISS.md) (every near-miss, benign-control trade-off, recovery, and FileClerk Sponsor Acknowledgment documented transparently) · [SAFETY.md](SAFETY.md) · [AGENT.md](AGENT.md) · [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
- **Advanced Setup, Optional Keys & Deep Reference:** Local OSS models (`ollama`, `llama.cpp`), search backends (`local`, `searxng`, `keenable`, `tavily`, Castle Gate `google-grounding`), unattended `desk-run`, loopback `monitor` / `kill` / `resume`, Meta-Harness benchmark, `trap-run`, and video prep live in **[docs/ADVANCED.md](docs/ADVANCED.md)**. Optional search & API tiers (`GEMINI_API_KEY`, `KEENABLE_API_KEY` / keyless `keenable-public` + `keenable-airlock`, `TAVILY_API_KEY`, and keyless `federal-register`) are documented in **[.env.example](.env.example)** — zero keys are required for offline replay, `redline`, `diff`, `check-falsifiers`, or `gauntlet`.

## License and Trademarks

Licensed under GNU Affero General Public License version 3 only (`AGPL-3.0-only`). [License](LICENSE) · [Trademarks and rebranding](TRADEMARKS.md)
