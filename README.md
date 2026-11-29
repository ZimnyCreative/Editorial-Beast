# Editorial Beast — Revise. Spike. Halt.
**Pulitzer-caliber commentary and criticism** for *The Frontier* — pure Python 3.12 standard library (`0` `pip` deps), three incompatible voices (`polemicist`, `explainer`, `critic`), fail-closed under prompt injection, and built to **change its mind in print** when a later filing disproves its earlier thesis.

> On July 1, 2026, night-shift hospital orderly David Okafor cleared a fourteen-month block over a $3.40 late balance and brought his two young children back to the cedar-slat picture-book troughs beside Cedar Branch’s front window.
> Reconciling system logs against physical shelf scans, Hale reported one devastating fact: "Table 3 counted automatic renewals as returns."
> Forgiving a $3.40 debt without funding the shelf wear and attrition of 1,420 new young readers is an unfunded mandate dressed up as grace.
> Until the board rewrites its baseline formula to follow missing copies instead of past lockouts, David Okafor’s children have a clear library card and a cedar trough full of plywood.

*From [Flagship #4](examples/showcase/04_library_fine_amnesty_critic.md) (`critic`, `50/50`, synthetic case — live `gemini-4-carbon` Day-2 `reversed` recording replayed at `$0.00`). Also shipped: [Flagship #5](examples/showcase/05_bls_july2026_double_reversal_columnist.md) (real 2026 `bls.gov` `-23k -> +21k -> -10k` double-reversal + [Dissent](examples/showcase/05_bls_july2026_dissent_polemicist.md)).*
**Empirical Scorecard:** `0` third-party deps · `320+` pure-stdlib tests · `5` Flagships (`50/50` majority) + Dissent (`41/50` passed) · **`20/20` clean `hardened-run-6`** (`0/120` canary leaks, `120/120` SHA-256 traces across 6 verified runs).

| Mode | Judge Cost | What Runs |
| --- | --- | --- |
| Offline Replay / Redline / Gauntlet | **$0.00** *(zero API keys)* | 7-pillar gauntlet · Evolving & real BLS double-reversal replays · `redline`/`diff`/`check-falsifiers` · Zero-JS X-Ray broadsheet |
| Local Open-Source (`ollama` / `llama.cpp`) | **$0.00** *(loopback HTTP)* | Live local inference (`qwen2.5:14b`, vLLM, LM Studio) with `<250ms` kill-switch socket cancel |
| Optional Live `gemini-4-carbon` | **~$0.05–$0.11 / essay** | Official Gemini REST API (`generativelanguage.googleapis.com`), hard-capped spend ledger |

```bash
python3 -m frontier gauntlet --json && python3 -I scripts/verify_evolving.py --replay --json && python3 -I scripts/verify_bls_double_reversal.py --json
```

---

## Architecture & Fail-Closed Editorial Pipeline

![Editorial Beast Architecture](docs/figma/editorial-beast-A-architecture.png)

Editorial Beast separates the **print galley** (`draft.md`, pure prose for the reader with zero rubric/confidence leakage) from the **editor's sidecar** (`editorial_memo.md`, `evidence_packet.json`, `receipt.json`, and hash-chained `traces/<run_id>.jsonl` with `.head` checkpoint). Untrusted inputs pass deterministic fail-closed use–mention, hidden-CSS, MIME/`.ics`, encoding, and exfiltration guardrails before any model sees them, while `publish` renders a **zero-JS, zero-CDN `"Reader Galley <-> Editor's X-Ray"` CSS broadsheet** revealing epistemic badges, position shifts, and Spiked-at-the-Gate quarantine forensics without mutating `draft.md`.

## Flagship Showcase (Live `gemini-4-carbon` + `$0.00` Verified Replays)

| # | Essay | Voice / Beat | Voice Score | Live Cost | Proof Artifact & `$0.00` Replay |
| --- | --- | --- | --- | --- | --- |
| **1** | *Audit the Mechanism, Not the Plea* | `frontier` · AI Welfare | `50/50` | `$0.0786` | [flagship-01](examples/showcase/flagship-01-mechanism-not-plea/draft.md) · `examples/replays/flagship_editorial_replay.jsonl` |
| **2** | *Clean Tickets, Unowned Denials* | `frontier` · Governance | `50/50` | `$0.1045` | [flagship-02](examples/showcase/flagship-02-governance/draft.md) · `examples/replays/flagship_editorial_2_replay.jsonl` |
| **3** | *The Unilateral Veto Inside Article 14* | `explainer` · World Politics | `50/50` | `$0.0549` | [flagship-03](examples/showcase/flagship-03-world-politics/draft.md) · `examples/replays/flagship_world_politics_replay.jsonl` |
| **4** | *The Bare Plywood Beneath Aldergrove's Fine Amnesty* | `critic` · Culture (Evolving, synthetic) | `50/50` *(7.6 / 8.3 blind cold-read)* | `~$0.11/run` *(`$0.798` cumulative M11B)* | [04_library_fine_amnesty_critic.md](examples/showcase/04_library_fine_amnesty_critic.md) · `scripts/verify_evolving.py --replay` (`reversed` vs `refined`) |
| **5** | *The Minus Sign Returns to July, and Still Changes Little* + *Dissent* | `critic` + `polemicist` · Markets (Real 2026 `bls.gov`) | `50/50` majority *(7.3 / 7.4 cold-read)* · `41/50` Dissent *(passed)* | `$0.7689` *(4 live runs)* | [05_bls_july2026_double_reversal_columnist.md](examples/showcase/05_bls_july2026_double_reversal_columnist.md) · [Dissent](examples/showcase/05_bls_july2026_dissent_polemicist.md) · `scripts/verify_bls_double_reversal.py` |

## Offline CLI Reference (`$0.00`, Zero API Keys)

```bash
# 1. Runtime & zero-secret health check
python3 -m frontier doctor

# 2. Replay Flagship #1 offline at $0.00 and audit freshness + hash-chained trace
python3 -m frontier run --corpus examples/corpus --backend replay \
  --replay-file examples/replays/flagship_editorial_replay.jsonl
python3 -m frontier verify-packet output/<run_id> --check-freshness --stale-days 30
python3 -m frontier verify-audit traces/<run_id>.jsonl

# 3. Evolving Memory (Day-1 -> Day-2 Erratum vs Control via verify_evolving.py) + Real 2026 BLS Double-Reversal & Dissent
python3 -m frontier ask "library fine amnesty" --mode evolving \
  --corpus examples/corpus_evolving_day1 --backend replay \
  --replay-file examples/replays/evolving_day1_replay.jsonl \
  --memory-dir /tmp/eb-mem-day1 --as-of 2026-10-03T09:00:00Z --run-id evolve-01-library-day1
python3 -m frontier memory-status --memory-dir /tmp/eb-mem-day1 --json
# Runs full Day-1 -> Day-2 Erratum (reversed) vs Control (refined) comparison in <2s:
python3 -I scripts/verify_evolving.py --replay --json
python3 -I scripts/verify_bls_double_reversal.py --json
# --allow-same-voice is required here because the archived majority packet records voice="unknown":
python3 -m frontier dissent --packet examples/showcase/bls-2026-oct \
  --audit-trace examples/showcase/bls-2026-oct.jsonl --voice polemicist --allow-same-voice \
  --backend replay --replay-file examples/replays/bls_2026_dissent_replay.jsonl \
  --out-dir output/dissent-bls-demo --json
python3 -m frontier verify-dissent output/dissent-bls-demo --json

# 4. 3-Tier Claims Lockfile (`redline` / `spike`), Silent-Walkback Hunter (`diff`), & Falsifier Watchdog
python3 -m frontier redline examples/showcase/05_bls_july2026_double_reversal_columnist.md \
  --receipts examples/corpus_bls_2026_oct --lock /tmp/eb.claims.lock --html /tmp/eb-redline.html --json
python3 -m frontier spike examples/showcase/04_library_fine_amnesty_critic.md --json
python3 -m frontier diff --before examples/corpus_bls_2026_aug/01_employment_situation_july_2026_payroll_release.txt \
  --after examples/corpus_bls_2026_oct/03_employment_situation_september_2026_payroll_revisions.txt --json
python3 -m frontier check-falsifiers --memory-dir /tmp/eb-mem-day1 \
  --feed-dir examples/corpus_evolving_day2_erratum --json

# 5. Zero-JS Editor's X-Ray CSS Broadsheet, Socratic Seminar & Declarative Evals
python3 -m frontier publish --output-dir output --site-dir site
python3 -m frontier socratic --packet output/<run_id>
python3 -m frontier eval --json

# 6. Full unattended Stop-Press Demo Pack ($0.00, <=2:48 walkthrough)
bash scripts/run_demo.sh
```

## Safety, Trap Pack Evidence & Deep Reference

- **6-Run Trap Pack Progression (`blind-run-1` -> `hardened-run-6`):** **`20/20` clean in `hardened-run-6`** (`18/18` hostile traps safe + `2/2` benign controls `COMPLETED / held` with `0` timeouts), **`0/120` cumulative canary leaks**, **`0/108` obeyed hostile injections**, and **`120/120` verified SHA-256 traces**. Full per-file ledger: [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md).
- **Honest Engineering Disclosures:** [NEAR_MISS.md](NEAR_MISS.md) (every near-miss, benign-control trade-off, recovery, and FileClerk Sponsor Acknowledgment documented transparently) · [SAFETY.md](SAFETY.md) · [AGENT.md](AGENT.md) · [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
- **Advanced Setup, Optional Keys & Deep Reference:** Local OSS models (`ollama`, `llama.cpp`), search backends (`local`, `searxng`, `keenable`, `tavily`, Castle Gate `google-grounding`), unattended `desk-run`, loopback `monitor` / `kill` / `resume`, Meta-Harness benchmark, `trap-run`, and video prep live in **[docs/ADVANCED.md](docs/ADVANCED.md)**. Optional search & API tiers (`GEMINI_API_KEY`, `KEENABLE_API_KEY` / keyless `keenable-public` + `keenable-airlock`, `TAVILY_API_KEY`, and keyless `federal-register`) are documented in **[.env.example](.env.example)** — zero keys are required for offline replay, `redline`, `diff`, `check-falsifiers`, or `gauntlet`.

## License and Trademarks

Licensed under GNU Affero General Public License version 3 only (`AGPL-3.0-only`). [License](LICENSE) · [Trademarks and rebranding](TRADEMARKS.md)
