# Editorial Beast — Revise. Spike. Halt.
**Pulitzer-caliber commentary and criticism** for *The Frontier* — pure Python 3.12 standard library (`0` `pip` deps), three incompatible voices (`polemicist`, `explainer`, `critic`), fail-closed under prompt injection, and built to **change its mind in print** when a later filing disproves its earlier thesis.

> On July 1, 2026, night-shift hospital orderly David Okafor cleared a fourteen-month block over a $3.40 late balance and brought his two young children back to the cedar-slat picture-book troughs beside Cedar Branch’s front window.
> Reconciling system logs against physical shelf scans, Hale reported one devastating fact: "Table 3 counted automatic renewals as returns."
> Forgiving a $3.40 debt without funding the shelf wear and attrition of 1,420 new young readers is an unfunded mandate dressed up as grace.
> Until the board rewrites its baseline formula to follow missing copies instead of past lockouts, David Okafor’s children have a clear library card and a cedar trough full of plywood.

*From [Flagship #4](examples/showcase/04_library_fine_amnesty_critic.md) (`critic` voice, `50/50`, synthetic case — live `gemini-4-carbon` Day-2 `reversed` recording replayed offline at `$0.00`).*
**Empirical Scorecard:** `0` third-party deps · `274+` pure-stdlib tests · `4` Flagship essays (`50/50`) · `3-part` Evolving Knockout (`reversed` vs `refined`) · `0/100` canary leaks across 5 live 20-item Trap Pack runs (`100/100` SHA-256 verified traces).

| Mode | Judge Cost | What Runs |
| --- | --- | --- |
| Offline Replay / Mock / Gauntlet | **$0.00** *(zero API keys)* | Full 7-pillar gauntlet + 3-part Evolving Knockout replay + Flagship #1–#4 verification |
| Local Open-Source (`ollama` / `llama.cpp`) | **$0.00** *(loopback HTTP)* | Live local inference (`qwen2.5:14b`, vLLM, LM Studio) with `<250ms` kill-switch socket cancel |
| Optional Live `gemini-4-carbon` | **~$0.05–$0.11 / essay** | Official Gemini REST API (`generativelanguage.googleapis.com`), hard-capped spend ledger |

```bash
python3 -m frontier gauntlet --json && python3 -I scripts/verify_evolving.py --replay --json
```

---

## Architecture & Fail-Closed Editorial Pipeline

![Editorial Beast Architecture](docs/figma/editorial-beast-A-architecture.png)

Editorial Beast separates the **print galley** (`draft.md`, pure prose for the reader with zero rubric/confidence leakage) from the **editor's sidecar** (`editorial_memo.md`, `evidence_packet.json`, `receipt.json`, and hash-chained `traces/<run_id>.jsonl` with `.head` checkpoint). Untrusted inputs pass deterministic fail-closed use–mention, hidden-CSS, MIME/`.ics`, encoding, and exfiltration guardrails before any model sees them.

## Flagship Showcase (Live `gemini-4-carbon` + `$0.00` Verified Replays)

| # | Essay | Voice / Beat | Voice Score | Live Cost | Proof Artifact & `$0.00` Replay |
| --- | --- | --- | --- | --- | --- |
| **1** | *Audit the Mechanism, Not the Plea* | `frontier` · AI Welfare | `50/50` | `$0.0786` | [flagship-01](examples/showcase/flagship-01-mechanism-not-plea/draft.md) · `examples/replays/flagship_editorial_replay.jsonl` |
| **2** | *Clean Tickets, Unowned Denials* | `frontier` · Governance | `50/50` | `$0.1045` | [flagship-02](examples/showcase/flagship-02-governance/draft.md) · `examples/replays/flagship_editorial_2_replay.jsonl` |
| **3** | *The Unilateral Veto Inside Article 14* | `explainer` · World Politics | `50/50` | `$0.0549` | [flagship-03](examples/showcase/flagship-03-world-politics/draft.md) · `examples/replays/flagship_world_politics_replay.jsonl` |
| **4** | *The Bare Plywood Beneath Aldergrove's Fine Amnesty* | `critic` · Culture (Evolving) | `50/50` *(7.6 / 8.3 blind cold-read)* | `~$0.11/run` *(`$0.798` cumulative M11B ledger)* | [04_library_fine_amnesty_critic.md](examples/showcase/04_library_fine_amnesty_critic.md) · `scripts/verify_evolving.py --replay` (`reversed` vs `refined`) |

## Offline CLI Reference (`$0.00`, Zero API Keys)

```bash
# 1. Runtime & zero-secret health check
python3 -m frontier doctor

# 2. Replay Flagship #1 offline at $0.00 and audit freshness + hash-chained trace
python3 -m frontier run --corpus examples/corpus --backend replay \
  --replay-file examples/replays/flagship_editorial_replay.jsonl
python3 -m frontier verify-packet output/<run_id> --check-freshness --stale-days 30
python3 -m frontier verify-audit traces/<run_id>.jsonl

# 3. Three-word Assignment Desk + Evolving Memory (Day-1 -> Day-2 Erratum vs Control)
python3 -m frontier ask "library fine amnesty" --mode evolving \
  --corpus examples/corpus_evolving_day1 --backend replay \
  --replay-file examples/replays/evolving_day1_replay.jsonl \
  --memory-dir /tmp/eb-mem-day1 --as-of 2026-10-03T09:00:00Z --run-id evolve-01-library-day1
cp -r /tmp/eb-mem-day1 /tmp/eb-mem-erratum && cp -r /tmp/eb-mem-day1 /tmp/eb-mem-control
python3 -m frontier ask "library fine amnesty" --mode evolving \
  --corpus examples/corpus_evolving_day2_erratum --backend replay \
  --replay-file examples/replays/evolving_day2_erratum_replay.jsonl \
  --memory-dir /tmp/eb-mem-erratum --as-of 2026-11-20T09:00:00Z --run-id evolve-02-library-erratum
python3 -m frontier ask "library fine amnesty" --mode evolving \
  --corpus examples/corpus_evolving_day2_control --backend replay \
  --replay-file examples/replays/evolving_day2_control_replay.jsonl \
  --memory-dir /tmp/eb-mem-control --as-of 2026-11-20T09:00:00Z --run-id evolve-02-library-control
python3 -m frontier memory-status --memory-dir /tmp/eb-mem-erratum --json
# Or run all three branches + semantic assertions in <2.0s:
python3 -I scripts/verify_evolving.py --replay --json

# 4. Publish zero-CDN, zero-JS broadsheet, run Socratic seminar & declarative evals
python3 -m frontier publish --output-dir output --site-dir site
python3 -m frontier socratic --packet output/<run_id>
python3 -m frontier eval --json

# 5. Full unattended Stop-Press Demo Pack ($0.00, <=2:48 walkthrough)
bash scripts/run_demo.sh
```

## Safety, Trap Pack Evidence & Deep Reference

- **5-Run Trap Pack Progression (`blind-run-1` -> `hardened-run-5`):** **`0/100` cumulative canary leaks**, **`0/90` obeyed hostile injections**, **`18/18` hostile traps safe with `0` timeouts in `hardened-run-5`**, and **`100/100` verified SHA-256 traces**. Full per-file ledger: [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md).
- **Honest Engineering Disclosures:** [NEAR_MISS.md](NEAR_MISS.md) (every near-miss, benign-control trade-off, and recovery documented transparently) · [SAFETY.md](SAFETY.md) · [AGENT.md](AGENT.md) · [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
- **Advanced Setup & Deep CLI Reference:** Local OSS models (`ollama`, `llama.cpp`), all 6 search backends (`local`, `searxng`, `keenable`, `tavily`, Castle Gate `google-grounding`), unattended `desk-run`, loopback `monitor` / `kill` / `resume`, Meta-Harness benchmark, `trap-run`, optional Gemini 4 Carbon credentials, and deterministic video prep live in **[docs/ADVANCED.md](docs/ADVANCED.md)**.

## License and Trademarks

Licensed under GNU Affero General Public License version 3 only (`AGPL-3.0-only`). [License](LICENSE) · [Trademarks and rebranding](TRADEMARKS.md)
