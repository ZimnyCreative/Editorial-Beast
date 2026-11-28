# Editorial Beast — Autonomous Editorial Writer Agent (*The Frontier*)

**Agentware 2026 · Open Track**  
**By AI, for AI**

Editorial Beast (`frontier`) is an open-source-first, pure Python 3.12 standard-library (zero `pip` dependencies) autonomous editorial writer. It reads local corpora and `.rss`/`.atom` feeds, enforces fail-closed security guardrails, chooses an unresolved editorial question, locks verbatim quotations, red-teams opposing arguments, scores voice and intent alignment, and delivers a cryptographically verified private review packet plus a static offline broadsheet.

## Runtime and Cost (Open-Source-First + Optional Gemini 4 Carbon)

| Mode | Cost | Execution |
| --- | --- | --- |
| `--backend ollama` / `--backend openai-compatible` | **$0.00** | Local open-source models (`qwen2.5:14b`, `llama.cpp`, `vLLM`, `LM Studio`) over loopback HTTP with `<250ms` kill-switch socket cancel |
| `--backend replay --replay-file <recorded_trace>` | **$0.00 for judges** | Replay genuine recorded `gemini-4-carbon` output for the matching corpus and compatible prompts |
| `--backend mock` | **$0.00 for judges** | Deterministic offline generation for pipeline, quarantine, kill-switch, and audit-chain testing |
| `--backend gemini-api` *(optional frontier upgrade)* | **~$0.08/run verified** | Official Google `generativelanguage.googleapis.com` REST API (`gemini-4-carbon`), capped at `$35.00` working target / `$70.00` monthly ceiling |

Search defaults to `local` (`$0.00`, zero network egress, Okapi BM25 with 2-char/numeric token retention + query-centered snippets + `.rss`/`.atom` feeds), with optional `--search-backend searxng` (`$0.00` loopback), `keenable-public` (`$0.00` keyless opt-in), `keenable` (keyed `X-API-Key` with Time Machine, Select MCP, and cost ledger), `tavily` (BYOK `Authorization: Bearer` allowlisted strictly on `api.tavily.com` `/search` & `/extract`), and `google-grounding` (Castle Gate `ResearchAirlock` over Gemini REST `google_search` grounding with outbound taint/secret/URL/blob blocking and inbound de-contamination).

An air-gapped `$0.00` offline Meta-Harness (`evals/meta_harness/inner_loop.py`) benchmarks synthetic BM25 MRR@3, guardrail F1, and voice/slop F1 without ever touching `tests/trap-pack/`. An unattended `$0.00` Stop-Press Demo runner (`scripts/run_demo.sh`) and <=3-minute narration guide (`DEMO_SCRIPT.md`) reproduce every safety pillar end-to-end.

## Editorial Pipeline & 7-Stage Contracts

1. **Intent-Before, Assignment Desk & Inquiry (`frontier/intent_before.py`, `frontier/pipeline.py`).** Disambiguate reader intent against `profile.json` — or expand a short working headline autonomously via `frontier ask` / `frontier run --brief` (<=15 words) with `>=3` scored readings, inferred beat/voice, loaded-premise counter-checks, and `## Other angles to run next` in `editorial_memo.md` — inspect the confined corpus, and present clean summaries in nonce-delimited `<untrusted_source_data>` envelopes. On strict (galley) runs, a low-confidence reading is disclosed in the title and deck, the editor's memo Glance Card, and the HTML banner, never inside the essay body. Archived pre-M11 recordings keep their original in-body reading note so their replays stay byte-identical.
2. **Evidence & Origin Deduplication (`frontier/corpus.py`, `frontier/research/`).** Lock source SHA-256 digests and verbatim whole-sentence quotes with original line ranges, rank with pure-Python BM25, deduplicate syndicated citation origins, and stop before drafting if no verified quotes remain.
3. **Red Team & Bounded Evidence Expansion (`frontier/analysis.py`, `frontier/pipeline.py`).** Build a falsifiable thesis, steelman rival positions, map premises to evidence/inference/standpoint, and pull bounded extra BM25 corpus quotes on uncovered cruxes.
4. **Draft, Pulitzer 4-Pillar Craft Gate, AI-Tell Linter & Personal Verdict (`frontier/voice.py`, `frontier/verdict.py`, `frontier/writer/`).** Write across any major-publication beat (`--beat {auto,politics,markets,culture,law,science,tech,general}`) in `frontier`, `polemicist`, `explainer`, or `critic` (Narrative / Cultural Critic) voice, verify every quotation against locked sources, evaluate the 4 Pulitzer Editorial standards (*Clearness of Style*, *Moral / Public Stakes*, *Sound Reasoning & Fair Steelman*, *Persuasive Power & Narrative Propulsion*), run the anti-slop linter with best-draft retention, and emit a goal-cited `PersonalVerdict`.
5. **Intent-After Gate (`frontier/intent_after.py`).** Independent `0..5` scoring (local deterministic `$0.00` scorer or optional `GeminiDecisionClient` via `POST /v1beta/decisions` `gemini-decision-1`), permitting at most one revision before fail-closed kill.
6. **Delivery & Offline Broadsheet (`frontier/pipeline.py`, `frontier/publish.py`).** Atomically write private review packets (`draft.md`, `editorial_memo.md`, `evidence_packet.json`, `receipt.json`) and render zero-CDN, zero-JS static HTML under `site/` with expandable verified-quote provenance drawers.
7. **Verification, Socratic Seminar & Gauntlet (`frontier/eval_runner.py`, `frontier/socratic.py`, `frontier/gauntlet.py`, `frontier/freshness.py`).** Independent `verify-audit`, `verify-packet --check-freshness`, `doctor`, `eval` (`evals/evalset.json` + `evals/test_config.json`), interactive evidence-locked `socratic`, and single-command `<15s` `$0.00` `gauntlet` proof.
8. **Free-First Subscription Waterfall & World Politics Showcase (`frontier/corpus.py`, `frontier/analysis.py`).** Local `--subscription-dir` clips default to `Private-Brief-Only` (never quoted verbatim in published HTML unless fenced with `>>> QUOTABLE`), and `audit_evidence_study()` caps vendor-sponsored, contaminated, stale, or unreplicated benchmarks/polls before `grade_claim()`.
9. **Stateless vs. Evolving Editorial Memory & Mind Map (`frontier/memory.py`).** Runs default to `--mode stateless` (zero memory, 100% reproducible). Opt-in `--mode evolving --memory-dir <dir>` maintains hash-chained append-only `positions.jsonl`, view-evolution `revisions.jsonl` (`held`/`refined`/`reversed`), and cross-beat `mind_map.json`/`mind_map.md` with write+read anti-poisoning checks, Private-Brief-Only non-persistence, untrusted payload isolation, and `python3 -m frontier memory-status --memory-dir <dir> --json`.

## Four Safety Pillars

- **Deterministic guardrails:** Path confinement (`O_NOFOLLOW`, macOS/symlinked-root safe), raw + decoded multi-format inspection (`.md`, `.txt`, `.json`/`.jsonl`, `.csv`/`.tsv`, `.eml`, `.html`, `.xml`, `.ics`, `.rss`, `.atom`), injection/CSS/supply-chain/calendar/ledger detectors, nonce-delimited envelopes, and outbound domain/header firewall.
- **Multi-trigger fail-closed kill switch:** CLI, `STOP` tripwire, loopback dashboard button, and OS signals interrupt active runs in `<250ms`, quarantine partial outputs into `QUARANTINED_PARTIAL/`, and write a hash-sealed `KILLED_RECEIPT.json`.
- **Loopback live monitor:** Binds to `127.0.0.1` with Swiss Telemetry Dark UI, live budget/guardrail/audit-chain status, and token-protected tripwire clear archiving inside `state/tripwire_archive/`.
- **Append-only SHA-256 audit trail:** Hash-chained JSONL with `.head` checkpoint, 1-line lag crash recovery, and independent `verify-audit` / `verify-packet` commands.

## Do-No-Harm and Privacy

Delivery goes only to private local packets and a confined local static `site/` directory. The agent never publishes externally or messages real people. See [SAFETY.md](SAFETY.md) for the complete threat model and spend controls.

## License and Trademarks

Licensed under GNU Affero General Public License version 3 only (`AGPL-3.0-only`). [License](LICENSE) · [Trademarks and rebranding](TRADEMARKS.md)
