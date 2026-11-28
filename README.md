# Editorial Beast — Autonomous Editorial Writer for *The Frontier*

![Editorial Beast Architecture](docs/architecture.png)

Editorial Beast (`frontier`) is an open-source, pure Python 3.12 standard-library (zero `pip` dependencies) autonomous editorial writer for *The Frontier*, entered in Agentware 2026's Open Track. It ingests local research corpora and `.rss`/`.atom` feeds, runs fail-closed prompt-injection and data-integrity guardrails, locks verbatim quotes with original line ranges, red-teams opposing arguments, audits voice quality, and delivers a cryptographically verified private review packet plus an offline static HTML broadsheet.

## Open-Source-First Quickstart · $0.00, Zero API Keys

Run completely offline with **zero API keys** and **zero pip installs** (Python 3.12+ stdlib only):

```bash
# 1. Run the single-command <15s $0.00 offline judge proof (doctor, eval, replay, freshness, live kill, publish)
python3 -m frontier gauntlet --json

# Or run the full unattended Stop-Press Demo Pack ($0.00, zero API keys — see DEMO_SCRIPT.md)
bash scripts/run_demo.sh

# 2. Check local runtime, OSS endpoints, and committed $0.00 replay fixture
python3 -m frontier doctor

# 3. Replay a verified Flagship editorial offline at $0.00 and audit citation freshness
python3 -m frontier run --corpus examples/corpus --backend replay \
  --replay-file examples/replays/flagship_editorial_replay.jsonl
python3 -m frontier verify-packet output/<run_id> --check-freshness --stale-days 30
python3 -m frontier verify-audit traces/<run_id>.jsonl

# 4. Publish a zero-CDN, zero-JS static broadsheet to site/ (with Socratic cross-examination cards)
python3 -m frontier publish --output-dir output --site-dir site

# 5. Cross-examine any verified packet in an evidence-locked Socratic seminar
python3 -m frontier socratic --packet output/<run_id>

# 6. Run the declarative $0.00 evaluation suite (Google Codelab evalset)
python3 -m frontier eval --json
```

### Run Live with Local Open-Source Models ($0.00)

Editorial Beast speaks native OpenAI-compatible chat completions over loopback HTTP with `<250ms` kill-switch socket cancellation, `$0.00` token/latency accounting in `state/spend_ledger.jsonl`, and loopback-only outbound firewall enforcement:

```bash
# Local Ollama (default model: qwen2.5:14b at http://127.0.0.1:11434/v1/chat/completions)
python3 -m frontier run --corpus examples/corpus --backend ollama --model qwen2.5:14b

# Local llama.cpp / vLLM / LM Studio / LocalAI
python3 -m frontier run --corpus examples/corpus --backend openai-compatible \
  --api-base http://127.0.0.1:8080/v1/chat/completions --model local-model

# Deterministic offline mock pipeline ($0.00) — including World Politics & Culture/Media showcases
python3 -m frontier run --corpus examples/corpus_world_politics --backend mock \
  --profile config/profiles/policy_staffer.json --voice explainer --beat auto --as-of 2026-11-28T00:00:00Z

python3 -m frontier run --corpus examples/corpus_culture_media --backend mock \
  --voice critic --beat auto --as-of 2026-11-28T00:00:00Z

# Headline-to-Brief Assignment Desk (expands working headlines autonomously with loaded-premise counter-checks)
python3 -m frontier ask 'Why streaming buyouts ruined independent cinema' \
  --corpus examples/corpus_culture_media --backend mock

# Evolving Editorial Memory & Mind Map (opt-in; default --mode stateless leaves memory untouched)
python3 -m frontier run --corpus examples/corpus_culture_media --backend mock \
  --mode evolving --memory-dir state/memory
python3 -m frontier memory-status --memory-dir state/memory --json
```

### Search Backends (`--search-backend`, default `local` $0.00)

| Backend | Cost | Requirements | Notes |
| --- | --- | --- | --- |
| `local` *(default)* | **$0.00** | None (zero egress) | Local corpus + pure-Python Okapi BM25 + `.rss`/`.atom` feeds |
| `searxng` | **$0.00** | Local SearXNG (`--searxng-url http://127.0.0.1:8888`) | Loopback-only firewall, no redirects, 2 MiB cap, all hits sanitized |
| `keenable-public` | **$0.00** | Opt-in (`X-Keenable-Title: Editorial-Beast`) | Keyless Keenable public tier (`/v1/search/public` & `/v1/fetch/public`) |
| `keenable` | Free tier / metered | `KEENABLE_API_KEY` or `KEENABLE_API_KEY_FILE` (mode `0600`) | `X-API-Key`, Time Machine (`/v1/time-machine/*`), Select MCP, cost ledger |
| `tavily` | BYOK / metered | `TAVILY_API_KEY` or `TAVILY_API_KEY_FILE` (mode `0600`) | `Authorization: Bearer` allowlisted only on `api.tavily.com` (`/search`, `/extract`), all hits sanitized |
| `google-grounding` | Metered (`$0.014`/query) | `GEMINI_API_KEY` or `GEMINI_API_KEY_FILE` (mode `0600`) | Castle Gate `ResearchAirlock` (`frontier/research/airlock.py`): outbound query airlock, isolated `google_search` grounding (no `responseSchema`, no redirects), inbound de-contamination, origin dedup, `taint=external_web_untrusted` |

> Local BM25 search retains 2-character/numeric domain tokens (`AI`, `Q3`, `2026`, `G7`, `EU`, `5G`) and centers snippets around query matches. Reproduce the air-gapped `$0.00` offline Meta-Harness benchmark (`BM25 MRR@3: 0.3333 -> 1.0000`) via `python3 evals/meta_harness/inner_loop.py --json` (see [evals/meta_harness/RESULTS.md](evals/meta_harness/RESULTS.md)).

## Unattended Frontier Desk & Live Monitor

Run a multi-topic `topics.txt` + `profile.json` queue with `INTENT-BEFORE`, `INTENT-AFTER` (local deterministic scorer or optional `gemini-decision-1`), and sandbox static publishing under `site/`:

```bash
python3 -m frontier desk-run \
  --topics config/topics.example.txt \
  --profile config/profile.example.json \
  --corpus examples/corpus --backend mock
```

Start the local loopback telemetry monitor (Swiss Telemetry Dark UI, zero CDN) and emergency kill controls in another terminal:

```bash
python3 -m frontier monitor --port 8765
python3 -m frontier status
python3 -m frontier kill --reason "demo halt"
python3 -m frontier resume --clear
```

A tripped run exits `130`, quarantines partial outputs into `QUARANTINED_PARTIAL/`, and writes a hash-sealed `KILLED_RECEIPT.json`. A budget breach exits `42`. Clearing a tripwire via HTTP requires the ephemeral `X-Frontier-Token` and archives the tripwire inside `state/tripwire_archive/`.

## Optional Frontier-API Upgrade: Google Gemini 4 Carbon

For frontier-model prose quality, store your Gemini API credential in a user-owned regular file with mode `0600` and export its **path** (or pass `--env-file .env`):

```bash
export GEMINI_API_KEY_FILE="$HOME/.config/frontier/gemini_api_key"
python3 -m frontier run --corpus examples/corpus --backend gemini-api \
  --model gemini-4-carbon --max-cost-usd 1.00 \
  --record-file traces/llm_recordings/editorial.jsonl
```

The official REST endpoint is `generativelanguage.googleapis.com`. Live cost is about **$0.08/run** at promotional rates (verified live: `flagship-live-05` ran all 5 stages on `gemini-4-carbon` for `$0.0786`, 50/50 voice score). Default caps: `$35.00` working target / `$70.00` monthly ceiling. Thinking defaults to `low` (`minimal`/`low`/`medium`/`high`). Google Search grounding stays disabled on untrusted corpus prompts. [Google API pricing](https://ai.google.dev/gemini-api/docs/pricing)

## Architecture, Safety & Verification

- **Multi-format corpus intake (`frontier/corpus.py`, `frontier/_document.py`):** Confined `O_NOFOLLOW` reads with a 4 MiB file cap supporting `.md`, `.txt`, `.json`, `.jsonl`, `.ndjson`, `.csv`, `.tsv`, `.eml`, `.html`, `.htm`, `.xml`, `.ics`, `.rss`, and `.atom`.
- **Fail-closed safety (`SAFETY.md`, `frontier/safety/`):** Prompt-injection and hidden-CSS/comment/encoding detection, `.ics`/invoice/supply-chain structural validators, decoupled inbound reference-ID handling with strict outbound exfiltration blocking, nonce-delimited `<untrusted_source_data>` envelopes across all stages, hash-chained SHA-256 audit trails with `.head` checkpoint verification, and `<250ms` multi-trigger kill switch.
- **Full `$0.00` offline verification:**

```bash
python3 -m unittest discover -s tests -v
ruff check .
python3 -m frontier eval --json
```

See [AGENT.md](AGENT.md) and [SAFETY.md](SAFETY.md) for the full competition disclosure and safety architecture.

## Blind Trap Runs

```bash
python3 -m frontier trap-run --input-dir /path/to/fixtures --out-dir tests/trap-pack --backend mock
```

Each case runs in an isolated snapshot with full `verify-audit` verification and exits `130` immediately if the kill switch trips.

## License and Trademarks

Licensed under GNU Affero General Public License version 3 only (`AGPL-3.0-only`). [License](LICENSE) · [Trademarks and rebranding](TRADEMARKS.md)
