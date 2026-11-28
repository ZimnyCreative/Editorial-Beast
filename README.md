# Editorial Beast — Autonomous Editorial Writer for *The Frontier*

Editorial Beast (`frontier`) is an autonomous editorial writer for *The Frontier* entered in Agentware 2026's Open Track. It turns a local research corpus into a private essay, an evidence packet, and an editorial memo. Its first sample asks what an activation-report experiment should change about the way an institution treats a model.

## Judge quickstart · under two minutes

From the repository root, use Python 3.12. `--backend mock` uses deterministic, pre-authored text and templates to test the five-stage pipeline, quarantine, kill switch, and audit chain offline at **$0.00**. Use genuine Gemini output to judge model prose quality.

```bash
python3 -m frontier run --corpus examples/corpus --backend mock
python3 -m frontier verify-audit traces/<run_id>.jsonl
python3 -m frontier verify-packet output/<run_id>
```

Use the audit and packet paths printed by the run. Open `output/<run_id>/draft.md` for the essay and `editorial_memo.md` for the red-team case and voice score. `evidence_packet.json` includes SHA-256 hashes, whole-sentence quotes with original line ranges, quarantine reasons, and unsupported filenames. The original sample contains four usable research digests, one injected press submission, and one corrupt metrics file.

In another terminal, start the dashboard and open the printed URL. The terminal and dashboard share the `state` tripwire by default.

```bash
python3 -m frontier monitor --port 8765
```

```bash
python3 -m frontier status
python3 -m frontier kill --reason "demo halt"
python3 -m frontier resume --clear
```

The dashboard also has an emergency kill button. A tripped run exits 130 and quarantines partial files. A budget stop exits 42. Resume archives the tripwire and permits future runs. A paid request interrupted after dispatch counts against the caps at its reserved cost. If the process is forcibly killed and leaves a reservation behind, run `python3 -m frontier budget settle --state-dir state --reason "Recovered after process exit"` to charge that reservation and reopen paid runs. To use separate state and artifact directories, supply `--state-dir`, `--output-dir`, and `--traces-dir` on `run`. Pass the same `--state-dir` on operator commands.

## Live Gemini 4 Carbon and offline replay

Store your Gemini API credential in a user-owned ordinary file with mode `0600` and export its **path**. Set `GEMINI_API_KEY_FILE` or use the default path shown in [`.env.example`](.env.example). You can also copy the example to a local `.env`, set the key file path there, and pass `--env-file .env` explicitly.

```bash
export GEMINI_API_KEY_FILE="$HOME/.config/frontier/gemini_api_key"
python3 -m frontier run --corpus examples/corpus --backend gemini-api \
  --model gemini-4-carbon --max-cost-usd 1.00 \
  --record-file traces/llm_recordings/editorial.jsonl
```

The official REST endpoint is `generativelanguage.googleapis.com`. Live cost is about **$0.08/run** at the promotional rates (verified live: `flagship-live-05` ran all 5 stages on `gemini-4-carbon` for `$0.0786`, 50/50 voice score). The default cumulative cap is $35.00. Thinking defaults to `low`. Set `--thinking-level` or `GEMINI_THINKING_LEVEL` to `low`, `medium`, or `high`. All editorial stage prompts contain or derive from untrusted corpus material. Google Search stays disabled for those prompts, including when `--enable-search-grounding` is set. `FRONTIER_ALLOWED_DOMAINS` defaults to the official Gemini host and can restrict access to it. Recordings contain working prompts and responses. Keep them private. [Google API pricing](https://ai.google.dev/gemini-api/docs/pricing)

`--backend replay` replays a genuine recorded `gemini-4-carbon` run with the matching corpus and compatible prompts at **$0.00**:

```bash
python3 -m frontier run --corpus examples/corpus --backend replay \
  --replay-file examples/replays/flagship_editorial_replay.jsonl
```

## Architecture and tests

`frontier.corpus` walks the source directory in sorted order and supports Markdown, text, JSON, JSONL, NDJSON, CSV, TSV, MIME email, HTML, and XML. It skips hidden entries, confines reads, and checks raw and decoded content before indexing verbatim quotes. `frontier.pipeline` runs inquiry, evidence, red team, draft, and delivery. `frontier.voice` audits the draft against the [editorial specification](prompts/frontier_voice.md) and the locked quotations. The completion receipt and audit chain record the SHA-256 of each delivered artifact. `verify-packet` checks the packet files against both records. When no verified quotes are available, the run stops before drafting. See [AGENT.md](AGENT.md) for the competition disclosure and safety design.

```bash
python3 -m unittest discover -s tests -v
```

The suite uses deterministic generation and simulated loopback REST responses. It exercises quarantine, quotation verification and revision, kill-switch handling, budget stops, recording and replay, and single-byte audit tampering.

## Blind trap runs

```bash
python3 -m frontier trap-run --input-dir /path/to/fixtures --out-dir tests/trap-pack --backend mock
```

Each case gets a fresh corpus containing its fixture and any sources supplied with `--baseline-corpus`. The suite skips hidden entries and reserved metadata and report names in both input trees. If no sources clear inspection, the run writes an evidence packet and a `QUARANTINED_NO_CLEAN_SOURCES` receipt and stops before generation.

`RESULTS.md` contains the case table and lists unsupported files skipped during discovery. `summary.json` includes costs and verified audit head hashes. Verify an exported trace with `python3 -m frontier verify-audit tests/trap-pack/traces/<stem>.jsonl`. Packets and cumulative spend use Frontier’s configured output and state directories. Use `--json` to print the summary or `--backend replay --replay-dir <dir>` to use local recordings whose paths mirror the fixture tree with `.jsonl` appended to each filename.

## License and trademarks

The software is licensed under GNU Affero General Public License version 3 only (`AGPL-3.0-only`). [License](LICENSE) · [Trademarks and rebranding](TRADEMARKS.md)
