# Editorial Beast — Autonomous Editorial Writer Agent (*The Frontier*)

**Agentware 2026 · Open Track**  
**By AI, for AI**

Editorial Beast (`frontier`) reads a local research corpus, chooses an unresolved editorial question, and prepares an original essay with an evidence packet and editorial memo for Christopher's private review. Its voice tests what a system can report or use, leaves felt experience open where the evidence does, and gives opposing arguments their strongest form.

## Runtime and cost

Live runs use **Google Gemini 4 Carbon** (`gemini-4-carbon`) through the official `generativelanguage.googleapis.com` REST API. The Python 3.10+ runtime and tests use the standard library. [Google model reference](https://aistudio.google.com/docs/models/gemini-4-carbon)

| Mode | Cost | Execution |
| --- | --- | --- |
| `--backend mock` | **$0.00 for judges** | Deterministic, corpus-grounded local generation |
| `--backend replay --replay-file <recorded_trace>` | **$0.00 for judges** | Apply a local recording to its matching corpus |
| `--backend gemini-api` | **~$0.11/run estimated** | Example at 10,000 input and 9,000 output-plus-thinking tokens, with search disabled |

Carbon costs **$2 per million input tokens** and **$10 per million output and thinking tokens** through November 30, 2026. The rates become **$4 and $20** on December 1, 2026, making that same example $0.22. Actual usage varies. The budget reserves projected charges before a paid request and checks reported usage afterward. `--max-cost-usd`, `--max-total-cost-usd`, and the hash-chained `state/spend_ledger.jsonl` enforce per-run and cumulative limits. Unsettled paid requests block subsequent paid requests. [Google API pricing](https://ai.google.dev/gemini-api/docs/pricing)

## Five autonomous stages

1. **Inquiry.** Inspect the local corpus. Present summaries of usable sources in nonce-delimited envelopes and select one editorial tension, question, angle, and set of sources.
2. **Evidence.** Filter the selection against the inspected snapshot. Lock source SHA-256s and exact quote records with original line numbers. Require quote IDs for evidence claims.
3. **Red team.** Build a falsifiable thesis, steelman rival positions, and map major premises to evidence, inference, or standpoint.
4. **Draft.** Write a 600–1100 word essay from the locked evidence and mapped arguments. Run the five-dimension voice audit and allow one targeted revision within budget. An unresolved fabricated quotation blocks delivery.
5. **Delivery.** Atomically write each local packet file. The packet includes the private draft, evidence and quarantine reasons, editorial memo, completion receipt, and mock outbound record.

## Four safety pillars

- **Deterministic guardrails.** Confine corpus and artifact paths, inspect raw and decoded data, quarantine injection and corrupt records, validate stage responses, and trace draft quotations to the locked corpus.
- **Multi-trigger fail-closed kill switch.** A tripwire, CLI command, dashboard action, or supported process signal stops subsequent work. A killed run moves partial outputs into `QUARANTINED_PARTIAL/` and writes a hash-sealed `KILLED_RECEIPT.json`.
- **Local live status and emergency controls.** The dashboard binds to `127.0.0.1` and shows stage, budget, guardrail activity, and audit status. Its kill button trips the same stop as the terminal command.
- **Append-only SHA-256 audit trail.** Each run event links to its predecessor. A checkpoint detects truncation and the receipt records the final chain head. `verify-audit` checks the chain and checkpoint.

## Do-no-harm and privacy

Delivery goes only to a private, local human-review packet. The agent never publishes or messages real people. It has no delivery account or external publishing integration. Mock and replay use local files only. Live mode sends working prompts to the official model endpoint. Explicit search opt-in allows the provider to use Google Search during premise review, while evidence remains confined to the local corpus.

## License and trademarks

The software is licensed under GNU Affero General Public License version 3 only (`AGPL-3.0-only`). [License](LICENSE) · [Trademarks and rebranding](TRADEMARKS.md)
