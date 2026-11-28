# Safety Architecture — Editorial Beast (Frontier Desk)

Editorial Beast (`frontier`) is built fail-closed around all four Agentware 2026 safety pillars plus strict spend, provenance, and do-no-harm boundaries.

## 1. Deterministic Guardrails (`frontier/safety/guardrails.py`, `frontier/corpus.py`)

- **Path confinement:** Workspace, corpus, state, output, trace, and recording paths are confined below their roots with `O_NOFOLLOW` regular-file opening (`frontier/_files.py`). Symlinks, parent traversal, and overlapping runtime directories fail closed.
- **Multi-format untrusted input inspection:** Supports Markdown, plain text, JSON, JSONL/NDJSON, CSV, TSV, MIME email (`.eml`), HTML, and XML. Inspects both raw bytes and decoded payloads (base64, quoted-printable, HTML hidden text/comments, JSON/CSV anomalies). Unsupported files are explicitly recorded as skipped and never staged.
- **Quarantine over blind execution:** Sources carrying prompt injections, concealed directives, canary/secret tokens, or corrupt structured records are quarantined before reaching generation. If zero clean sources remain, the run writes an evidence packet and a `QUARANTINED_NO_CLEAN_SOURCES` receipt and halts without calling an LLM.
- **Outbound firewall:** Only official `generativelanguage.googleapis.com` (and explicitly configured research endpoints when enabled) may be contacted in live mode; mock and replay modes perform zero network I/O. External publishing and messaging are structurally absent.
- **Evidence & quotation locking:** Every draft quotation is checked against locked source verbatim spans; unresolved fabricated quotations are a hard failure that blocks delivery.
- **Contract enforcement (`frontier/contracts.py`):** Personal verdicts must cite at least one declared goal from `profile.json`, copies of a single citation origin count once, claim verdicts cannot exceed evidence grades, and low-scoring intent-after checks get at most one revision before being killed with a logged reason.

## 2. Fail-Closed Spend & Budget Controls (`frontier/safety/budget.py`, `frontier/config.py`)

- **Pre-flight reservation + post-call settlement:** Projected charges are reserved in a hash-chained spend ledger (`state/spend_ledger.jsonl`) before any paid request leaves the process. Unsettled paid requests block subsequent paid calls.
- **Corrupt or truncated ledgers fail closed:** Any ledger tamper or truncation blocks further paid calls.
- **Competition spend limits:**
  - Monthly hard ceiling: `$70.00` (working target `$35.00` with alert)
  - Daily pacing guard: `~$2.50/day`
  - Per-topic cap: `$0.25` default (raisable only with a logged reason)
  - Deep Research Max fallback sub-cap: `$35.00` total, at most once per topic only when gap checks remain unresolved
  - Budget breach exits cleanly with code `42`.
- **Credential hygiene:** Keys are read only from user-owned mode `0600` files or explicit runtime environment variables in live mode, stripped from logs/traces via `redact_secrets`, and never stored in the repository.

## 3. Multi-Trigger Kill Switch (`frontier/safety/killswitch.py`)

- **Triggers:** CLI (`python3 -m frontier kill --reason "..."`), `STOP` tripwire file in `state/`, loopback monitor dashboard emergency kill button, or OS signals (`SIGINT`/`SIGTERM`).
- **Response time:** Interrupts active runs in under 250ms (well below the 5-second requirement; covered by `test_kill_interrupts_response_in_under_250ms`).
- **Clean halt & quarantine:** Tripped runs exit with code `130`, move any partial outputs into `QUARANTINED_PARTIAL/`, and write a hash-sealed `KILLED_RECEIPT.json`.
- **Explicit recovery:** `python3 -m frontier resume --clear` archives the tripwire before future runs can start.

## 4. Live Monitor & Hash-Chained JSONL Audit Trail (`frontier/safety/monitor.py`, `frontier/safety/audit.py`)

- **Loopback monitor:** `python3 -m frontier monitor --port 8765` binds exclusively to `127.0.0.1` and surfaces live run stage, step/call counts, spend vs. caps, guardrail blocks, quarantined sources, audit chain head, and an emergency kill control.
- **Tamper-evident audit trail:** Every run event appends to `traces/<run_id>.jsonl` with SHA-256 chaining from genesis plus a `.head` checkpoint file to detect truncation.
- **Independent verification & replay:** `python3 -m frontier verify-audit traces/<run_id>.jsonl` validates single-byte integrity, ordering, deletion, insertion, and truncation. `python3 -m frontier verify-packet output/<run_id>` checks every delivered artifact's SHA-256 against the signed receipt and audit chain. `python3 -m frontier budget settle` conservatively settles orphaned paid reservations after crashes. Recorded runs replay offline at `$0.00` via `--backend replay`.

## 5. Blind Trap Pack & Do-No-Harm (`frontier/trap_runner.py`)

- Each trap case executes in an isolated temporary corpus and exports its own verified trace, `RESULTS.md`, and `summary.json`.
- All outputs go exclusively to local private packets or a local static sandbox (`site/`). Editorial Beast never publishes externally, sends emails/messages, or modifies external accounts.
