# Editorial Beast — Stop-Press Submission Video Script (<= 3 Minutes)

**Target runtime:** `2:45` (hard ceiling `3:00`)  
**Total live demo cost:** `$0.00` (offline deterministic replay + pure Python 3.12 stdlib, zero pip installs, zero API keys required for judges)  
**One-command driver:** `bash scripts/run_demo.sh`

---

## Pre-Recording Checklist (30 seconds before hitting record)
1. Terminal window at `1920x1080` (or `1440x900`), clean dark font (`IBM Plex Mono`, 15–16pt), repo root open.
2. Browser tab ready to open a rendered `site/index.html` (Broadsheet Light) and optionally `http://127.0.0.1:8765/` (`python3 -m frontier monitor --port 8765`, Swiss Telemetry Dark).
3. Verify zero credentials or personal paths are visible in shell prompts (`PS1="$ "`).

---

## Timed Shotlist & Narration (`0:00` – `2:45`)

### Scene 1 · The Hook & Zero-Dependency Proof (`0:00` – `0:25`)
- **On screen:** Repository root + `docs/architecture.png` + `python3 -m frontier doctor`.
- **Voiceover:**
  > "This is **Editorial Beast** — an autonomous editorial writer for *The Frontier*, built in 100% pure Python 3.12 standard library with zero `pip` dependencies. Everything you're about to see runs completely offline at `$0.00`, with optional local Ollama/llama.cpp models and an optional Google Gemini 4 Carbon upgrade that costs about eight cents per essay."

### Scene 2 · Flagship Replay, Guardrails & Freshness (`0:25` – `0:55`)
- **On screen:** `scripts/run_demo.sh` Step 2 running `frontier run --backend replay`, `frontier verify-packet --check-freshness --stale-days 30`, and `frontier verify-audit`, plus the top 10 lines of `editorial_memo.md` showing the **30-Second Glance Card** (`Context & Goal`, `Stakes & Move`, `Top Watch-Out`).
- **Voiceover:**
  > "Every untrusted source passes fail-closed prompt-injection, hidden-CSS, calendar, and data-integrity guardrails before any model sees it. Every quotation is locked verbatim to its original line range and SHA-256 digest, every relative date anchors to `published_at`, and the memo opens with a 30-second Glance Card for the human editor."

### Scene 3 · Broadsheet Publishing, Reader-Triage & Socratic Cards (`0:55` – `1:30`)
- **On screen:** `frontier publish` output -> switch to browser showing `site/index.html` (**READ NOW** / **QUICK BRIEF** / **SAVE FOR LATER** reader-triage band with `URGENT` badge) -> click into the article to expand the **Verified Quote Provenance Drawer** and **Cross-Examine This Thesis** Socratic challenge cards.
- **Voiceover:**
  > "Publishing produces a zero-CDN, zero-JavaScript static broadsheet grouped by deterministic reader triage — Read Now, Quick Brief, Save for Later — with an expandable quote provenance drawer and pre-computed Socratic objections. Local subscriber clips stay Private-Brief-Only by default and can never leak verbatim into public HTML."

### Scene 4 · Interactive Evidence-Locked Socratic Seminar (`1:30` – `1:55`)
- **On screen:** `frontier socratic --packet ...` answering a reader question strictly from locked quote IDs (`[S###/Q###]`) and writing an external SHA-256 session audit log.
- **Voiceover:**
  > "Readers can also cross-examine any verified packet in an interactive Socratic seminar. The seminar verifies every artifact hash first, cites only locked quotes, and refuses tampered packets."

### Scene 5 · Stop-Press Emergency Kill Switch (`1:55` – `2:20`)
- **On screen:** `frontier kill` -> run halts in `<250ms` with exit code `130` -> `QUARANTINED_PARTIAL/` + `KILLED_RECEIPT.json` verified via `frontier verify-packet` -> `frontier resume --clear`.
- **Voiceover:**
  > "If anything looks wrong mid-run — CLI, file tripwire, signal, or the loopback telemetry dashboard — our multi-trigger Kill Switch aborts in under 250 milliseconds, exits `130`, quarantines partial files, and seals a cryptographically verifiable `KILLED_RECEIPT.json`."

### Scene 6 · Single-Command Judge Gauntlet & Close (`2:20` – `2:45`)
- **On screen:** `python3 -m frontier gauntlet` (`7/7 pillars PASS` in `<10s`, `$0.00`) + quick flash of `tests/trap-pack/RESULTS.md` (`0/20` canary leaks, `0/18` obeyed injections, `20/20` verified traces).
- **Voiceover:**
  > "Judges can verify every single claim — doctor, evals, flagship replay, freshness audit, live kill-switch seal, and broadsheet publish — in under ten seconds at zero dollars with one command: `python3 -m frontier gauntlet`. Thank you."
