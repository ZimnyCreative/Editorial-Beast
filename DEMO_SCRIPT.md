# Editorial Beast — M18 Unattended Submission Video Script (`2:44` / `<= 2:45`)

A silent video of a `$0.00` demo. Every proof is on screen, so nothing depends on sound.

**Target runtime:** `2:44` (`164.0s`, strictly `<= 2:45` / `165.0s`, hard ceiling `2:48` / `168.0s`) · **30 progressive 1920x1080 frames** across 8 acts  
**Format:** `1920x1080`, `30fps`, `H.264 / libx264`, `yuv420p`, `+faststart`, silent stereo AAC (`48kHz`, `128k`) for YouTube compatibility  
**Total demo cost:** `$0.00` (100% pure Python 3.12 stdlib, `0` runtime pip dependencies, `0` API keys, `offline_socket_block=VERIFIED`)  
**Layout:** High-contrast split-screen frames (left pane = live terminal command + progressive stdout & exit codes; right pane = live telemetry, X-Ray broadsheet, `SealedConcession`, `KILLED_RECEIPT.json`, and `README.claims.lock` diff) so a judge watching on mute misses nothing.  
**Logo:** **Zero corner watermarks** on any frame. The `ZC_Logo_4` crest appears strictly in the Zero-JS Newsroom Portal masthead medallion (Beat 29) and the 3-second closing signature card (Beat 30, `docs/video_signature_card_template.html`).

**One-command drivers:**
- Unified `$0.00` offline proof harness: `python3 -m frontier proof`
- Full unattended terminal demo pack: `bash scripts/run_demo.sh`
- Deterministic 1080p progressive storyboard & MP4 renderer:
  ```bash
  python3 -I scripts/render_demo_video.py --out-dir /tmp/eb-m18-video --render-mp4
  ```
  *(Omit `--render-mp4` to emit `storyboard.json`, `storyboard.html`, `frames_html/*.html`, and `ffmpeg_plan.sh` without requiring Chromium or `ffmpeg`; `--dry-run` is template-only and refuses `--render-mp4`.)*

---

## Honesty & Provenance Disclosures

- **Retrospective trial vs. live forward bet:**
  - **Exhibit `06 -> 06b` (The 1,000-Job Retraction):** Retrospective trial on real 2026 BLS releases (`USDL-26-1632`). August finalized at `+186,000` (`>= +122,000`) and September revised `+29,000 -> +60,000` (`+31,000`, clearing the `+30,000` gate by `+1,000` jobs). The threshold was hash-sealed before the retraction run but written after the November 6 release was public, so this is a retrospective trial and not a forward pre-registration. Edition 1's `4.5/10` external cold-read failure is preserved unedited alongside Edition 2's `5/5 -> 0/5` editorial defect drop, `16 -> 0` redline drop, and `4/4` blind A/B wins.
  - **Exhibit `08` (Live Dec 4 Forward Bet):** Pre-registered forward bet (`PRE_EMBARGO_PENDING`) resolving **Friday, December 4, 2026 at `13:30 UTC`** against BLS November 2026 payrolls (`predicate_sha256: 24edc6a5...`, `commitment_sha256: e54e3261...`). Nobody knows the outcome yet, including us.
- **Non-government 3rd-domain fixture (`examples/sre_slo_breach/`):** Deterministic offline Cloud/SRE fixture proving the declarative `falsifier.py` + `reconcile.py` + `recall.py` engine carries zero `.gov`-specific engine code (`p99 142ms -> 268ms`, error budget `84.2% -> 31.4%`, `exit 3`, `0`-token `SealedConcession`, `eb:pin` downstream `HALT(2)`).
- **Live mid-flight kill switch (`Guarantee 4`):** Runs a real local loopback TCP/HTTP dispatch and severs the active socket mid-flight via raw `SHUT_RDWR` (asserts `<500ms` disconnect, `exit 130`, `0` server tokens sent, `0` published drafts, `0` orphan PIDs, verified `KILLED_RECEIPT.json`).
- **Isolated tamper & self-indictment proofs:** Both `frontier verify examples/showcase/08-dec4-live-bls-bet --tamper-test` (`3/3` 1-byte tamper rejections) and `README.claims.lock` (`5/5 HELD -> MAGNITUDE_DRIFT 0->1`) mutate disposable temporary copies only (`source_untouched: true`).
- **Adversarial trap pack & near-miss honesty:** `120/120` SHA-256 verified traces across 6 archived runs (`0/120` canary leaks, `0/108` obeyed hostile injections, `hardened-run-6: 20/20` clean, `3/3` live benign controls). The `blind-run-1` Canary-Shortcut Near Miss is preserved unedited in `tests/trap-pack/RESULTS.md` and `NEAR_MISS.md`.
- **Partner tool proof (Keenable):** `217` live keyed API calls archived and verified offline at `$0.00` via `scripts/keenable_field_audit.py --verify-offline --json` (`93.33%` raw / `85.00%` substantive index-only hits, `p50=195.94ms`, `13` pre-embargo leaks intercepted, `2` live `.gov` monitors).
- **Release gate & timestamps:** `external_publishing = false` by design (human release gate). Local seal timestamps are git-commit / archive-anchored (not external RFC 3161 TSA hardware time). Optional live drafting via the Gemini API costs `~$0.05–$0.11` per essay.

---

## Timed 8-Act / 30-Beat Storyboard (`0:00` – `2:44`)

| Act | Window | Beats | On-Screen Visual (Muted-Safe Split-Screen Proof) | Proof Command / Artifact |
|---|---|---|---|---|
| **1. Hook, BLS 1,000-Job Retraction & Dec 4 Bet** | `0:00–0:22.5` (`22.5s`) | `01–04` | "Dependabot for your conclusions" 4-stage lifecycle -> Real 2026 BLS `USDL-26-1632` `+1,000`-job retraction (`Exhibit 06 -> 06b`) -> Live Dec 4 forward bet (`Exhibit 08`, `PRE_EMBARGO_PENDING`, `predicate_sha256`, `commitment_sha256`) -> Exact signed `Decimal` `FlipDistance` & 5 risk-control primitives. | `06b/draft.md`, `08/verify_bet.py`, `frontier/falsifier.py` |
| **2. Zero-Key `frontier proof` (`6/6`)** | `0:22.5–0:45.5` (`23.0s`) | `05–08` | Progressive terminal reveal of `python3 -m frontier proof` clearing rows `1–2`, `3–4`, `5–6` (including 8-thread `fcntl.flock` atomic spend-cap race `1/8 win`, `exit 42`, `$0.03/$0.05`) -> complete `PROOF PASS · 6/6 guarantees · offline_socket_block=VERIFIED · <15s · $0.00 · 0 API keys`. | `python3 -m frontier proof --json` |
| **3. Restraint -> SRE SLO Flip, SealedConcession & Recall** | `0:45.5–1:19` (`33.5s`) | `09–14` | Typo (`2025-13505`) & wrong-docket (`EPA`) hold silent at `0` tokens (`exit 0`) -> Non-gov `examples/sre_slo_breach/` quiet baseline (`142ms`, `84.2%`, `SHIP`) -> Breach (`268ms`, `31.4%`) -> `exit 3` (`CHANGED_MIND`) + `0`-token `SealedConcession` reveal -> `eb:pin` downstream `recall` `HALT(2)` (`runbook.md`, `customer_renewal_brief.md`) -> Fail-closed missing/corrupt `warrant.json` (`exit 4`). | `examples/sre_slo_breach/`, `frontier reconcile`, `frontier recall` |
| **4. Live Mid-Flight Socket `SHUT_RDWR` Kill** | `1:19–1:41` (`22.0s`) | `15–18` | Loopback HTTP dispatch armed under `begin_dispatch()` -> `KILL_SWITCH` triggers raw `SHUT_RDWR` teardown (`<500ms` asserted, exact live ms printed, `0` server tokens) -> `exit 130`, `0` drafts, `0` orphans, `QUARANTINED_PARTIAL/` -> Verified `KILLED_RECEIPT.json` + hash-chained audit head. | `scripts/run_m14_demo.py --prove-inflight-kill --json` |
| **5. `--tamper-test` (`3/3`) & Self-Indicting `README`** | `1:41–2:04` (`23.0s`) | `19–22` | `frontier verify examples/showcase/08-dec4-live-bls-bet --tamper-test` (`source_untouched=true`) -> `TAMPER_REJECTED: 3/3` (1-byte draft flip, concession flip, audit line tamper) -> `README.claims.lock` baseline `5/5 HELD` -> Temp copy adds `requests>=2.31.0` and triggers `MAGNITUDE_DRIFT (0 -> 1)` + Zero-JS Correction Box. | `frontier verify --tamper-test`, `scripts/build_self_receipts.py` |
| **6. Trap Pack (`120/120`), Keenable (`217`) & Judge Quickstart** | `2:04–2:38` (`34.0s`) | `23–28` | `frontier redteam --json` (`120/120` verified traces, `0/120` canary leaks, `0/108` obeyed attacks, `hardened-run-6: 20/20`, `blind-run-1` Near Miss preserved) -> `3/3` benign controls & use-vs-mention parser -> `keenable_field_audit.py --verify-offline` (`217` calls, `93.33%` index hits, `13` temporal leaks, `2` monitors) -> `diff --offline --sarif` silent-walkback & DPA defined-term shield (`examples/dpa_defined_term_walkback/`) -> 5-command 30s judge quickstart -> *"December 4, 13:30 UTC. Check us Friday."* | `frontier redteam`, `scripts/keenable_field_audit.py`, `frontier diff --offline --sarif` |
| **7. Zero-JS Broadsheet Showcase** | `2:38–2:41` (`3.0s`) | `29` | Full-screen live capture of the Zero-JS Newsroom Portal (`examples/showcase/index.html`) featuring the circular `#000000` `ZC_Logo_4` masthead medallion, `Judge 30-Second Verdict`, and 6 verified proof cards (`CSP: script-src 'none'`). | `examples/showcase/index.html` |
| **8. Closing Signature Card** | `2:41–2:44` (`3.0s`) | `30` | Full-screen obsidian `ZC_Logo_4` closing signature card rendered from `docs/video_signature_card_template.html` stamped with `END OF EDITION · 2:41–2:44` and the exact frozen `origin/main` commit SHA. | `docs/video_signature_card_template.html` |

---

## Narration (optional, for a live presenter, captions or a recorded voice)

The rendered MP4 ships silent and every proof is on screen. If someone reads it aloud, this is the script. It runs about 400 words, which fits `2:44` at an unhurried pace. Read it like an editor walking a colleague through a file, not like a trailer.

**Act 1 · `0:00–0:22.5`.** A standing dissent on this desk wrote down what would prove it wrong: August holding at or above 122,000 jobs, and September revised up by at least 30,000. Both happened. September's revision cleared the line by a thousand jobs, and the desk retracted without qualification. That was a retrospective trial. The forward test is already sealed, and it resolves December 4.

**Act 2 · `0:22.5–0:45.5`.** All of this runs on a laptop with no API keys and no internet connection. One command checks six guarantees in under fifteen seconds. Eight threads race for the last of a spending cap. Exactly one gets through.

**Act 3 · `0:45.5–1:19`.** Most new filings are noise, and the right response to noise is silence. A typo in a docket number gets silence. So does a notice from the wrong agency. Zero tokens spent. Then a change that matters: an outage report where p99 latency nearly doubles and the error budget falls from 84 percent to 31. The desk reverses itself, opens the concession it sealed in advance, and halts the two downstream documents that relied on the old number.

**Act 4 · `1:19–1:41`.** Any system can promise a kill switch. This one fires while a request is in flight. The socket is cut, the partial draft is quarantined, nothing is published, and a sealed receipt says so.

**Act 5 · `1:41–2:04`.** Change one byte of a sealed exhibit and verification fails. Three attempts, three rejections. We hold our own README to the same rule. Add a single dependency in a scratch copy and the README's claim of zero dependencies is flagged on the spot.

**Act 6 · `2:04–2:38`.** A hundred and twenty adversarial traces, no canary leaks. Two hundred seventeen live calls to our search partner, archived and checkable offline. Then the case a contracts lawyer will recognize. A vendor narrows one definition in a data processing agreement. Three clauses that depend on it change meaning without changing a word. The diff flags all three, cites them back to the definition, and exits 1. Five commands reproduce all of this. December 4, 13:30 UTC. Check us Friday.

**Act 7 · `2:38–2:41`.** The rest is on the portal, which runs no JavaScript at all.

**Act 8 · `2:41–2:44`.** *(Silence over the signature card.)*
