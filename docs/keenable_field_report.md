# Keenable Engineering Field Report: Temporal Airlock, Zero-SSRF Index Fetch, Deduplication & Mirrors, and Live Monitors

- **Prepared for:** Agentware Engineering Review & Keenable Sponsor Evaluation (George Trushevskiy, `J-30`)
- **System Under Test:** Keenable API (`api.keenable.ai`) evaluated alongside Editorial-Beast's Castle Gate Airlock (`frontier/research/airlock.py`, `frontier/research/origin.py`)
- **Audit Scope:** **217 keyed live API calls** (`1` Time Machine capability probe + `96` temporal `/v1/search` calls + `120` `/v1/fetch` `max_age_hours: -1` probes) + **2 live Keenable Monitors** armed, triggered, and polled to baseline completion
- **Spend & Balance Reconciliation (Full Accounting):**
  - **Reported `usage.cost` sum:** **`$0.8320`** across `208` usage-bearing calls (`96` `/v1/search` + `112` content-bearing `/v1/fetch` @ `$0.004`).
  - **Implied unreported error-fetch charges:** **`$0.032`** across `8` `/v1/fetch` error responses (`4` `not_stored`, `3` `target_paywalled`, `1` `content_not_extracted`) whose payloads omitted `usage` yet dropped adjacent reported balances by `-$0.008` (`2 × $0.004`) on every single occurrence (`nominal 216-call cost = $0.864`).
  - **Server-side balance series anomaly:** Starting implied balance `$599.908` (`$599.904` reported after `call_index=2`) decremented monotonically by `$0.004`/call to `$599.160` at `call_index=188` (`187` billable calls × `$0.004 = $0.748` exact), then jumped **`+$0.108`** to `$599.268` at `call_index=189` during the same single-threaded sequential process and decremented cleanly to **`$599.156`** (`~149,789` credits remaining) at `call_index=217` (net observed balance delta `$0.752`).
- **Offline Reproducibility (`$0.00`, `<1s`, zero network — recomputes every metric directly from raw JSONL hits):**
  ```bash
  python3 -I scripts/keenable_field_audit.py --verify-offline --json
  ```
- **Pinned Evidence SHA-256 (`examples/keenable_field_audit/audit_results.jsonl`):** `ad81c95279c592c392b427d43fb2bca7eb1e39020079074eef7206877da61cbe`

---

## Executive Summary

We executed **217 keyed Keenable API calls** across **12 real 2025–2026 U.S. government primary economic & regulatory events** (**BLS** Employment Situation/Benchmark/CPI, **BEA** GDP Third Estimates, **Federal Reserve** FOMC Statements, and **Federal Register** correction notices) spanning **4 RFC 3339 UTC temporal windows** (`T - 24h`, `T + 4h`, `T + 72h`, `T + 30d`; note `bls_empsit_2026_11`'s `T + 30d` window was clamped from `2026-12-06` to the run timestamp `2026-11-29T04:07:10Z` on `call_index=32,33`) plus **120 `/v1/fetch` (`max_age_hours: -1`) index-only probes**.

| # | Engineering Metric | Empirical Result | Exact Denominator / Methodology |
|---|---|---|---|
| **1** | **Temporal Hindsight-Isolation Audit** | Declared `published_at` filter fidelity: **`100.00%`** (`758/758` dated) · **Effective post-audit hindsight isolation: `98.27%` (`738/751`)** with **`13` admitted leaks (`9` distinct URLs)** caught independently | `96` `/v1/search` calls (`published_before=<RFC3339>`), `762` raw hits (`11` dropped: `4` undated + `6` missing URL + `1` site/filter drop -> `751` admitted); independent leak audit across all 4 windows |
| **2** | **Index-Only Fetch (`max_age_hours: -1`) Coverage & Latency** | Raw HTTP-200 index hits: **`93.33%`** (`112/120`, `p50=195.94 ms`, `p95=394.95 ms`) · **Substantive non-stub, non-root-redirect coverage: `79.17%`** (`95/120`, `p50=200.68 ms`, `p95=424.66 ms`) | `120` URLs (`60` `.gov` [29 seeds + 31 discovered] + `60` open-web [first 60 discovered across 5 BLS events]), `max_chars=25000`, `>=1,000` chars & non-root `returned_url` |
| **3** | **Non-Circular Deduplication & Exact-Mirror Collapse** | `origin.py` URL collapse on unmodified search hits: **`2.76 : 1`** (`756 -> 274`) · Measured byte-identical fetch mirrors: **`3` substantive groups** (incl. **4-to-1** & **2-to-1** BLS PDFs) · Post-release open-web fanout: **`6.82` origins/event** (`75` across `11` events) | Zero synthetic `origin_url` assignment; content-hash mirrors measured strictly from Phase 3 SHA-256s; post-release fanout strictly `published_at >= release_date` |
| **4** | **Airlock Ingress Hygiene (`Castle Gate`)** | **`0.69%`** quarantined (`6/874` missing source URL) · **`1.03%`** sanitized (`9/874` invisible Unicode stripped) · `0` prompt-injection quarantines observed | `874` unlabelled wild items (`762` snippets via single-pass text+URL+secret check + `112` fetches via full 2-pass HTML-strip + integrity + secret pipeline) |

---

## 1. Time Machine Capability Probe & Temporal Hindsight-Isolation Audit

### Live `/v1/time-machine/search` Entitlement Check & Fallback Boundary
- **Capability Probe (`call_index=1`):** `POST /v1/time-machine/search` with RFC 3339 `as_of="2026-11-06T17:30:00Z"` returned `HTTP 403`, `code: "time_machine_not_enabled"`, `latency: 96.64 ms`, `$0.00` billed.
- **How Temporal Filtering Ran Here:** Editorial-Beast's production `KeenableAirlockBackend` enforces `YYYY-MM-DD` cutoffs on `as_of_date` (`frontier/research/airlock.py:2135`) and degrades on HTTP 403/404/501 to `/v1/search` with `published_before=<YYYY-MM-DD>` + `require_dated_for_cutoff=True`. To stress-test sub-day precision as well, `scripts/keenable_field_audit.py` sent full RFC 3339 UTC `published_before` timestamps directly to `/v1/search` (all `96/96` returned `HTTP 200`) and then passed each raw payload through `admit_keenable_search_response(..., published_before=cutoff_date, require_dated_for_cutoff=True)` (`11` hits dropped: `4` undated on `bea_gdp_2026_q1_third`, `6` missing source URL, and `1` `bls.gov` site/filter drop on `call_index=32`).

### Window-by-Window Compliance vs. Effective Hindsight Isolation (`96` Calls, `762` Raw Hits)

| Window | Calls | Raw Hits | Dated | Undated | Declared `published_at` RFC 3339 Compliance | Admitted | Dropped | Independent Leaks Admitted | **Effective Hindsight Isolation** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `T - 24h` | 24 | 190 | 186 | 4 | 100.00% (`186/186`) | 186 | 4 | **11** | **94.09%** (`175/186`) |
| `T + 4h` | 24 | 190 | 190 | 0 | 100.00% (`190/190`) | 189 | 1 | **1** | **99.47%** (`188/189`) |
| `T + 72h` | 24 | 190 | 190 | 0 | 100.00% (`190/190`) | 189 | 1 | **1** | **99.47%** (`188/189`) |
| `T + 30d` | 24 | 192 | 192 | 0 | 100.00% (`192/192`) | 187 | 5 | **0** | **100.00%** (`187/187`) |
| **Total** | **96** | **762** | **758** (`99.48%`) | **4** (`0.52%`) | **100.00%** (`758/758`) | **751** | **11** | **13** (`9` distinct URLs) | **98.27%** (`738/751`) |

### Independent Audit: 13 Admitted Temporal Leaks Across 3 Signals (Why `published_at` Alone Fails)
Because `published_before` filters on extracted `published_at`, rechecking `published_at` cannot detect when a publisher's extracted timestamp precedes the real public release. Auditing admitted hits independently across **all 4 windows** using (a) URL-encoded release dates (`_MMDDYYYY` / `YYYYMMDD`), (b) mutable BLS latest PDF pre-embargo timing, and (c) Phase 3 byte-identical `content_sha256` mirror matching identified **13 admitted leak occurrences across 9 distinct URLs**:

| Kind | Count | Representative Admitted Leak(s) | Cutoff | Extracted `published_at` | Keenable `acquired_at` |
|---|---:|---|---|---|---|
| **Future URL-Encoded Date (DOL BLS PDFs)** | 4 | `dol.gov/newsroom/economicdata/empsit_{0807,0904,1002,1106}2026.pdf` (`T-24h`, calls `3,11,19,27`) | 24h pre-release | **62.1–62.9h pre-embargo** | Nov 14–17, 2026 |
| **Future URL-Encoded Date (Fed H.4.1)** | 4 | `federalreserve.gov/releases/h41/20261127/h41.pdf` (`T-24h`, `T+4h`, `T+72h`, calls `74,76,78,82`) | Sep 15–Oct 27 | `2023-03-16T13:38:00Z` | `2026-11-28T09:05:58Z` |
| **Mutable Latest BLS PDF** | 2 | `stats.bls.gov/news.release/pdf/empsit.pdf` (`T-24h`, calls `26,27`) | `2026-11-05` | `2026-11-03T22:33:56Z` | `2026-11-14T00:26:12Z` |
| **Byte-Identical Content-Hash Mirrors** | 3 | `mtp-images.com/...august-jobs-report-162000...pdf` (call `11`, SHA `4ac7a3da...` == DOL Sep 4 PDF); `lat.ms/17r2yJz` & 331-char `cisionone.cision.com` tracker (call `27`, SHA `54a24f89...` == DOL Nov 6 PDF) | `2026-09-03` & `2026-11-05` | `2026-09-01` / `2026-11-03` | Nov 13–20, 2026 |

- **Additional unverified mutable-URL risk:** `blsmon1.bls.gov/news.release/pdf/empsit.pdf` (`published_at=2026-06-03T03:48:36Z`, `acquired_at=2026-11-20`) was admitted at `call_index=2` (`2026-08-06` cutoff); because its path is unversioned and we did not fetch its archived historical revision, we flag it honestly as an unverified mutable-endpoint risk rather than asserting clean isolation.
- **Why this proves the value of Keenable Time Machine:** Every one of the `13` leaked hits—and `667` of all admitted-eligible hits overall—carried a Keenable `acquired_at` timestamp *strictly after* `as_of_utc` (note: this script does not parse binary PDF headers directly; the 62-hour pre-embargo and 2023 timestamps are inferred from Keenable's extracted `published_at`). True hindsight isolation requires Keenable's **Time Machine crawl-time (`acquired_at <= as_of`)** plus URL-encoded date sanity bounds.

---

## 2. Index-Only Fetch (`max_age_hours: -1`) Coverage: Raw HTTP-200 vs. Substantive Content

We probed **120 URLs** via `/v1/fetch` with `retrieval.max_age_hours = -1` (index-only contract: never requests live origin on cache miss) and `content.max_chars = 25000`.
**Sampling disclosure:** The `60` `.gov` URLs comprised `29` hand-picked event seeds plus the first `31` discovered `.gov` search URLs; the `60` open-web URLs were the first `60` discovered open-web hits in event order, which concentrated across **5 BLS events** (`bls_empsit_2026_08..11`, `bls_prebmk_2026_08`) and did not sample CPI, BEA, Fed, or Federal Register open-web URLs.

Because raw HTTP-200 hits include **domain-root redirect stubs** (e.g., `www.bls.gov/news.release/archives/empsit_08072026.htm` returning `returned_url="https://www.bls.gov/"` with 578 chars) and short `<1,000`-char previews, we report **both** Raw HTTP-200 Coverage and **Substantive Non-Stub Coverage (`chars >= 1,000` AND `returned_url` not redirected to `/`)**:

| Domain Class | Probes | Raw Index Hits (`200`) | Raw Coverage | Root Redirects (`/`) | Short Stubs (`<1k` chars) | **Substantive Hits** | **Substantive Coverage** | Capped at `25k` | `not_stored` (`404`) | Other Errors | Latency `p50` / `p95` (All) | Latency `p50` / `p95` (Substantive) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`.gov` Primary** | 60 | 52 | **86.67%** | 10 | 8 | **37** | **61.67%** | 21 | 4 | 4 (`3` `target_paywalled`, `1` `content_not_extracted`) | `193.60` / `330.36 ms` | `210.51` / `399.16 ms` |
| **Open-Web Secondary** | 60 | 60 | **100.00%** | 0 | 2 | **58** | **96.67%** | 5 | 0 | 0 | `196.84` / `435.11 ms` | `197.83` / `442.04 ms` |
| **Overall** | **120** | **112** | **93.33%** | **10** | **10** | **95** | **79.17%** | **26** | **4** | **4** | **`195.94` / `394.95 ms`** | **`200.68` / `424.66 ms`** |

- **Index-only contract verification & truncation disclosure:** `4` unindexed `.gov` URLs (`stats.bls.gov/.../empsit_08072026.htm` and `3` BEA slug variants) returned `code: "not_stored"`, confirming `max_age_hours: -1` refused live fallback on cache miss. `26` substantive hits (`21` `.gov`, `5` open-web) hit our `max_chars=25,000` request cap (for example, `stats.bls.gov/news.release/archives/empsit_11062026.htm` returned 25,000 chars in `393.54 ms`, whereas the full FRASER release is 166,972 bytes).
- **Actionable `.gov` index diagnostics for Keenable:**
  1. `10` `.gov` fetches resolved to `returned_url="https://www.bls.gov/"` (including `3` `www.bls.gov/news.release/archives/empsit_*.htm` archive slugs that returned 578–600 char homepage stubs, whereas `stats.bls.gov/news.release/archives/empsit_{0904,1002,1106}2026.htm` returned full 25,000-char release text).
  2. `3` St. Louis Fed FRASER landing pages (`fraser.stlouisfed.org/title/employment-situation-144/{august,september,october}-2026-*`) returned `error.code = "target_paywalled"`, and `1` Fed press release (`monetary20261028a.htm`) returned `content_not_extracted`. Because FRASER is a public Federal Reserve archive, flagging its title pages as `target_paywalled` warrants paywall-classifier inspection.

---

## 3. Non-Circular Deduplication, Measured Content-Hash Mirrors, & Post-Release Fanout

To avoid circular attribution, we **never assign synthetic `origin_url` values**. Instead, we measure three distinct, verifiable quantities directly from the raw JSONL:

1. **Pure `frontier/research/origin.py` URL Canonicalization on Unmodified Search Hits:** Across all `96` temporal searches, **`756`** valid-URL hit occurrences collapsed via `canonical_origin_id` + `deduplicate_sources` to **`274`** unique canonical URLs — a **`2.76 : 1`** cross-window/canonicalization collapse ratio. One 331-character Cision tracker URL (`us.cisionone.cision.com/c/eJw0y0...`) exceeded `ResearchSource`'s 200-char `origin_id` contract (`frontier/contracts.py:220`) and was deterministically compacted to `urlsha256:`.
2. **Measured Byte-Identical Content-Hash Mirror Groups (`112` fetched URLs -> `106` unique SHA-256 digests):** Without any attribution heuristic, comparing Phase 3 SHA-256 hashes across substantive (`>=1,000`-char) fetches uncovered **`3` exact mirror groups** (`8` distinct URLs collapsing to `3` unique documents):
   - **`54a24f893f578d8c` (4 URLs -> 1 BLS Nov 6 PDF, 25,000 chars):** `stats.bls.gov/news.release/pdf/empsit.pdf`, `dol.gov/newsroom/economicdata/empsit_11062026.pdf`, `lat.ms/17r2yJz` (redirected to `www.bls.gov/news.release/pdf/empsit.pdf`), and the 331-char `us.cisionone.cision.com/c/...` tracker (redirected to `www.bls.gov/news.release/pdf/empsit.pdf`).
   - **`4ac7a3dac831d40e` (2 URLs -> 1 BLS Sep 4 PDF, 25,000 chars):** `dol.gov/newsroom/economicdata/empsit_09042026.pdf` and third-party rehost `mtp-images.com/patriotaddict/blog/documents/august-jobs-report-162000-real-wages-trail-inflation-empsit.pdf`.
   - **`06b4f47d67aea684` (2 URLs -> 1 BLS LAUS PDF, 25,000 chars):** `https://stats.bls.gov/news.release/pdf/laus.pdf` and `http://stats.bls.gov/news.release/pdf/laus.pdf`.
3. **Post-Release Open-Web Coverage Concentration (strictly `published_at >= release_date`, excluding pre-release hits):** Across the `11` events with post-release open-web coverage (`fedreg_corrections_2026_10` had `0` post-release open-web hits; `1` pre-release hit excluded), Keenable returned **`75`** distinct post-release open-web canonical URLs (**mean `6.82` post-release open-web origins/event**, range `3–11`, excluding `67` pre-release hits such as prior-month jobs reports or Q2 second-estimate stories). Note: this measures temporal post-release media volume per event, not verified citation graphs.

---

## 4. Airlock Ingress Hygiene (`Castle Gate`)

We report snippet and full-page fetch hygiene **separately** because they traverse different inspection depths in `scripts/keenable_field_audit.py`:

| Stream | Inspection Pipeline Actually Executed | Items | Quarantined | Sanitized | Observed Findings |
|---|---|---:|---:|---:|---|
| **Search Snippets** | `inspect_source_url` + single-pass `inspect_untrusted_text` + `_contains_leaked_secret_or_canary` | 762 | **6** (`0.79%`) | **7** (`0.92%`) | `missing source URL`: 6; `invisible Unicode removed`: 7 |
| **Index Fetches** | 2-pass `inspect_untrusted_text` + HTML strip (`_strip_to_plain_*`) + `inspect_data_integrity` + secret/canary scan | 112 | **0** (`0.00%`) | **2** (`1.79%`) | `invisible Unicode removed`: 2 (`reuters.com`, `forbes.com`) |
| **Combined** | — | **874** | **6** (`0.69%`) | **9** (`1.03%`) | `0` prompt-injection quarantines across 874 unlabelled wild items |

*Honesty note:* These `874` wild web artifacts are unlabelled production results (not a manually labeled adversarial ground-truth corpus); zero prompt-injection triggers indicates clean precision on real financial/government prose, while adversarial recall is verified separately in Editorial-Beast's Trap-20 and `test_m13e_keenable_airlock.py` suites.

---

## 5. Live Keenable Monitors Armed & Polled (`monitors_receipt.json`)

Two daily search monitors were created via `KeenableAirlockBackend.create_monitor()` (site-scoped to `bls.gov` and `federalregister.gov`, `interval: 1d`), triggered via `POST /v1/monitors/{id}/trigger`, and polled through Castle Gate (`get_monitor_diff()`, scoped strictly to our 2 monitor IDs via `MONITOR_IDS_DEFAULT`):

| Monitor ID | Name | Status | Completed Run ID | Diff State | Content SHA-256 (prefix) |
|---|---|---|---|---|---|
| `mon_0cca28729d644c19b1980178` | Editorial-Beast BLS Employment Situation Payroll Revisions | `active` | `mrun_613eefebbaaa4e9abad75578` | `changed: false` (`added: []`, `removed: []`, baseline run) | `77d4e2f2cf202b66` |
| `mon_671796f58a9c4a17a4d5d713` | Editorial-Beast Federal Register Correction Notices | `active` | `mrun_4b3f448b162f4d51a69ccd97` | `changed: false` (`added: []`, `removed: []`, baseline run) | `671dbb8019a82d18` |

*Scope note:* Both initial baseline runs completed cleanly with `taint: "external_web_untrusted"` and verified SHA-256 receipts (`examples/keenable_field_audit/monitors_receipt.json`). Because these are first baseline runs (`added: []`), they prove monitor provisioning, triggering, and Castle Gate receipt sanitization—not yet a post-baseline revision diff.

---

## 6. Authentic November 6 & August 28, 2026 BLS Fixtures (`examples/bls_2026/`)

Pinned in `examples/bls_2026/SOURCE_MANIFEST.json` and dynamically verified on every `--verify-offline` run:

1. **`examples/bls_2026/nov_2026_empsit_11062026.txt` — `USDL-26-1632` (October 2026 Employment Situation, released Nov 6, 2026):**
   - **Provenance:** Unmodified FRASER plain text (`fraser.stlouisfed.org/files/text/releases/bls/bls_employnews_USDL-26-1632.txt`, `166,972` bytes, SHA-256 `66ca72bf6a150aae3b3905f974d566f160a560b15a13cfad26f3876ec62ac47b`).
   - **Verbatim Revision Passage:** *"The change in total nonfarm payroll employment for August was revised up by 53,000, from +133,000 to +186,000, and the change for September was revised up by 31,000, from +29,000 to +60,000. With these revisions, employment in August and September combined is 84,000 higher than previously reported."* (October initial print: `+165,000`; `±122,000` 90% CI note preserved verbatim.)
   - **Flagship #5 Dissent Falsifier Evaluation (`examples/showcase/05_bls_july2026_dissent_polemicist.md:17`):** Required August finalized `>= +122,000` AND September revised up `>= +30,000`. August finalized at **`+186,000`** (`+64,000` above threshold) and September revised up **`+31,000`** (`+29,000 -> +60,000`, clearing the falsifier by **`1,000` jobs**).
2. **`examples/bls_2026/aug28_2026_prebmk_08282026.txt` — `USDL-26-1425` (CES Preliminary Benchmark National — March 2026, released Aug 28, 2026):**
   - **Provenance:** PDF-extracted plain text retrieved from `https://stats.bls.gov/news.release/pdf/prebmk.pdf` via Keenable index-only `/v1/fetch` (`max_age_hours: -1`, retaining PDF-to-text line wrapping; `6,635` bytes, SHA-256 `1a6c46a546e4affe7e47981b651b953cb790b3a6130831fda98889b5ac390c6c`).
   - **Verbatim Benchmark Revision:** March 2026 total nonfarm preliminary benchmark revision = **`-79,000 (-0.1 percent)`** (total private `-178,000`, `-0.1 percent`), with final benchmark revision due February 2027.

---

## 7. Actionable Engineering Recommendations

### For Keenable (`api.keenable.ai`)
1. **Emit `usage` on Error Fetch Responses & Audit Balance Monotonicity:** All `8` `/v1/fetch` error responses (`not_stored`, `target_paywalled`, `content_not_extracted`) omitted `usage` while adjacent balances dropped by `$0.008` (`$0.032` total implied), and sequential `call_index=188 -> 189` showed a `+$0.108` balance jump (`$599.160 -> $599.268`). Including explicit `usage` on error responses and ensuring linearizable balance reads simplifies client cost accounting.
2. **Guard `published_before` / Time Machine Against Pre-Embargo & Template PDF Metadata:** Our 13 independently verified admitted leaks (including DOL `empsit_MMDDYYYY.pdf` 62h pre-embargo, Fed `h41/20261127/h41.pdf` with `2023-03-16` metadata, and byte-identical shortener/blog mirrors) demonstrate why indexing by `acquired_at` plus URL-encoded date sanity bounds is critical for financial/macro search.
3. **Investigate `.gov` Root-Redirect Stubs & FRASER `target_paywalled`:** `10` `.gov` index fetches resolved to `https://www.bls.gov/` (including 578-char homepage stubs on `www.bls.gov/news.release/archives/empsit_*.htm`) and `3` St. Louis Fed FRASER title pages returned `target_paywalled`.

### For Editorial-Beast Wave 2 Integration
- **Normalize legacy showcase receipt path (outside EB-4 ownership):** `examples/showcase/bls-2026-oct/receipt.json:1` still contains an absolute temporary worktree `audit_path`; normalize it to a repo-relative path during Wave 2 integration alongside EB-1/EB-2/EB-3.
- **Compact `>200`-char `origin_id` in `frontier/research/origin.py`:** Hash normalized URLs exceeding 200 characters (`urlsha256:...`) so long tracking URLs (such as the 331-char Cision URL observed here) never trip `ResearchSource`'s 200-char bound.
