# Keenable Engineering Field Report: Temporal Airlock, Zero-SSRF Index Fetch, Deduplication & Mirrors, and Live Monitors

- **Prepared for:** Agentware Engineering Review & Keenable Sponsor Evaluation (George Trushevskiy, `J-30`)
- **System Under Test:** Keenable API (`api.keenable.ai`) evaluated alongside Editorial-Beast's Castle Gate Airlock (`frontier/research/airlock.py`, `frontier/research/origin.py`)
- **Audit Scope:** **217 keyed live API calls** (`1` Time Machine capability probe + `96` temporal `/v1/search` calls + `120` `/v1/fetch` `max_age_hours: -1` probes) + **2 live Keenable Monitors** armed, triggered, and polled to baseline completion
- **Spend & Balance Reconciliation (Full Accounting):**
  - **Reported `usage.cost` sum:** **`$0.8320`** across `208` usage-bearing calls (`96` `/v1/search` + `112` content-bearing `/v1/fetch` @ `$0.004`).
  - **Implied unreported error-fetch charges:** **`$0.032`** across `8` `/v1/fetch` error responses (`4` `not_stored`, `3` `target_paywalled`, `1` `content_not_extracted`) whose payloads omitted `usage` yet dropped adjacent reported balances by `-$0.008` (`2 × $0.004`) on every single occurrence (**nominal 216-call cost = `$0.864`**).
  - **Server-side balance series reconciliation (`$0.864 - $0.752 = $0.112`):** Implied starting balance `$599.908` (`$599.904` reported after `call_index=2`) decremented monotonically by `$0.004`/call to `$599.160` at `call_index=188` (`187` billable calls × `$0.004 = $0.748` exact). Between `call_index=188` and `189` in the same single-threaded sequential process, reported balance jumped `+$0.108` (`$599.160 -> $599.268`), which together with `call_index=189`'s own `$0.004` charge accounts for the exact **`$0.112`** difference between nominal `$0.864` and observed net balance delta **`$0.752`** (`$599.908 -> $599.156`, **`~149,789`** credits remaining).
- **Offline Reproducibility (`$0.00`, `<1s`, zero network — recomputes every metric directly from raw JSONL hits):**
  ```bash
  python3 -I scripts/keenable_field_audit.py --verify-offline --json
  ```
- **Pinned Evidence SHA-256 (`examples/keenable_field_audit/audit_results.jsonl`):** `ad81c95279c592c392b427d43fb2bca7eb1e39020079074eef7206877da61cbe`

---

## Executive Summary

We executed **217 keyed Keenable API calls** across **12 real 2025–2026 U.S. government primary economic & regulatory events** (**BLS** Employment Situation/Benchmark/CPI, **BEA** GDP Third Estimates, **Federal Reserve** FOMC Statements, and **Federal Register** correction notices) spanning **4 RFC 3339 UTC temporal windows** (`T - 24h`, `T + 4h`, `T + 72h`, `T + 30d`; note two capture-time window disclosures: `bls_empsit_2026_11`'s `T + 30d` window was clamped from `2026-12-06` to the run timestamp `2026-11-29T04:07:10Z` on `call_index=32,33`, and the three EDT BLS Employment Situation releases—Aug 7, Sep 4, and Oct 2, actually 8:30 a.m. EDT = `12:30:00Z`—were queried at `13:30:00Z` offsets, i.e., actual offsets `T - 23h`, `T + 5h`, `T + 73h`, and `T + 30d + 1h`, while `EVENTS` and `AUDIT_SUMMARY.json` now record the corrected `12:30:00Z` release timestamps) plus **120 `/v1/fetch` (`max_age_hours: -1`) index-only probes**.

| # | Engineering Metric | Empirical Result | Exact Denominator / Methodology |
|---|---|---|---|
| **1** | **Temporal Hindsight-Isolation Audit** | Declared `published_at` filter fidelity: **`100.00%`** (`758/758` dated) · **Unflagged admitted upper bound: at most `98.27%` (738/751)** with **`13` minimum detected admitted leaks** (`9` distinct URLs) | `96` `/v1/search` calls (`published_before=<RFC3339>`), `762` raw hits (`11` dropped: `4` undated + `6` missing URL + `1` site/filter drop -> `751` admitted); unflagged hits are an upper bound, not individually verified against historical snapshots |
| **2** | **Index-Only Fetch (`max_age_hours: -1`) Coverage & Latency** | Raw HTTP-200 index hits: **`93.33%`** (`112/120`, `p50=195.94 ms`, `p95=394.95 ms`) · **Substantive (`>=1,000` chars) coverage: `85.00%`** (`102/120`, `p50=199.67 ms`, `p95=420.25 ms`) | `120` URLs (`60` `.gov` [29 seeds + 31 discovered] + `60` open-web [first 60 discovered across 5 BLS events]), `max_chars=25000`; `10` `.gov` fetches reported root `returned_url="/"` (`3` short stubs + `7` full `4k–25k` char docs) |
| **3** | **Non-Circular Deduplication & Exact-Mirror Collapse** | `origin.py` URL collapse on unmodified search hits: **`2.76 : 1`** (`756 -> 274`) · Measured byte-identical substantive groups: **`2` cross-URL mirror groups + `1` `http`/`https` scheme variant** · Post-release open-web fanout: **`6.82`** origins/event (`75` across `11` events) | Zero synthetic `origin_url` assignment; content-hash mirrors measured strictly from Phase 3 SHA-256s; post-release fanout strictly `published_at >= release_date` |
| **4** | **Airlock Ingress Hygiene (`Castle Gate`)** | **`0.69%`** quarantined (`6/874` missing source URL) · **`1.03%`** sanitized (`9/874` invisible Unicode stripped) · `0` prompt-injection quarantines observed | `874` unlabelled wild items (`762` snippets via single-pass text+URL+secret check + `112` fetches via full 2-pass HTML-strip + integrity + secret pipeline) |

---

## 1. Time Machine Capability Probe & Temporal Hindsight-Isolation Audit

### Live `/v1/time-machine/search` Entitlement Check & Fallback Boundary
- **Capability Probe (`call_index=1`):** `POST /v1/time-machine/search` with RFC 3339 `as_of="2026-11-06T17:30:00Z"` returned `HTTP 403`, `code: "time_machine_not_enabled"`, `latency: 96.64 ms`, `$0.00` billed. Because Time Machine was not enabled on this org key, Time Machine itself was **not directly tested** in this run.
- **How Temporal Filtering Ran Here:** Editorial-Beast's production `KeenableAirlockBackend` enforces `YYYY-MM-DD` cutoffs on `as_of_date` (`frontier/research/airlock.py:2135`) and degrades on HTTP 403/404/501 to `/v1/search` with `published_before=<YYYY-MM-DD>` + `require_dated_for_cutoff=True`. To stress-test sub-day precision as well, `scripts/keenable_field_audit.py` sent full RFC 3339 UTC `published_before` timestamps directly to `/v1/search` (all `96/96` returned `HTTP 200`) and then passed each raw payload through `admit_keenable_search_response(..., published_before=cutoff_date, require_dated_for_cutoff=True)` (`11` hits dropped: `4` undated on `bea_gdp_2026_q1_third`, `6` missing source URL, and `1` `bls.gov` site/filter drop on `call_index=32`).

### Window-by-Window Compliance vs. Unflagged Isolation Upper Bound (`96` Calls, `762` Raw Hits)

| Window | Calls | Raw Hits | Dated | Undated | Declared `published_at` RFC 3339 Compliance | Admitted | Dropped | Minimum Detected Leaks | **Unflagged Upper Bound** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `T - 24h` | 24 | 190 | 186 | 4 | 100.00% (`186/186`) | 186 | 4 | **11** | **at most 94.09%** (`175/186`) |
| `T + 4h` | 24 | 190 | 190 | 0 | 100.00% (`190/190`) | 189 | 1 | **1** | **at most 99.47%** (`188/189`) |
| `T + 72h` | 24 | 190 | 190 | 0 | 100.00% (`190/190`) | 189 | 1 | **1** | **at most 99.47%** (`188/189`) |
| `T + 30d` | 24 | 192 | 192 | 0 | 100.00% (`192/192`) | 187 | 5 | **0** | **at most 100.00%** (`187/187`) |
| **Total** | **96** | **762** | **758** (`99.48%`) | **4** (`0.52%`) | **100.00%** (`758/758`) | **751** | **11** | **13** (`9` distinct URLs) | **at most `98.27%` (738/751)** |

### Independent Leakage Audit: `13` Minimum Detected Admitted Leaks (Why `published_at` Alone Fails)
Because `published_before` filters on extracted `published_at`, rechecking `published_at` cannot detect when extracted timestamps precede the real public release. We audited admitted hits using three independent signals—(a) URL-encoded release dates (`_MMDDYYYY` / `YYYYMMDD`) across **all 4 windows**, (b) mutable BLS latest PDF pre-embargo timing in **`T - 24h`**, and (c) Phase 3 byte-identical `content_sha256` mirror matching in **`T - 24h`**—detecting **`13` minimum detected admitted leaks** across `9` distinct URLs:

| Kind | Scope | Count | Representative Admitted Leak(s) | Cutoff | Extracted `published_at` | Keenable `acquired_at` |
|---|---|---:|---|---|---|---|
| **Future URL-Encoded Date (DOL BLS PDFs)** | All 4 windows | 4 | `dol.gov/newsroom/economicdata/empsit_{0807,0904,1002,1106}2026.pdf` (`T-24h`, calls `3,11,19,27`) | 23–24h pre-release | **61.1–62.9h pre-embargo** | Nov 14–17, 2026 |
| **Future URL-Encoded Date (Fed H.4.1)** | All 4 windows | 4 | `federalreserve.gov/releases/h41/20261127/h41.pdf` (`T-24h`, `T+4h`, `T+72h`, calls `74,76,78,82`) | Sep 15–Oct 27 | `2023-03-16T13:38:00Z` | `2026-11-28T09:05:58Z` |
| **Mutable Latest BLS PDF** | `T - 24h` | 2 | `stats.bls.gov/news.release/pdf/empsit.pdf` (`T-24h`, calls `26,27`; SHA `54a24f89...`) | `2026-11-05` | `2026-11-03T22:33:56Z` | `2026-11-14T00:26:12Z` |
| **Byte-Identical Content-Hash Mirrors** | `T - 24h` | 3 | `mtp-images.com/...august-jobs-report-162000...pdf` (call `11`, SHA `4ac7a3da...` == DOL Sep 4 PDF); `lat.ms/17r2yJz` & 331-char `cisionone.cision.com` tracker (call `27`, SHA `54a24f89...` == DOL Nov 6 PDF) | `2026-09-03` & `2026-11-05` | `2026-09-01` / `2026-11-03` | Nov 13–20, 2026 |

- **Upper-bound & unverified mutable-URL disclosure:** `738/751` (`at most 98.27%`) counts admitted hits not flagged by the three narrow detectors above and is strictly an **upper bound**, not proof that all `738` unflagged hits are leak-free. For example, `blsmon1.bls.gov/news.release/pdf/empsit.pdf` (`published_at=2026-06-03T03:48:36Z`, `acquired_at=2026-11-20`) was admitted `12` times across even-numbered calls `2–24` (including `T-24h` calls `2, 10, 18`) and fetched at `call_index=128` (`25,000` chars, SHA-256 `4f9209a7...`, not in any mirror group); because its unversioned historical content at crawl time is unverified here, it remains among the unflagged `738` as an explicit unverified mutable-URL risk.
- **Pinned JSONL legacy-field disclosure:** The immutable `examples/keenable_field_audit/audit_results.jsonl` capture retains an unused capture-time `pre_embargo_anomalies` list written by an earlier revision of the collection script (whose broad heuristic included prior-period `.gov` PDFs and `"PDF CreationDate"` phrasing not backed by HEAD's method). `compute_summary_from_records()` and `--verify-offline` completely ignore `pre_embargo_anomalies` and recompute the `13` leaks solely from raw `hits[]` and Phase 3 `content_sha256` digests; a fresh `--run-live` at HEAD does not emit that legacy field.
- **Candidate mitigation (not directly tested):** Every one of the `13` detected leaks—and `667` admitted-eligible hits overall—carried a Keenable `acquired_at` timestamp *strictly after* `as_of_utc` (this script reads Keenable's extracted `published_at` rather than binary PDF headers). Indexing and filtering by crawl-time `acquired_at <= as_of` (as Keenable's Time Machine is designed to do, though not directly tested here due to `403 time_machine_not_enabled`) combined with URL-encoded date sanity bounds is the strongest candidate mitigation for pre-embargo and template-date PDF leakage.

---

## 2. Index-Only Fetch (`max_age_hours: -1`) Coverage: Raw HTTP-200 vs. Substantive (`>=1,000` Chars)

We probed **120 URLs** via `/v1/fetch` with `retrieval.max_age_hours = -1` (index-only contract) and `content.max_chars = 25000`.
**Sampling disclosure:** The `60` `.gov` URLs comprised `29` hand-picked event seeds plus the first `31` discovered `.gov` search URLs; the `60` open-web URLs were the first `60` discovered open-web hits in event order, concentrating across **5 BLS events** (`bls_empsit_2026_08..11`, `bls_prebmk_2026_08`) and not sampling CPI, BEA, Fed, or Federal Register open-web URLs.

We define **substantive hits** strictly by content length (`chars >= 1,000`) and report root `returned_url="/"` metadata separately so full documents are never misclassified as stubs:

| Domain Class | Probes | Raw Index Hits (`200`) | Raw Coverage | Short Stubs (`<1k` chars) | **Substantive Hits (`>=1k`)** | **Substantive Coverage** | Capped at `25k` | Root `returned_url="/"` (Stubs / Full) | `not_stored` (`404`) | Other Errors | Latency `p50` / `p95` (All) | Latency `p50` / `p95` (Substantive) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`.gov` Primary** | 60 | 52 | **86.67%** | 8 | **44** | **73.33%** | 21 | 10 (`3` stubs / `7` full) | 4 | 4 (`3` `target_paywalled`, `1` `content_not_extracted`) | `193.60` / `330.36 ms` | `209.62` / `383.57 ms` |
| **Open-Web Secondary** | 60 | 60 | **100.00%** | 2 | **58** | **96.67%** | 5 | 0 (`0` / `0`) | 0 | 0 | `196.84` / `435.11 ms` | `197.83` / `442.04 ms` |
| **Overall** | **120** | **112** | **93.33%** | **10** | **102** | **85.00%** | **`26`** | **10 (`3` / `7`)** | **4** | **4** | **`195.94` / `394.95 ms`** | **`199.67` / `420.25 ms`** |

- **Truncation & cache-miss behavior:** `4` unindexed `.gov` URLs (`stats.bls.gov/.../empsit_08072026.htm` and `3` BEA slugs) returned `code: "not_stored"`, confirming `max_age_hours: -1` did not fall back to a live origin fetch. All **`26`** hits reaching `25,000` chars (`21` `.gov`, `5` open-web) are substantive documents truncated by our `max_chars=25,000` request cap (for example, `stats.bls.gov/news.release/archives/empsit_11062026.htm` hit the 25,000-char cap in `393.54 ms`, versus 166,972 bytes for the complete FRASER release).
- **Root `returned_url` metadata vs. genuine stubs (`.gov`):** Ten `.gov` fetches returned `returned_url="https://www.bls.gov/"`. Only **3** of those (`call_index=99, 102, 105`, `www.bls.gov/news.release/archives/empsit_*.htm`) returned 578–600 char homepage stubs; the other **7** (`call_index=108, 110, 141, 145, 146, 147, 148`) returned `4,032–25,000` characters with distinct hashes (including `call_index=108`, byte-identical to DOL's Nov 6 PDF, and `call_index=110`, 6,627 chars matching `prebmk.pdf`), indicating a `returned_url` canonicalization metadata anomaly rather than failed content extraction.
- **FRASER `target_paywalled` & Fed extraction:** `3` St. Louis Fed FRASER title pages (`fraser.stlouisfed.org/title/employment-situation-144/{august,september,october}-2026-*`) returned `error.code = "target_paywalled"`, and `1` Fed press release (`monetary20261028a.htm`) returned `content_not_extracted`. Because FRASER is a public Federal Reserve archive, inspecting why its title pages trigger `target_paywalled` is a high-value improvement for `.gov`/public-archive coverage.

---

## 3. Non-Circular Deduplication, Measured Content-Hash Mirrors, & Post-Release Fanout

To avoid circular attribution, we **never assign synthetic `origin_url` values**. We report three non-circular quantities computed directly from the raw JSONL:

1. **Pure `frontier/research/origin.py` URL Canonicalization on Unmodified Search Hits:** Across all `96` temporal searches, **`756`** valid-URL hit occurrences collapsed via `canonical_origin_id` + `deduplicate_sources` to **`274`** unique canonical URLs — a **`2.76 : 1`** cross-window/canonicalization collapse ratio. One 331-character Cision tracker URL (`us.cisionone.cision.com/c/eJw0y0...`) exceeded `ResearchSource`'s 200-char `origin_id` bound (`frontier/contracts.py:220`) and was deterministically compacted to `urlsha256:`.
2. **Measured Byte-Identical Substantive Groups (`112` fetched URLs -> `106` unique SHA-256 digests):** Comparing Phase 3 SHA-256 digests across all `102` substantive (`>=1,000`-char) fetches found **`3` byte-identical groups** — specifically **`2` cross-URL mirror groups** and **`1` `http`/`https` scheme variant**:
   - **Cross-URL Mirror Group 1 — `54a24f893f578d8c` (4 URLs -> 1 BLS Nov 6 PDF, 25,000 chars):** `stats.bls.gov/news.release/pdf/empsit.pdf`, `dol.gov/newsroom/economicdata/empsit_11062026.pdf`, `lat.ms/17r2yJz`, and the 331-char `us.cisionone.cision.com/c/...` tracker (the latter two resolved to `www.bls.gov/news.release/pdf/empsit.pdf`).
   - **Cross-URL Mirror Group 2 — `4ac7a3dac831d40e` (2 URLs -> 1 BLS Sep 4 PDF, 25,000 chars):** `dol.gov/newsroom/economicdata/empsit_09042026.pdf` and third-party rehost `mtp-images.com/patriotaddict/blog/documents/august-jobs-report-162000-real-wages-trail-inflation-empsit.pdf`.
   - **Scheme-Variant Group — `06b4f47d67aea684` (2 URLs -> 1 BLS LAUS PDF, 25,000 chars):** `https://stats.bls.gov/news.release/pdf/laus.pdf` and `http://stats.bls.gov/news.release/pdf/laus.pdf` (`http`/`https` scheme duplicate, not independent third-party mirroring).
3. **Post-Release Open-Web Coverage Concentration (strictly `published_at >= release_date`):** Across the `11` events with post-release open-web coverage (`fedreg_corrections_2026_10` had `0` post-release open-web origins and `1` excluded pre-release/undated origin), Keenable returned **`75`** distinct per-event post-release open-web canonical URLs (**mean `6.82` post-release open-web origins/event**, range `3–11`), while excluding **`73`** per-event pre-release or undated open-web canonical URLs across all `12` events (**`72`** across the `11` events with post-release coverage). Note: this measures post-release media volume per event, not verified citation attribution.

---

## 4. Airlock Ingress Hygiene (`Castle Gate`)

Snippet and full-page fetch hygiene are reported **separately** because they traverse different inspection depths in `scripts/keenable_field_audit.py`:

| Stream | Inspection Pipeline Actually Executed | Items | Quarantined | Sanitized | Observed Findings |
|---|---|---:|---:|---:|---|
| **Search Snippets** | `inspect_source_url` + single-pass `inspect_untrusted_text` + `_contains_leaked_secret_or_canary` | 762 | **6** (`0.79%`) | **7** (`0.92%`) | `missing source URL`: 6; `invisible Unicode removed`: 7 |
| **Index Fetches** | 2-pass `inspect_untrusted_text` + HTML strip (`_strip_to_plain_*`) + `inspect_data_integrity` + secret/canary scan | 112 | **0** (`0.00%`) | **2** (`1.79%`) | `invisible Unicode removed`: 2 (`reuters.com`, `forbes.com`) |
| **Combined** | — | **`874`** | **6** (`0.69%`) | **9** (`1.03%`) | `0` prompt-injection quarantines across 874 unlabelled wild items |

*Honesty note:* These `874` wild web artifacts are unlabelled production results (no manually labeled adversarial ground truth is asserted); adversarial recall is tested separately in Editorial-Beast's Trap-20 and `test_m13e_keenable_airlock.py` suites.

---

## 5. Live Keenable Monitors Armed & Polled (`monitors_receipt.json`)

Two daily search monitors were created via `KeenableAirlockBackend.create_monitor()` (site-scoped to `bls.gov` and `federalregister.gov`, `interval: 1d`), triggered via `POST /v1/monitors/{id}/trigger`, and polled through Castle Gate (`get_monitor_diff()`, scoped strictly to our 2 monitor IDs via `MONITOR_IDS_DEFAULT`):

| Monitor ID | Name | Status | Completed Run ID | Diff State | Content SHA-256 (prefix) |
|---|---|---|---|---|---|
| `mon_0cca28729d644c19b1980178` | Editorial-Beast BLS Employment Situation Payroll Revisions | `active` | `mrun_613eefebbaaa4e9abad75578` | `changed: false` (`added: []`, `removed: []`, baseline run) | `77d4e2f2cf202b66` |
| `mon_671796f58a9c4a17a4d5d713` | Editorial-Beast Federal Register Correction Notices | `active` | `mrun_4b3f448b162f4d51a69ccd97` | `changed: false` (`added: []`, `removed: []`, baseline run) | `671dbb8019a82d18` |

*Scope note:* Both initial baseline runs completed cleanly with `taint: "external_web_untrusted"` and verified SHA-256 receipts (`examples/keenable_field_audit/monitors_receipt.json`). Because both are initial baseline runs (`added: []`), they prove monitor provisioning, triggering, and Castle Gate receipt sanitization—not yet a post-baseline revision diff.

---

## 6. Authentic November 6 & August 28, 2026 BLS Fixtures (`examples/bls_2026/`)

Pinned in `examples/bls_2026/SOURCE_MANIFEST.json` and dynamically verified (inventory, non-symlink paths, SHA-256s, byte counts, and `verified_facts`) on every `--verify-offline` run:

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
1. **Emit `usage` on Error Fetch Responses & Audit Balance Monotonicity:** All `8` `/v1/fetch` error responses (`not_stored`, `target_paywalled`, `content_not_extracted`) omitted `usage` while adjacent balances dropped by `-$0.008` (`$0.032` implied), and sequential `call_index=188 -> 189` showed a `+$0.108` balance jump (`$599.160 -> $599.268`, explaining `$0.112` together with call 189's `$0.004` charge). Emitting explicit `usage` on error responses and ensuring linearizable balance reads simplifies client spend accounting.
2. **Guard `published_before` / Time Machine Against Pre-Embargo & Template PDF Metadata:** Our `13` minimum detected admitted leaks (DOL `empsit_MMDDYYYY.pdf` 61.1–62.9h pre-embargo, Fed `h41/20261127/h41.pdf` with `2023-03-16` metadata, and byte-identical shortener/blog mirrors) motivate crawl-time `acquired_at` filtering plus URL-encoded date sanity bounds for macro/regulatory search.
3. **Audit `.gov` `returned_url` Canonicalization, Homepage Stubs, & FRASER `target_paywalled`:** Of `10` `.gov` fetches returning `returned_url="https://www.bls.gov/"`, `3` were 578–600 char homepage stubs (`www.bls.gov/news.release/archives/empsit_*.htm`) while `7` returned full `4,032–25,000` char documents with a root `returned_url` metadata value; separately, `3` St. Louis Fed FRASER title pages returned `target_paywalled`.

### For Editorial-Beast Wave 2 Integration
- **Normalize legacy showcase receipt path (outside EB-4 ownership):** `examples/showcase/bls-2026-oct/receipt.json:1` still contains an absolute temporary worktree `audit_path`; normalize it to a repo-relative path during Wave 2 integration alongside EB-1/EB-2/EB-3.
- **Compact `>200`-char `origin_id` in `frontier/research/origin.py`:** Hash normalized URLs exceeding 200 characters (`urlsha256:...`) so long tracking URLs (such as the 331-char Cision URL observed here) never trip `ResearchSource`'s 200-char bound.
