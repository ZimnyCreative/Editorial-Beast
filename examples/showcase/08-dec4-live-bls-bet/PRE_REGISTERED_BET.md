# Pre-Registered Bet: The December 4 Payroll Test

**Status at registration: pending.** The BLS *Employment Situation — November 2026* is scheduled for Friday, December 4, 2026 at 8:30 a.m. EST (`2026-12-04T13:30:00Z`). Nothing in this file reports its contents. The bet file declares a registration time of `2026-11-29T20:00:00Z`.

## What is being tested

Edition 2 of Flagship #6 retracted a one-way erosion thesis. It kept a narrower reading: late-summer and early-autumn payroll revisions reflect two-way sample-and-seasonal variance around positive hiring, not systematic downward late-reporting erosion. This bet puts two specific downside tripwires under that reading.

- `FALSIFIER_MET` means at least one registered tripwire fired. Under the terms of this bet, the narrower reading failed.
- `NO_NEW_EDITION_HELD` means neither tripwire fired. The reading survived this test, which does not prove it.

## Prior baseline

- Release: `USDL-26-1632`, published November 6, 2026.
- File: `examples/showcase/06-bls-dissent-correction/corpus/03_employment_situation_october_2026_usdl_26_1632.txt`
- SHA-256: `66ca72bf6a150aae3b3905f974d566f160a560b15a13cfad26f3876ec62ac47b`
- Schedule citation, lines 153–154: "The Employment Situation for November 2026 is scheduled to be published on Friday, December 4, 2026, at 8:30 a.m. (ET)."

The same release states:

> "The change in total nonfarm payroll employment for August was revised up by 53,000, from +133,000 to +186,000, and the change for September was revised up by 31,000, from +29,000 to +60,000."

It also reports a 165,000 October gain, higher than the average monthly gain of 48,000 over the prior 12 months.

## The sealed predicate

`predicate_sha256`:

```text
24edc6a527af9d294439889dc18e4d7c685607287e927d317c6a1a256be00f03
```

The two clauses are independent and joined by `OR`. Either one is enough.

| Clause | Metric | Trigger | Prior value | A trigger leaves the print at | Required pass |
| --- | --- | --- | --- | --- | --- |
| 1 | `bls_ces_sep2026_second_revision_delta` | `<= -31,000` | `+60,000` | `<= +29,000` | `second_final_pass` |
| 2 | `bls_ces_oct2026_first_revision_delta` | `<= -118,000` | `+165,000` | `<= +47,000` | `first_revision_pass` |

### Clause 1: September's last monthly pass

The clause fires if the second and last September revision subtracts at least 31,000 jobs from September 2026, returning September's monthly print to or below +29,000.

The +29,000 line is where September stood in its October 2 first publication. A trigger therefore gives back the whole November 6 September gain of 31,000. A move of 30,000 downward leaves September at +30,000 and does not fire.

### Clause 2: October's first revision

The prior value is the initial October 2026 estimate of +165,000.

The clause fires if the first October revision subtracts at least 118,000 jobs from October 2026, pulling October's revised monthly print to or below +47,000.

At published 1,000-job precision, +47,000 is the highest print strictly below the +48,000 prior 12-month average. A move of 117,000 downward leaves October exactly at +48,000 and does not fire. The 48,000 comparison line is frozen at its November 6 published value. It does not move if the December 4 release restates the average.

## The arithmetic bug this repairs

Edition 2 closed with one combined test: an 85,000-job downward move across September and October that, it said, would also put October's print under the +48,000 average.

That does not add up. Even if October absorbed the whole 85,000, the print would move from +165,000 to +80,000. That is 32,000 above the +48,000 average and 33,000 above the +47,000 line registered here. Getting to +47,000 takes a downward move of 118,000.

Edition 2 also said that its test would erase the November 6 upward revisions. Those revisions covered August and September. August received its last monthly pass in the November 6 release, so a test limited to September and October could not reach it.

| Edition 2 defect | Linter code | Repair in this bet |
| --- | --- | --- |
| The stated move was too small for the stated October result | `SIGNED_DELTA_INSUFFICIENT_FOR_TARGET` | Clause 2 sets its own line at `-118,000` |
| The stated scope included a finalized month | `SCOPE_FINALIZED_PERIOD_MISMATCH` | Clause 1 names only September's remaining pass; no clause claims to reach August |

Edition 2's sealed text is unchanged. The deterministic linter in `frontier/lint_arithmetic.py` flags both defects there. The offline verifier requires it to read both clause claims in this brief and return no findings for this file. The linter is a bounded pattern checker, so a clean result covers the claims it recognizes and is not a proof about every sentence.

## How this differs from Edition 2's test

This is a new, separate test. It is not a silent rewrite of the old one.

- **Easier in one direction.** Clause 1 can fire on a 31,000 move alone, well under Edition 2's combined 85,000.
- **No combined trigger.** A September move of 30,000 and an October move of 117,000, both downward, would leave this bet held, even though together they total 147,000.
- **Shorter window.** It resolves on the November release alone. October's second monthly pass comes later and is outside this bet.
- **Not a significance test.** A 31,000 move is well inside the plus-or-minus 122,000 sampling interval for the monthly change. These lines measure registered revision outcomes, not statistical significance.

## What the hash does and does not prove

The hash covers `falsifier_id`, `logic`, the top-level `description`, `prior_baseline_evidence_sha256`, and every clause's specification: metric, comparator, threshold, prior value, window, authority domain, unit, description, and required pass.

It does not cover `schema_version`, `title`, `target_event`, `official_urls`, `schedule_citation`, or `pre_registered_at_utc`. Separately, the direct fetcher refuses any URL or redirect that is not HTTPS on `bls.gov`.

`verify_bet.py` independently pins the registered digest:

```text
REGISTERED_BET_PREDICATE_SHA256 = 24edc6a527af9d294439889dc18e4d7c685607287e927d317c6a1a256be00f03
```

The computed digest, the digest stored in the bet file, and the pin must all match. In offline modes, editing a clause and resealing `predicate_sha256` in the bet file returns `DATA_INVALID` with `REGISTERED_PREDICATE_HASH_MISMATCH`. The `--expected-predicate-sha256` flag defaults to the pin. An offline receipt made with a different value says `predicate_pin_overridden: true` and is never a definitive judgment.

Network modes accept only the registered predicate. With `--live` or `--use-gather`, a different `--expected-predicate-sha256` value, or a bet file whose computed digest differs from the pin, returns `DATA_INVALID` with `PREDICATE_OVERRIDE_FORBIDDEN_WITH_LIVE` before any network request. `verify_bet.py` also pins the embargo, `2026-12-04T13:30:00Z`, and network modes never fetch before it.

A matching hash proves that the covered fields match the digest. It does not prove when they were written, and anyone who can edit both the bet file and the verifier can change both. Compare the digest with the earliest publicly observable copy of this commit that predates the release. The registration time in the file is self-declared.

The evidence SHA-256 identifies the exact bytes that were judged. It does not prove who published them. With `--release-file`, the source URL is the operator's declaration.

## Judge commands

Run these from the repository root. The script also works from any other directory when given its full path.

**Before December 4 at 13:30Z.** The verifier checks the hash, then the embargo. It returns `PRE_EMBARGO_PENDING` and makes no network request, even with `--live`.

```bash
python3 -I examples/showcase/08-dec4-live-bls-bet/verify_bet.py
python3 -I examples/showcase/08-dec4-live-bls-bet/verify_bet.py --live --json
```

**After December 4 at 13:30Z, live.** This starts from the official HTTPS URLs in the bet file. Every candidate is tried until one yields a decision.

```bash
python3 -I examples/showcase/08-dec4-live-bls-bet/verify_bet.py --live --json
```

`--live` is strictly gated on the real UTC clock. It refuses an `--as-of` override and returns `DATA_INVALID` with `AS_OF_FORBIDDEN_WITH_LIVE` before any network request. `--use-gather` follows the same two rules.

If both official fetches fail, you can use `--live --use-gather`. That opt-in path sends a fixed public topic query to the Keenable public index and reads no API key. It uses the index only to discover `bls.gov` URLs. The verifier then fetches each page directly over HTTPS and judges those bytes. Indexed text and snippets never decide the bet. If no direct government bytes arrive, the receipt reports `GATHER_NO_DIRECT_GOV_BYTES`.

**After December 4, offline.** Save the November release as `.txt` or `.htm`, then replace `PATH`. Add `--source-url` if you saved it from a different `bls.gov` address than the default `https://www.bls.gov/news.release/empsit.nr0.htm`. `--release-file` requires exactly one of the next two flags. With neither, the verdict is `DATA_INVALID` with `UNAUTHENTICATED_LOCAL_FILE`.

A pinned official archive uses `--expected-sha256 <64-hex>`. Replace `HEX` with the digest of the archived official release. The file bytes must match it exactly. The receipt says `provenance_mode: offline_pinned_release_file`, and a valid decision has `definitive_judgment: true` and `evidence_authenticated: true`.

```bash
python3 -I examples/showcase/08-dec4-live-bls-bet/verify_bet.py \
  --release-file PATH --expected-sha256 HEX --json
```

Those two receipt fields rest on where the digest came from. A digest you compute from your own saved file shows only that the file matches itself. Get it from an independent record of the official release.

An offline counterfactual replay uses `--simulate`. The receipt says `provenance_mode: offline_simulation` and is explicitly marked `definitive_judgment: false` and `evidence_authenticated: false`.

```bash
python3 -I examples/showcase/08-dec4-live-bls-bet/verify_bet.py \
  --release-file PATH --simulate --as-of 2026-12-04T13:35:00Z --json
```

BLS may refuse automated requests. If a live fetch fails, use an offline command with a copy saved from a browser.

For offline modes, `--as-of` sets the clock used for the embargo check. It is a replay control, not proof of when a command ran. This also applies to a pinned file, so check the real date before relying on its receipt. Before the real release there is no November release to judge.

Every release, whether live, pinned, or simulated, must carry a USDL number, its own release timestamp, and the text "Bureau of Labor Statistics". Every parsed payroll figure must sit on the 1,000-job publication grid.

## Verdicts

| Verdict | Meaning | Exit code |
| --- | --- | --- |
| `PRE_EMBARGO_PENDING` | The evaluation time is before the embargo; no evidence was read | 0 |
| `NO_NEW_EDITION_HELD` | Valid November evidence; neither clause fired | 0 |
| `FALSIFIER_MET` | Valid November evidence; at least one clause fired | 0 |
| `DATA_INVALID` | The bet or its evidence could not be verified; no decision | 2 |

The verifier returns `DATA_INVALID` for a changed predicate, an unpinned local file outside simulation, a digest mismatch, a release for the wrong month, missing release identity, an off-grid payroll figure, prior values other than +60,000 for September and +165,000 for October, a source outside `bls.gov`, or an unreadable or unparseable release. A release dated outside the registered window, which closes at `2026-12-15T23:59:59Z`, is also invalid. A delayed release past that time would leave this bet unresolved.
