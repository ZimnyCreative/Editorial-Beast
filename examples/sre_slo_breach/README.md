# 3rd-Domain Non-Government Fixture: Cloud / SRE `p99` Latency & Error-Budget SLO Breach

This fixture proves that Editorial Beast's declarative `falsifier.py` + `reconcile.py` + `recall.py` engine is a general-purpose JSON/CSV/text truth-locking system with **zero `.gov`-specific engine code**.

## Fixture Layout
- `postmortem.md`: Post-failover `checkout-api` SLO stability brief (`2026-11-28T14:00:00Z`), verified with 0 redline findings against primary telemetry receipts.
- `receipts/`: Baseline primary JSON (`prometheus_slo_snapshot.json`) and CSV (`error_budget_daily.csv`) telemetry snapshots.
- `draft.claims.lock`: Whole-document SHA-256-sealed standing claims lockfile (`C001` `142 ms` p99 latency, `C002` `84.2%` error budget remaining, `C003` `180 ms` SLO objective, `C004` verbatim attestation quote).
- `falsifier.json`: Declarative `CompositeFalsifier` (`OR` logic: `checkout_api_p99_latency_ms >= 250 ms` OR `checkout_api_error_budget_remaining_pct <= 40%`, authority domain `telemetry.acmecloud.example`).
- `sealed_concession.json`: Pre-committed `SealedConcession` (`pre_committed_at_utc = 2026-11-28T14:00:00Z`) revealed at `0` LLM tokens / `$0.00`.
- `telemetry_quiet/` + `evidence_quiet.json`: Passing telemetry snapshot (`142 ms`, `84.2%`) -> `HELD` / `NO_NEW_EDITION_HELD` (`exit 0`) and `recall` `SHIP` (`exit 0`).
- `telemetry_breach/` + `evidence_breach.json`: Breaching telemetry snapshot (`268 ms`, `31.4%`) -> `REVISED` / `FALSIFIER_MET` / `CHANGED_MIND` (`exit 3`) and `recall` `HALT` (`exit 3`).
- `downstream/`: `runbook.md` and `customer_renewal_brief.md` carrying `<!-- eb:pin seal=... claim=... -->` tags.
