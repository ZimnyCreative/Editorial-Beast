# Judge Offline Replay Fixtures ($0.00)

Three sample topics x three synthetic reader profiles for deterministic `$0.00` offline mock/replay judging:

- `profiles/`: 3 validated `ReaderProfile` JSON fixtures (`founder_ops.json`, `policy_counsel.json`, `infra_lead.json`) covering both `"polemicist"` and `"explainer"` voices.
- `topics/`: 3 pre-recorded Keenable SELECT-table & Time Machine fixtures:
  1. `01_local_vs_api_inference.json` — multi-round gap closure (2 rounds), `"worth your attention"` verdict.
  2. `02_benchmark_saturation_claims.json` — syndicated duplicate origin collapse + Round 2 follow-up, `"hype"` verdict.
  3. `03_quantum_agent_marketing.json` — sparse primary evidence triggering optional Deep Research Max fallback once under the `$35.00` sub-cap (`$0.00` in mock mode), `"ignore"` verdict.

Run via `python3 -m unittest tests/test_replay_fixtures.py -v`.
