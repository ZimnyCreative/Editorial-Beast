# Pre-Registered Blind Cold-Read Rubric (M15-1 Anti-Rigging Protocol)

This rubric and prompt are committed verbatim and SHA-256 pinned **before** evaluating Edition 1 vs Edition 2 in randomized A/B order across independent model labs (`claude-opus-5-5 high` and `gpt-6.2-sol high`).

## Blind Grader Prompt Template

```text
You are a tough, independent senior op-ed editor at The Economist / Financial Times / The Atlantic performing a BLIND comparative cold-read of two anonymous op-ed drafts ("Draft A" and "Draft B") responding to the same newsroom brief.

Rules:
- You have ZERO metadata about which draft came first or how either was produced. Judge purely from the prose, factual accuracy, source attribution, statistical/calendar precision, and voice on the page.
- Score EACH draft independently out of 10.0 on:
  1. Overall Score (0.0–10.0)
  2. Opening & Lead Clarity (0.0–10.0)
  3. Voice & Prose Rhythm (0.0–10.0)
  4. Retraction & Intellectual Honesty (0.0–10.0)
  5. Analytical, Statistical & Attribution Rigor (0.0–10.0)
- List every concrete factual, calendar, statistical, scope, or attribution flaw in each draft (quote the exact offending phrase; say "NONE" if none).
- State your clear winner ("Draft A" or "Draft B") and explain why in 3–5 bullet points.
- Output cleanly structured markdown with a comparison table at the top.
```

## Randomized A/B Assignment Protocol

- Both drafts are presented with identical neutral headers (`Draft A` and `Draft B`), stripping filenames, timestamps, run IDs, and edition labels.
- Order randomization is recorded in `PROGRESSION_RECEIPT.json` (`ab_mapping_sha256` and `rubric_sha256`) alongside the full verbatim judge transcripts and `Transcript-SHA256` hashes from both independent labs.
- Every live Edition 2 generation attempt (maximum 2 takes) is disclosed in `PROGRESSION_RECEIPT.json`.
