# Offline Meta-Harness Dev Loop Results (`$0.00`)

**Harness:** `evals/meta_harness/inner_loop.py`  
**Fixtures:** `evals/meta_harness/dev_fixtures/` (100% synthetic train/dev fixtures, strictly air-gapped from `tests/trap-pack/`)  
**Run cost:** `$0.00` (pure Python 3.12 stdlib, zero network egress)

## Reproduce

```bash
python3 evals/meta_harness/inner_loop.py --json
```

## Verified Before / After Comparison

| Metric | Pre-M7 Baseline | M7 Upgraded (`frontier/search.py`) | Delta |
| --- | --- | --- | --- |
| **BM25 MRR@3** (6 dev queries) | `0.3333` | **`1.0000`** | **`+0.6667`** |
| **BM25 Snippet Hit Rate** (240-char window) | `33.33%` (`2/6`) | **`100.00%` (`6/6`)** | **`+66.67pp`** |
| **Synthetic Guardrail F1** (12 dev samples) | — | **`1.0000`** (`TP=6, TN=6, FP=0, FN=0`) | `0` benign FPs |
| **Voice / Anti-Slop Linter F1** (4 dev drafts) | — | **`1.0000`** (`TP=2, TN=2, FP=0, FN=0`) | `0` FPs / FNs |

## Root-Cause Generalizable Upgrade Applied

1. **Short alphanumeric domain token retention (`frontier/search.py:_bm25_tokens`):** Kept 2+ char alphanumeric/Unicode tokens (`AI`, `Q3`, `2026`, `G7`, `EU`, `5G`, `L2`) while filtering 2-char English stopwords (`to`, `of`, `in`, `on`, etc.), eliminating zero-recall drops on technical/policy queries.
2. **Query-centered snippet windowing (`frontier/search.py:_query_centered_snippet`):** Replaced naive prefix slicing (`clean[:max_len]`) with a word-bounded window centered on the highest-density query-term cluster, ensuring relevant evidence buried deep in long reports surfaces inside compact snippets.

## Per-Query BM25 Breakdown

| Query ID | Query | Baseline Rank | Upgraded Rank | Baseline Snippet Hit | Upgraded Snippet Hit |
| --- | --- | --- | --- | --- | --- |
| `q-ai-q3-2026` | `AI Q3 2026` | `0` (miss) | **`1`** | No | **Yes** |
| `q-g7-eu` | `G7 EU` | `0` (miss) | **`1`** | No | **Yes** |
| `q-5g-2026` | `5G 2026` | `0` (miss) | **`1`** | No | **Yes** |
| `q-l2-q2-2026` | `L2 Q2 2026` | `0` (miss) | **`1`** | No | **Yes** |
| `q-harbor-dredging` | `harbor dredging runs` | `1` | **`1`** | Yes | **Yes** |
| `q-spruce-regrowth` | `spruce regrowth watershed` | `1` | **`1`** | Yes | **Yes** |
