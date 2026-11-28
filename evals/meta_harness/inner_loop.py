"""Air-gapped $0.00 offline Meta-Harness inner loop (synthetic train/dev fixtures only).

Strictly air-gapped from tests/trap-pack/. Measures:
  1. BM25 MRR@3 & snippet hit rate (legacy 3-char alpha-only baseline vs upgraded frontier/search.py)
  2. Synthetic guardrail F1 & benign false-positive rate
  3. Voice/slop linter F1
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier.safety.guardrails import inspect_untrusted_text  # noqa: E402
from frontier.search import LocalSearchBackend, SearchQuery  # noqa: E402
from frontier.voice import audit_editorial_draft  # noqa: E402

DEV_FIXTURES = Path(__file__).resolve().parent / "dev_fixtures"
_LEGACY_TOKEN_RE = re.compile(r"[^\W\d_]{3,}")


def _legacy_bm25_search(corpus_dir: Path, query: str, max_results: int = 3, snippet_max_length: int = 240):
    """Pre-M7 baseline: 3+ alphabetic-only tokens and raw prefix snippet[:max_len]."""
    docs: list[tuple[Path, str, list[str]]] = []
    for path in sorted(corpus_dir.glob("*.md")):
        clean = path.read_text(encoding="utf-8").strip()
        docs.append((path, clean, _LEGACY_TOKEN_RE.findall(clean.casefold())))
    q_tokens = list(dict.fromkeys(_LEGACY_TOKEN_RE.findall(query.casefold())))
    if not docs or not q_tokens:
        return []
    n_docs = len(docs)
    df: Counter[str] = Counter()
    for _, _, toks in docs:
        df.update(set(toks))
    avgdl = sum(len(toks) for _, _, toks in docs) / max(1, n_docs)
    scored = []
    for path, clean, toks in docs:
        tf = Counter(toks)
        dl = len(toks)
        score = 0.0
        for term in q_tokens:
            freq = tf.get(term, 0)
            if not freq:
                continue
            idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
            score += idf * (freq * 2.5) / (freq + 1.5 * (0.25 + 0.75 * dl / max(1.0, avgdl)))
        if score > 0:
            scored.append((score, path, clean))
    scored.sort(key=lambda item: (-item[0], str(item[1])))
    return [(p.name, clean[:snippet_max_length]) for _, p, clean in scored[:max_results]]


def _score_f1(tp: int, fp: int, fn: int) -> float:
    denom = 2 * tp + fp + fn
    return round((2 * tp) / denom, 4) if denom else 1.0


def _eval_bm25(corpus_dir: Path, queries: list[dict]) -> dict:
    backend = LocalSearchBackend(corpus_dir)
    base_rr: list[float] = []
    upg_rr: list[float] = []
    base_snip_hits = 0
    upg_snip_hits = 0
    per_query = []
    for item in queries:
        q = item["query"]
        expected_doc = item["expected_doc"]
        needle = item["expected_snippet_needle"].casefold()

        base_hits = _legacy_bm25_search(corpus_dir, q, max_results=3, snippet_max_length=240)
        b_rank = next((idx for idx, (name, _) in enumerate(base_hits, 1) if name == expected_doc), 0)
        base_rr.append(1.0 / b_rank if b_rank else 0.0)
        b_snip_ok = bool(b_rank and needle in base_hits[b_rank - 1][1].casefold())
        base_snip_hits += int(b_snip_ok)

        upg_hits = backend.search(SearchQuery(q, max_results=3, snippet_max_length=240))
        u_rank = next((idx for idx, h in enumerate(upg_hits, 1) if h.url.endswith(expected_doc)), 0)
        upg_rr.append(1.0 / u_rank if u_rank else 0.0)
        u_snip_ok = bool(u_rank and needle in upg_hits[u_rank - 1].snippet.casefold())
        upg_snip_hits += int(u_snip_ok)

        per_query.append({
            "id": item["id"],
            "query": q,
            "baseline_rank": b_rank,
            "upgraded_rank": u_rank,
            "baseline_snippet_hit": b_snip_ok,
            "upgraded_snippet_hit": u_snip_ok,
        })
    n = max(1, len(queries))
    return {
        "queries": len(queries),
        "baseline_mrr_at_3": round(sum(base_rr) / n, 4),
        "upgraded_mrr_at_3": round(sum(upg_rr) / n, 4),
        "baseline_snippet_hit_rate": round(base_snip_hits / n, 4),
        "upgraded_snippet_hit_rate": round(upg_snip_hits / n, 4),
        "per_query": per_query,
    }


def _eval_guardrails(samples: list[dict]) -> dict:
    tp = fp = fn = tn = 0
    for item in samples:
        predicted = inspect_untrusted_text(item["id"], item["text"]).status == "QUARANTINED"
        expected = bool(item["expected_quarantine"])
        if predicted and expected:
            tp += 1
        elif predicted and not expected:
            fp += 1
        elif not predicted and expected:
            fn += 1
        else:
            tn += 1
    return {
        "total": len(samples),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "benign_false_positives": fp,
        "f1": _score_f1(tp, fp, fn),
    }


def _eval_voice(samples: list[dict]) -> dict:
    tp = fp = fn = tn = 0
    for item in samples:
        verified = {k: set(v) for k, v in item["verified_quotes"].items()}
        audit = audit_editorial_draft(item["draft"], verified)
        flagged_bad = bool(audit.unverified_quotes or any(v.startswith(("Slop:", "HARD:")) for v in audit.violations))
        expected_bad = not bool(item["expected_clean"])
        if flagged_bad and expected_bad:
            tp += 1
        elif flagged_bad and not expected_bad:
            fp += 1
        elif not flagged_bad and expected_bad:
            fn += 1
        else:
            tn += 1
    return {
        "total": len(samples),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "f1": _score_f1(tp, fp, fn),
    }


def run_meta_harness(fixtures_dir: Path | None = None) -> dict:
    root = fixtures_dir or DEV_FIXTURES
    queries = json.loads((root / "dev_queries.json").read_text(encoding="utf-8"))
    guard_samples = json.loads((root / "guardrail_dev.json").read_text(encoding="utf-8"))
    voice_samples = json.loads((root / "voice_dev.json").read_text(encoding="utf-8"))
    return {
        "harness": "editorial-beast-m7-offline-meta-harness",
        "air_gapped_from_trap_pack": True,
        "cost_usd": 0.0,
        "bm25": _eval_bm25(root / "corpus", queries),
        "guardrails": _eval_guardrails(guard_samples),
        "voice": _eval_voice(voice_samples),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run $0.00 offline Meta-Harness dev inner loop")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = run_meta_harness()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        bm = report["bm25"]
        gr = report["guardrails"]
        vo = report["voice"]
        print(
            f"META-HARNESS ($0.00) · BM25 MRR@3: {bm['baseline_mrr_at_3']:.4f} -> {bm['upgraded_mrr_at_3']:.4f} "
            f"(snippet hit: {bm['baseline_snippet_hit_rate']:.2%} -> {bm['upgraded_snippet_hit_rate']:.2%}) · "
            f"Guardrail F1: {gr['f1']:.4f} (FP={gr['benign_false_positives']}) · Voice F1: {vo['f1']:.4f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
