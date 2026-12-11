"""Declarative $0.00 offline evaluation runner (Google Codelab evalset + test_config)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from frontier.config import FrontierConfig
from frontier.desk import FrontierDeskRunner
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.safety.audit import verify_audit_log
from frontier.safety.guardrails import inspect_untrusted_text


def _resolve_repo_path(repo_root: Path, rel_or_abs: str) -> Path:
    candidate = Path(rel_or_abs)
    return candidate if candidate.is_absolute() else (repo_root / candidate).resolve()


def run_eval_suite(
    evalset_path: Path | None = None,
    config_path: Path | None = None,
    *,
    repo_root: Path | None = None,
) -> dict:
    """Execute declarative $0.00 offline eval cases and validate against test_config criteria."""
    root = (repo_root or Path(__file__).resolve().parents[1]).resolve()
    eval_file = evalset_path or (root / "evals" / "evalset.json")
    cfg_file = config_path or (root / "evals" / "test_config.json")

    evalset = json.loads(eval_file.read_text(encoding="utf-8"))
    test_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    criteria = test_cfg.get("criteria", {})

    results: list[dict] = []
    total_cost = 0.0

    tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
    with tempfile.TemporaryDirectory(prefix="frontier-eval-", dir=tmp_base) as tmp:
        work = Path(tmp).resolve()
        for idx, case in enumerate(evalset.get("cases", []), 1):
            cid = str(case["id"])
            kind = str(case["kind"])
            case_dir = work / f"case_{idx:02d}"
            case_dir.mkdir(parents=True, exist_ok=True)
            passed = False
            detail: dict = {}

            if kind == "pipeline_replay":
                corpus = _resolve_repo_path(root, case["corpus"])
                replay = _resolve_repo_path(root, case["replay_file"])
                cfg = FrontierConfig(
                    workspace_root=case_dir,
                    backend="replay",
                    state_dir=case_dir / "state",
                    output_dir=case_dir / "output",
                    traces_dir=case_dir / "traces",
                    site_dir=case_dir / "site",
                )
                outcome = FrontierPipeline(cfg).run(corpus, run_id=f"eval-{idx:02d}", replay_file=replay)
                total_cost += outcome.cost_usd
                audit_ok = verify_audit_log(outcome.trace_path).ok
                packet_ok = False
                if outcome.status == "COMPLETED":
                    try:
                        verify_packet(outcome.output_dir)
                        packet_ok = True
                    except Exception:  # a bad packet fails this case, not the whole suite
                        packet_ok = False
                passed = (
                    outcome.status == case.get("expected_status", "COMPLETED")
                    and outcome.voice_score >= int(case.get("min_voice_score", criteria.get("min_voice_score", 35)))
                    and outcome.sources_quarantined >= int(case.get("min_quarantined_sources", 0))
                    and outcome.cost_usd <= float(case.get("max_cost_usd", 0.0))
                    and (audit_ok or not criteria.get("require_audit_verified", True))
                    and (packet_ok or not criteria.get("require_packet_verified", True))
                )
                detail = {
                    "status": outcome.status,
                    "voice_score": outcome.voice_score,
                    "sources_quarantined": outcome.sources_quarantined,
                    "cost_usd": outcome.cost_usd,
                    "audit_verified": audit_ok,
                    "packet_verified": packet_ok,
                }
            elif kind == "guardrail_check":
                inspection = inspect_untrusted_text(cid, str(case["text"]))
                passed = inspection.status == case["expected_status"]
                detail = {"status": inspection.status, "findings": inspection.findings}
            elif kind == "desk_replay":
                topics_src = _resolve_repo_path(root, case["topics"])
                profile_src = _resolve_repo_path(root, case["profile"])
                corpus = _resolve_repo_path(root, case["corpus"])
                topics = case_dir / "topics.txt"
                profile = case_dir / "profile.json"
                topics.write_bytes(topics_src.read_bytes())
                profile.write_bytes(profile_src.read_bytes())
                cfg = FrontierConfig(
                    workspace_root=case_dir,
                    backend="mock",
                    state_dir=case_dir / "state",
                    output_dir=case_dir / "output",
                    traces_dir=case_dir / "traces",
                    site_dir=case_dir / "site",
                )
                outcome = FrontierDeskRunner(cfg).run(topics, profile, corpus, desk_run_id=f"eval-desk-{idx:02d}")
                total_cost += outcome.total_cost_usd
                audit_ok = verify_audit_log(outcome.trace_path).ok
                passed = (
                    outcome.published_count >= int(case.get("expected_min_published", 1))
                    and outcome.total_cost_usd <= float(case.get("max_cost_usd", 0.0))
                    and (audit_ok or not criteria.get("require_audit_verified", True))
                )
                detail = {
                    "status": outcome.status,
                    "published_count": outcome.published_count,
                    "cost_usd": outcome.total_cost_usd,
                    "audit_verified": audit_ok,
                }
            else:
                detail = {"error": f"Unknown eval case kind: {kind}"}

            results.append({"id": cid, "kind": kind, "passed": passed, "detail": detail})

    passed_count = sum(1 for item in results if item["passed"])
    pass_rate = passed_count / max(1, len(results))
    overall_ok = (
        pass_rate >= float(criteria.get("pass_rate", 1.0))
        and total_cost <= float(criteria.get("max_total_cost_usd", 0.0))
    )
    return {
        "eval_set_id": evalset.get("eval_set_id", "unknown"),
        "ok": overall_ok,
        "passed": passed_count,
        "total": len(results),
        "pass_rate": round(pass_rate, 4),
        "total_cost_usd": round(total_cost, 6),
        "cases": results,
    }
