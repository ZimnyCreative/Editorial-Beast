"""Single-command <15s $0.00 offline judge proof (`python3 -m frontier gauntlet`)."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

from frontier.config import FrontierConfig
from frontier.doctor import run_doctor
from frontier.eval_runner import run_eval_suite
from frontier.freshness import check_packet_freshness
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.publish import publish_packets
from frontier.safety.killswitch import KillSwitch


def run_gauntlet(repo_root: Path | None = None) -> dict:
    """Execute the full $0.00 offline proof: doctor, eval, replay, freshness, live kill, publish."""
    started = time.monotonic()
    root = (repo_root or Path(__file__).resolve().parents[1]).resolve()
    steps: dict[str, dict] = {}
    total_cost = 0.0

    # 1. Doctor check
    doc = run_doctor(root)
    steps["doctor"] = {"ok": bool(doc["ok"]), "python": doc["python"]["version"]}

    # 2. Declarative $0.00 eval suite
    ev = run_eval_suite(repo_root=root)
    total_cost += float(ev.get("total_cost_usd", 0.0))
    steps["eval"] = {
        "ok": bool(ev["ok"]),
        "passed": ev["passed"],
        "total": ev["total"],
        "cost_usd": ev["total_cost_usd"],
    }

    tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
    with tempfile.TemporaryDirectory(prefix="frontier-gauntlet-", dir=tmp_base) as tmp:
        work = Path(tmp).resolve()

        # 3. Flagship #1 replay at $0.00
        cfg = FrontierConfig(
            workspace_root=work,
            backend="replay",
            state_dir=work / "state",
            output_dir=work / "output",
            traces_dir=work / "traces",
            site_dir=work / "site",
        )
        replay_file = root / "examples" / "replays" / "flagship_editorial_replay.jsonl"
        corpus_dir = root / "examples" / "corpus"
        outcome = FrontierPipeline(cfg).run(
            corpus_dir,
            run_id="gauntlet-flagship",
            replay_file=replay_file,
            as_of_utc="2026-11-28T00:00:00Z",
        )
        total_cost += outcome.cost_usd
        steps["flagship_replay"] = {
            "ok": outcome.status == "COMPLETED" and outcome.cost_usd == 0.0 and outcome.voice_score >= 40,
            "status": outcome.status,
            "voice_score": outcome.voice_score,
            "cost_usd": outcome.cost_usd,
        }

        # 4. Packet cryptographic verification + freshness audit
        verify_packet(outcome.output_dir)
        fresh = check_packet_freshness(outcome.output_dir, stale_days=30, as_of_utc="2026-11-28T00:00:00Z")
        summary = fresh.get("summary", {}) if isinstance(fresh, dict) else {}
        steps["verify_packet_freshness"] = {
            "ok": (
                isinstance(summary, dict)
                and summary.get("total", 0) > 0
                and all(k in summary for k in ("current", "stale", "missing"))
            ),
            "summary": summary,
        }

        # 5 & 6. Live kill-switch abort + KILLED_RECEIPT.json verification
        kill_state = work / "kill_state"
        ks = KillSwitch(kill_state, work)
        ks.trip("Gauntlet emergency kill proof", trigger="cli")
        cfg_kill = FrontierConfig(
            workspace_root=work,
            backend="mock",
            state_dir=kill_state,
            output_dir=work / "kill_out",
            traces_dir=work / "kill_traces",
            site_dir=work / "kill_site",
        )
        killed = FrontierPipeline(cfg_kill, killswitch=ks).run(corpus_dir, run_id="gauntlet-kill")
        steps["live_kill_abort"] = {
            "ok": killed.status == "KILLED" and killed.exit_code == 130 and killed.killed_receipt_path is not None,
            "status": killed.status,
            "exit_code": killed.exit_code,
        }
        verify_packet(killed.output_dir)
        steps["killed_receipt_verified"] = {
            "ok": True,
            "receipt": str(killed.killed_receipt_path),
        }

        # 7. Offline Broadsheet HTML publish + Socratic cross-examination drawer
        pub = publish_packets(cfg.output_dir, cfg.site_dir)
        article_html = Path(pub["articles"][0]["html_path"]).read_text(encoding="utf-8") if pub["articles"] else ""
        steps["broadsheet_publish"] = {
            "ok": (
                pub["articles_published"] == 1
                and not pub["skipped_unverified"]
                and "Cross-Examine This Thesis" in article_html
                and "As of 2026-11-28T00:00:00Z" in article_html
            ),
            "articles_published": pub["articles_published"],
            "title": pub["articles"][0]["title"] if pub["articles"] else "",
        }

    elapsed_sec = round(time.monotonic() - started, 3)
    overall_ok = all(step["ok"] for step in steps.values()) and total_cost == 0.0
    return {
        "ok": overall_ok,
        "elapsed_sec": elapsed_sec,
        "total_cost_usd": round(total_cost, 6),
        "steps": steps,
    }
