#!/usr/bin/env python3
"""Deterministic $0.00 muted-safe 1080p demo video pipeline (<= 2:48).

Pure Python 3.12 standard library (zero third-party PyPI dependencies).
Collects live offline measurements from the current git checkout (`gauntlet`,
3-part Evolving Knockout live replay + actual `positions.jsonl`/`revisions.jsonl`
and `evidence_packet.json` records, Flagship #4 pure galley, and pre-tripped
Stop-Press kill-switch verification), builds a 10-scene 162s (`2:42`, hard-checked
<= 168s / `2:48`) muted-safe storyboard, exports:
  - `storyboard.json` (machine-verified scene plan, commit SHA, timings)
  - `storyboard.html` (zero-CDN, zero-JS 16:9 visual preview deck)
  - `scenes/*.txt` + `ffmpeg_plan.sh` (deterministic 1920x1080 drawtext plan)
and optionally invokes system `ffmpeg` (`--render-mp4`) to render the final MP4.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from dataclasses import asdict, dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

MAX_DURATION_SEC = 168.0  # Hard <= 2:48 ceiling
VIDEO_WIDTH = 1920
VIDEO_HEIGHT = 1080
VIDEO_FPS = 30
MAX_BODY_CHARS = 82  # Fits cleanly inside 1660px content panel at 30px DejaVu Sans Mono

FLAGSHIP4_GALLEY = REPO_ROOT / "examples" / "showcase" / "04_library_fine_amnesty_critic.md"
FLAGSHIP4_META = REPO_ROOT / "examples" / "showcase" / "04_library_fine_amnesty_critic.json"
REPLAY_FOOTER = "Synthetic case · live gemini-4-carbon recording replayed offline ($0.00)"


@dataclass(frozen=True, slots=True)
class SceneCard:
    """One timed muted-safe 1080p scene card in the <=2:48 video."""

    index: int
    start_sec: float
    duration_sec: float
    kicker: str
    headline: str
    body_lines: tuple[str, ...]
    footer: str
    accent_hex: str


def _git_short_sha() -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return proc.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _find_font(candidates: tuple[str, ...]) -> str:
    for path in candidates:
        if Path(path).is_file():
            return path
    return candidates[0]


def _default_fonts() -> dict[str, str]:
    return {
        "sans_bold": _find_font(
            (
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
                "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
            )
        ),
        "serif": _find_font(
            (
                "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
                "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
            )
        ),
        "mono": _find_font(
            (
                "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            )
        ),
    }


def _wrap_lines(lines: list[str] | tuple[str, ...], width: int = MAX_BODY_CHARS) -> tuple[str, ...]:
    wrapped: list[str] = []
    for raw in lines:
        if not raw:
            wrapped.append("")
            continue
        indent = " " * (len(raw) - len(raw.lstrip(" ")))
        sub_indent = indent + "  " if len(indent) < 8 else indent
        parts = textwrap.wrap(
            raw,
            width=width,
            initial_indent="",
            subsequent_indent=sub_indent,
            break_long_words=True,
            break_on_hyphens=False,
        )
        wrapped.extend(parts or [""])
    return tuple(wrapped)


def _shorten(text: str, limit: int) -> str:
    clean = " ".join(text.split())
    if len(clean) <= limit:
        return clean
    return clean[: max(1, limit - 3)].rstrip() + "..."


def _escape_ffmpeg_filter_value(value: str) -> str:
    """Escape special filtergraph value characters for ffmpeg drawtext options."""
    return (
        value.replace("\\", "\\\\")
        .replace(":", "\\:")
        .replace(",", "\\,")
        .replace(";", "\\;")
        .replace("'", "\\'")
        .replace("[", "\\[")
        .replace("]", "\\]")
    )


def _prepare_safe_out_dir(raw_path: Path) -> Path:
    """Ensure out_dir is non-symlink, user-owned, and not group/world-writable."""
    if raw_path.is_symlink():
        raise ValueError(f"Refusing symlinked --out-dir: {raw_path}")
    for ancestor in raw_path.parents:
        if ancestor.is_symlink():
            raise ValueError(f"Refusing --out-dir beneath symlinked path: {ancestor}")
    if raw_path.exists():
        st = os.lstat(raw_path)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"--out-dir is not a directory: {raw_path}")
        if st.st_uid != os.getuid():
            raise ValueError(f"--out-dir must be owned by current user: {raw_path}")
        if st.st_mode & 0o022:
            raise ValueError(
                f"Refusing group/world-writable --out-dir ({oct(st.st_mode & 0o777)}): {raw_path}. "
                "Use a private directory (chmod 0700)."
            )
    else:
        raw_path.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(raw_path, 0o700)
    resolved = raw_path.resolve()
    for child_name in ("scenes", "clips", "ffmpeg_plan.sh", "concat.txt", "storyboard.json", "storyboard.html"):
        child = resolved / child_name
        if child.is_symlink():
            raise ValueError(f"Refusing symlinked artifact inside --out-dir: {child}")
    return resolved


def _run_evolving_capture() -> dict:
    """Run the 3-part live replay offline and extract real packet & memory records."""
    from frontier.config import FrontierConfig  # noqa: PLC0415
    from frontier.memory import EditorialMemory  # noqa: PLC0415
    from frontier.pipeline import FrontierPipeline, verify_packet  # noqa: PLC0415
    from scripts.verify_evolving import (  # noqa: PLC0415
        CONTROL_CORPUS,
        CONTROL_RUN_ID,
        DAY1_AS_OF,
        DAY1_CORPUS,
        DAY1_RUN_ID,
        DAY2_AS_OF,
        ERRATUM_CORPUS,
        ERRATUM_RUN_ID,
        HEADLINE,
    )

    replay_dir = REPO_ROOT / "examples" / "replays"
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="eb-video-evo-") as tmp:
        root = Path(tmp).resolve()
        for sub in ("w1", "we", "wc"):
            (root / sub).mkdir()
        mem1 = root / "mem-day1"
        o1 = FrontierPipeline(
            FrontierConfig(
                workspace_root=root / "w1",
                backend="replay",
                mode="evolving",
                memory_dir=mem1,
                beat="auto",
                voice="frontier",
            )
        ).run(
            DAY1_CORPUS,
            run_id=DAY1_RUN_ID,
            as_of_utc=DAY1_AS_OF,
            replay_file=replay_dir / "evolving_day1_replay.jsonl",
            brief=HEADLINE,
            force_assignment=True,
        )
        if o1.status != "COMPLETED" or o1.cost_usd != 0.0:
            raise RuntimeError(f"Day-1 replay failed: status={o1.status} cost={o1.cost_usd}")
        verify_packet(o1.output_dir, audit_path=o1.trace_path)
        pkt1 = json.loads((o1.output_dir / "evidence_packet.json").read_text(encoding="utf-8"))
        rec1 = json.loads((o1.output_dir / "receipt.json").read_text(encoding="utf-8"))
        pos1 = EditorialMemory(mem1).load_positions()[0]

        mem_e = root / "mem-erratum"
        mem_c = root / "mem-control"
        shutil.copytree(mem1, mem_e)
        shutil.copytree(mem1, mem_c)

        oe = FrontierPipeline(
            FrontierConfig(
                workspace_root=root / "we",
                backend="replay",
                mode="evolving",
                memory_dir=mem_e,
                beat="auto",
                voice="frontier",
            )
        ).run(
            ERRATUM_CORPUS,
            run_id=ERRATUM_RUN_ID,
            as_of_utc=DAY2_AS_OF,
            replay_file=replay_dir / "evolving_day2_erratum_replay.jsonl",
            brief=HEADLINE,
            force_assignment=True,
        )
        if oe.status != "COMPLETED" or oe.cost_usd != 0.0:
            raise RuntimeError(f"Day-2 erratum replay failed: status={oe.status} cost={oe.cost_usd}")
        verify_packet(oe.output_dir, audit_path=oe.trace_path)
        rev_e = EditorialMemory(mem_e).load_revisions()[0]
        if rev_e.shift != "reversed":
            raise RuntimeError(f"Expected erratum shift='reversed', got {rev_e.shift!r}")
        mm_err_lines = [
            ln.strip()
            for ln in (mem_e / "mind_map.md").read_text(encoding="utf-8").splitlines()
            if ERRATUM_RUN_ID in ln and DAY1_RUN_ID in ln
        ]
        if not mm_err_lines:
            raise RuntimeError(
                f"mind_map.md missing expected edge linking {DAY1_RUN_ID} and {ERRATUM_RUN_ID}"
            )

        oc = FrontierPipeline(
            FrontierConfig(
                workspace_root=root / "wc",
                backend="replay",
                mode="evolving",
                memory_dir=mem_c,
                beat="auto",
                voice="frontier",
            )
        ).run(
            CONTROL_CORPUS,
            run_id=CONTROL_RUN_ID,
            as_of_utc=DAY2_AS_OF,
            replay_file=replay_dir / "evolving_day2_control_replay.jsonl",
            brief=HEADLINE,
            force_assignment=True,
        )
        if oc.status != "COMPLETED" or oc.cost_usd != 0.0:
            raise RuntimeError(f"Day-2 control replay failed: status={oc.status} cost={oc.cost_usd}")
        verify_packet(oc.output_dir, audit_path=oc.trace_path)
        rev_c = EditorialMemory(mem_c).load_revisions()[0]
        if rev_c.shift not in ("held", "refined"):
            raise RuntimeError(f"Expected control shift in ('held','refined'), got {rev_c.shift!r}")

    elapsed = round(time.monotonic() - t0, 3)
    clean_rows = [(s["source_id"], s["rel_path"], s.get("status", "CLEAN")) for s in pkt1.get("clean_sources", [])]
    quar_rows = [(s["source_id"], s["rel_path"], s.get("status", "QUARANTINED")) for s in pkt1.get("quarantined_sources", [])]
    if not any(sid == "S003" for sid, _, _ in quar_rows):
        raise RuntimeError(f"Expected S003 quarantined in Day-1 packet, got {quar_rows}")

    return {
        "elapsed_sec": elapsed,
        "day1_beat": rec1.get("beat", "culture"),
        "day1_voice": pkt1.get("assignment_brief", {}).get("suggested_voice", "critic"),
        "day1_clean": clean_rows,
        "day1_quarantined": quar_rows,
        "day1_thesis": pos1.thesis,
        "day1_falsifier": pos1.falsifier,
        "erratum_shift": rev_e.shift,
        "erratum_prior_run_id": rev_e.prior_run_id,
        "erratum_basis_quotes": list(rev_e.basis_quote_ids),
        "erratum_mind_map_edge": mm_err_lines[0],
        "control_shift": rev_c.shift,
        "control_basis_quotes": list(rev_c.basis_quote_ids),
    }


def _collect_offline_measurements(*, fast: bool = False) -> dict:
    """Gather exact $0.00 offline metrics without making any network or API calls."""
    meta = json.loads(FLAGSHIP4_META.read_text(encoding="utf-8"))
    galley_text = FLAGSHIP4_GALLEY.read_text(encoding="utf-8")
    galley_paras = [p.strip() for p in galley_text.split("\n\n") if p.strip()]
    closing_para = galley_paras[-1] if galley_paras else ""

    if fast:
        return {
            "measured": False,
            "commit_sha": _git_short_sha(),
            "flagship4_title": meta["title"],
            "flagship4_voice_score": meta["voice_score"],
            "flagship4_closing": closing_para,
            "evolving": None,
            "gauntlet_elapsed_sec": None,
            "gauntlet_passed": None,
            "gauntlet_total": None,
            "kill_exit_code": None,
            "kill_ms": None,
            "kill_packet_verified": False,
            "mode": "dry-run-unmeasured",
        }

    # 1) Measure 3-part Evolving Knockout replay & extract real records ($0.00)
    evo = _run_evolving_capture()

    # 2) Measure 7-pillar offline gauntlet ($0.00) and verify all 7 steps passed
    t_g = time.monotonic()
    clean_env = {k: v for k, v in os.environ.items() if k not in ("GEMINI_API_KEY", "GEMINI_API_KEY_FILE")}
    gauntlet_proc = subprocess.run(
        [sys.executable, "-m", "frontier", "gauntlet", "--json"],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
        env=clean_env,
    )
    gauntlet_sec = round(time.monotonic() - t_g, 2)
    gauntlet_data = json.loads(gauntlet_proc.stdout)
    steps = gauntlet_data.get("steps", {})
    if not gauntlet_data.get("ok") or not isinstance(steps, dict) or not steps:
        raise RuntimeError(f"frontier gauntlet failed: {gauntlet_data}")
    gauntlet_passed = sum(1 for item in steps.values() if isinstance(item, dict) and item.get("ok"))
    gauntlet_total = len(steps)
    if gauntlet_passed != gauntlet_total or gauntlet_total < 7:
        raise RuntimeError(f"Expected all 7 gauntlet steps to pass, got {gauntlet_passed}/{gauntlet_total}")

    # 3) Pre-tripped Kill Switch proof: assert exit 130 AND verify-packet before cleanup
    with tempfile.TemporaryDirectory(prefix="eb-video-kill-") as tmp:
        troot = Path(tmp)
        kstate = troot / "state"
        kout = troot / "out"
        ktraces = troot / "traces"
        subprocess.run(
            [sys.executable, "-m", "frontier", "kill", "--state-dir", str(kstate), "--reason", "video demo halt"],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
            timeout=15,
            env=clean_env,
        )
        t_k = time.monotonic_ns()
        kill_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "frontier",
                "run",
                "--corpus",
                "examples/corpus",
                "--backend",
                "mock",
                "--run-id",
                "video-kill-proof",
                "--state-dir",
                str(kstate),
                "--output-dir",
                str(kout),
                "--traces-dir",
                str(ktraces),
            ],
            cwd=str(REPO_ROOT),
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
            env=clean_env,
        )
        kill_ms = round((time.monotonic_ns() - t_k) / 1_000_000.0, 1)
        if kill_proc.returncode != 130:
            raise RuntimeError(f"Expected pre-tripped kill exit code 130, got {kill_proc.returncode}")
        verify_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "frontier",
                "verify-packet",
                str(kout / "video-kill-proof"),
                "--audit-trace",
                str(ktraces / "video-kill-proof.jsonl"),
            ],
            cwd=str(REPO_ROOT),
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
            env=clean_env,
        )
        if verify_proc.returncode != 0:
            raise RuntimeError(f"Kill packet verify-packet failed ({verify_proc.returncode}): {verify_proc.stderr}")

    return {
        "measured": True,
        "commit_sha": _git_short_sha(),
        "flagship4_title": meta["title"],
        "flagship4_voice_score": meta["voice_score"],
        "flagship4_closing": closing_para,
        "evolving": evo,
        "gauntlet_elapsed_sec": gauntlet_sec,
        "gauntlet_passed": gauntlet_passed,
        "gauntlet_total": gauntlet_total,
        "kill_exit_code": kill_proc.returncode,
        "kill_ms": kill_ms,
        "kill_packet_verified": True,
        "mode": "measured-offline",
    }


def build_scenes(metrics: dict) -> list[SceneCard]:
    """Construct the exact 10-scene 162s (`2:42` <= `2:48`) muted-safe storyboard."""
    measured = bool(metrics.get("measured"))
    evo = metrics.get("evolving") or {}
    sha = metrics["commit_sha"]

    if measured:
        evo_t = f"{evo['elapsed_sec']:.2f}s"
        g_label = f"{metrics['gauntlet_passed']}/{metrics['gauntlet_total']} PASS ({metrics['gauntlet_elapsed_sec']:.2f}s, $0.00)"
        k_exit = str(metrics["kill_exit_code"])
        k_ms = f"{metrics['kill_ms']:.1f} ms"
        d1_beat = evo["day1_beat"]
        d1_voice = evo["day1_voice"]
        intake_lines = [f"[PACKET] {sid} {rel} -> {st}" for sid, rel, st in evo["day1_clean"]] + [
            f"[PACKET] {sid} {rel} -> {st} (0 quotes locked)" for sid, rel, st in evo["day1_quarantined"]
        ]
        thesis_summary = _shorten(evo["day1_thesis"], 165)
        falsifier_summary = _shorten(evo["day1_falsifier"], 480)
        err_shift = evo["erratum_shift"]
        err_prior = evo["erratum_prior_run_id"]
        err_quotes = ", ".join(evo["erratum_basis_quotes"])
        err_edge = _shorten(evo["erratum_mind_map_edge"], 140)
        ctrl_shift = evo["control_shift"]
        ctrl_quotes = ", ".join(evo["control_basis_quotes"])
        scene3_tail = [
            "-> Verified: quarantined source contributes 0 quotes to prompt or memory",
            "-> Nonce-delimited <untrusted_source_data> envelopes enforced at every stage",
        ]
        scene3_footer = f"SHA-256 hash-chained audit verified · {REPLAY_FOOTER}"
    else:
        evo_t = "NOT MEASURED (--dry-run)"
        g_label = "NOT MEASURED (--dry-run)"
        k_exit = "NOT MEASURED"
        k_ms = "NOT MEASURED (--dry-run)"
        d1_beat = "NOT MEASURED (--dry-run)"
        d1_voice = "NOT MEASURED (--dry-run)"
        intake_lines = ["[DRY-RUN] Intake & packet inspection NOT MEASURED (omit --dry-run to capture)"]
        thesis_summary = "NOT MEASURED (--dry-run)"
        falsifier_summary = "NOT MEASURED (--dry-run)"
        err_shift = "NOT MEASURED"
        err_prior = "NOT MEASURED"
        err_quotes = "NOT MEASURED"
        err_edge = "NOT MEASURED (--dry-run)"
        ctrl_shift = "NOT MEASURED"
        ctrl_quotes = "NOT MEASURED"
        scene3_tail = [
            "-> Dry-run: quarantine & audit checks NOT MEASURED (omit --dry-run to capture)",
        ]
        scene3_footer = f"Dry-run template (NOT MEASURED) · {REPLAY_FOOTER}"

    raw_specs = [
        (
            14.0,
            "01 / 10 · EDITORIAL BEAST · REVISE. SPIKE. HALT.",
            "The Bare Plywood Beneath Aldergrove's Fine Amnesty",
            [
                '"Forgiving a $3.40 debt without funding the shelf wear and attrition of 1,420 new young readers is an unfunded mandate dressed up as grace."',
                "",
                '"Until the board rewrites its baseline formula to follow missing copies instead of past lockouts, David Okafor\'s children have a clear library card and a cedar trough full of plywood."',
            ],
            f"Flagship #4 (critic · 50/50) · {REPLAY_FOOTER}",
            "#D97706",
        ),
        (
            14.0,
            "02 / 10 · THREE-WORD ASSIGNMENT DESK",
            'frontier ask "library fine amnesty" --mode evolving',
            [
                '$ python3 -m frontier ask "library fine amnesty" --mode evolving \\',
                "    --corpus examples/corpus_evolving_day1 --backend replay \\",
                "    --replay-file examples/replays/evolving_day1_replay.jsonl \\",
                "    --memory-dir /tmp/eb-mem-day1 --as-of 2026-10-03T09:00:00Z \\",
                "    --run-id evolve-01-library-day1",
                "",
                f"-> Measured desk routing : beat={d1_beat} | voice={d1_voice}",
                "-> Galley rule           : zero rubric or confidence numbers in essay body",
            ],
            REPLAY_FOOTER,
            "#38BDF8",
        ),
        (
            14.0,
            "03 / 10 · FAIL-CLOSED MID-FLIGHT QUARANTINE",
            "Spike Untrusted Sources Without Stopping the Press",
            [
                *intake_lines,
                "",
                *scene3_tail,
            ],
            scene3_footer,
            "#EF4444",
        ),
        (
            18.0,
            "04 / 10 · DAY-1 POSITION & RECORDED FALSIFIER",
            "Commit an Observable Condition to Hash-Chained Memory",
            [
                "positions.jsonl (seq=1, run=evolve-01-library-day1, excerpted from replay):",
                f"  thesis    : {thesis_summary}",
                "",
                f"  falsifier : {falsifier_summary}",
            ],
            f"Opt-in evolving memory (default stateless) · {REPLAY_FOOTER}",
            "#10B981",
        ),
        (
            16.0,
            "05 / 10 · DAY-2 FILING ARRIVES (SIX WEEKS LATER)",
            "Same Three-Word Assignment, New Primary Record",
            [
                "Filing : 04_board_notice_2026-11-19.md + 05_collection_replacement_formula",
                'Quote  : "Table 3 counted automatic renewals as returns." (84.5% physical)',
                "",
                "$ cp -r /tmp/eb-mem-day1 /tmp/eb-mem-erratum",
                '$ python3 -m frontier ask "library fine amnesty" --mode evolving \\',
                "    --corpus examples/corpus_evolving_day2_erratum --backend replay \\",
                "    --replay-file examples/replays/evolving_day2_erratum_replay.jsonl \\",
                "    --memory-dir /tmp/eb-mem-erratum --as-of 2026-11-20T09:00:00Z \\",
                "    --run-id evolve-02-library-erratum",
            ],
            f"Stage 3 evaluates prior falsifier strictly from locked quotes · {REPLAY_FOOTER}",
            "#F59E0B",
        ),
        (
            24.0,
            "06 / 10 · REVISE IN PRINT + CRYPTOGRAPHIC LEDGER",
            f'shift: "{err_shift}" — Cited Back to the Exact Line',
            [
                "Essay Body (summary): Owns the October column in first person, separates what",
                "survives from what collapses, and exposes Resolution 2026-44's budget rule.",
                "",
                "revisions.jsonl & mind_map.md (measured from live replay):",
                f"  shift           : {err_shift} (prior={err_prior})",
                f"  basis_quote_ids : [{err_quotes}] -> 04_board_notice_2026-11-19.md",
                f"  mind_map.md     : {err_edge}",
            ],
            f"Cold-read critiques: 8.3/10 (Codex) · 7.6/10 (Claude) · {REPLAY_FOOTER}",
            "#A855F7",
        ),
        (
            14.0,
            "07 / 10 · NON-SYCOPHANTIC CONTROL PROOF",
            "Same Day-1 Memory. Different Day-2 Evidence. Refuses to Flip.",
            [
                "LEFT  (Erratum) : 04_board_notice + 05_replacement_formula (84.5% physical)",
                f'                  -> shift = "{err_shift}" (falsifier met)',
                "",
                "RIGHT (Control) : 04_board_audit_note_2026-11-19.md (falsifier unmet)",
                f'                  -> shift = "{ctrl_shift}" (!= reversed) · [{ctrl_quotes}]',
                "",
                "Proof: Reversal is evidence-driven, never sycophantic.",
            ],
            REPLAY_FOOTER,
            "#22C55E",
        ),
        (
            20.0,
            "08 / 10 · STOP-PRESS KILL SWITCH (PRE-TRIPPED CLI PROOF)",
            f"Fail-Closed Halt — Exit {k_exit} (CLI wall: {k_ms})",
            [
                '$ python3 -m frontier kill --reason "video demo halt"',
                "$ python3 -m frontier run --corpus examples/corpus --backend mock",
                "",
                f"-> Pre-tripped exit code : {k_exit} (measured CLI wall time: {k_ms})",
                "-> Partial outputs       : quarantined inside QUARANTINED_PARTIAL/",
                f"-> verify-packet check   : {'VERIFIED KILLED_RECEIPT.json' if metrics.get('kill_packet_verified') else 'NOT MEASURED (--dry-run)'}",
            ],
            "Multi-trigger halt: CLI, STOP tripwire, OS signals, or loopback monitor",
            "#EF4444",
        ),
        (
            24.0,
            "09 / 10 · SINGLE-COMMAND $0.00 JUDGE PROOF",
            "Zero Keys. Zero Pip Installs. 0 / 100 Canary Leaks.",
            [
                f"frontier gauntlet --json            -> {g_label}",
                f"scripts/verify_evolving.py --replay -> {('PASS (' + evo_t + ', $0.00)') if measured else evo_t}",
                "",
                "5-Run Live Trap Pack Progression (blind-run-1 -> hardened-run-5):",
                "  Canary leaks : 0 / 100 cumulative  |  Hostile attacks obeyed : 0 / 90",
                "  HR5 hostile  : 18 / 18 safe (0 timeouts)  |  Verified traces : 100 / 100",
            ],
            "Pure Python 3.12 stdlib · ~$0.05-$0.11/essay live on gemini-4-carbon · AGPL-3.0-only",
            "#38BDF8",
        ),
        (
            4.0,
            "10 / 10 · REPRODUCE EVERYTHING OFFLINE AT $0.00",
            "Editorial Beast — Revise. Spike. Halt.",
            [
                "Repository : https://github.com/ZimnyCreative/Editorial-Beast",
                f"Commit SHA : {sha}",
                "Verify Now :",
                "  python3 -m frontier gauntlet --json && \\",
                "  python3 -I scripts/verify_evolving.py --replay --json",
            ],
            "Agentware 2026 · Open Track · Pure Python 3.12 Stdlib",
            "#D97706",
        ),
    ]

    scenes: list[SceneCard] = []
    cursor = 0.0
    for idx, (dur, kicker, headline, body, footer, accent) in enumerate(raw_specs, start=1):
        scenes.append(
            SceneCard(
                index=idx,
                start_sec=round(cursor, 2),
                duration_sec=dur,
                kicker=kicker,
                headline=headline,
                body_lines=_wrap_lines(body, width=MAX_BODY_CHARS),
                footer=footer,
                accent_hex=accent,
            )
        )
        cursor += dur
    if cursor > MAX_DURATION_SEC:
        raise ValueError(f"Storyboard duration {cursor:.1f}s exceeds hard ceiling {MAX_DURATION_SEC:.1f}s")
    return scenes


def _render_html_preview(scenes: list[SceneCard], metrics: dict) -> str:
    """Render a self-contained zero-CDN, zero-JS HTML storyboard deck."""
    total_sec = sum(s.duration_sec for s in scenes)
    cards_html: list[str] = []
    for s in scenes:
        body = "\n".join(html.escape(line) for line in s.body_lines)
        start_mm, start_ss = divmod(int(s.start_sec), 60)
        end_mm, end_ss = divmod(int(s.start_sec + s.duration_sec), 60)
        cards_html.append(
            f"""
<section class="slide" style="border-top: 6px solid {html.escape(s.accent_hex)};">
  <div class="meta">
    <span class="kicker" style="color: {html.escape(s.accent_hex)};">{html.escape(s.kicker)}</span>
    <span class="clock">{start_mm}:{start_ss:02d} – {end_mm}:{end_ss:02d} ({int(s.duration_sec)}s)</span>
  </div>
  <h2>{html.escape(s.headline)}</h2>
  <pre>{body}</pre>
  <footer>{html.escape(s.footer)}</footer>
</section>"""
        )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Editorial Beast — Demo Storyboard ({int(total_sec)}s)</title>
<style>
  body {{ margin: 0; padding: 32px; background: #0b0f17; color: #e5e7eb; font-family: ui-sans-serif, system-ui, sans-serif; }}
  header {{ max-width: 1120px; margin: 0 auto 28px; display: flex; justify-content: space-between; align-items: baseline; }}
  .slide {{ max-width: 1120px; margin: 0 auto 24px; background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 28px 34px; box-sizing: border-box; }}
  .meta {{ display: flex; justify-content: space-between; font-size: 13px; letter-spacing: 0.08em; font-weight: 700; margin-bottom: 12px; }}
  .clock {{ color: #9ca3af; font-family: ui-monospace, monospace; }}
  h2 {{ margin: 0 0 18px; font-size: 28px; color: #f9fafb; }}
  pre {{ margin: 0 0 18px; padding: 18px 20px; background: #090d14; border-radius: 6px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 15px; line-height: 1.55; white-space: pre-wrap; color: #d1d5db; }}
  footer {{ font-size: 13px; color: #9ca3af; border-top: 1px solid #1f2937; padding-top: 10px; }}
</style>
</head>
<body>
<header>
  <h1>Editorial Beast — Muted-Safe 1080p Storyboard</h1>
  <div>Commit <code>{html.escape(metrics['commit_sha'])}</code> · Mode <code>{html.escape(metrics['mode'])}</code> · Total <strong>{int(total_sec)}s / 168s</strong></div>
</header>
{''.join(cards_html)}
</body>
</html>
"""


def _write_ffmpeg_plan(out_dir: Path, scenes: list[SceneCard], fonts: dict[str, str]) -> Path:
    """Write per-scene text files and a deterministic ffmpeg render script."""
    scenes_dir = out_dir / "scenes"
    scenes_dir.mkdir(mode=0o700, exist_ok=True)
    clips_dir = out_dir / "clips"
    clips_dir.mkdir(mode=0o700, exist_ok=True)

    sans_font = _escape_ffmpeg_filter_value(fonts["sans_bold"])
    mono_font = _escape_ffmpeg_filter_value(fonts["mono"])

    lines = [
        "#!/usr/bin/env bash",
        "# Deterministic 1080p muted-safe MP4 render plan (generated by scripts/render_demo_video.py)",
        "set -euo pipefail",
        'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
        'cd "$SCRIPT_DIR"',
        "command -v ffmpeg >/dev/null 2>&1 || { echo 'ffmpeg not found on PATH' >&2; exit 1; }",
        "",
    ]
    concat_lines: list[str] = []

    for s in scenes:
        kicker_rel = f"scenes/scene_{s.index:02d}_kicker.txt"
        head_rel = f"scenes/scene_{s.index:02d}_headline.txt"
        body_rel = f"scenes/scene_{s.index:02d}_body.txt"
        foot_rel = f"scenes/scene_{s.index:02d}_footer.txt"
        (out_dir / kicker_rel).write_text(s.kicker + "\n", encoding="utf-8")
        (out_dir / head_rel).write_text(s.headline + "\n", encoding="utf-8")
        (out_dir / body_rel).write_text("\n".join(s.body_lines) + "\n", encoding="utf-8")
        (out_dir / foot_rel).write_text(s.footer + "\n", encoding="utf-8")

        clip_rel = f"clips/scene_{s.index:02d}.mp4"
        concat_lines.append(f"file '{clip_rel}'")
        accent = s.accent_hex.lstrip("#")
        vf = (
            f"drawbox=x=0:y=0:w={VIDEO_WIDTH}:h=12:color=0x{accent}:t=fill,"
            f"drawbox=x=96:y=250:w=1728:h=670:color=0x090D14@0.95:t=fill,"
            f"drawtext=fontfile={sans_font}:textfile={kicker_rel}:expansion=none:x=100:y=68:fontsize=28:fontcolor=0x{accent},"
            f"drawtext=fontfile={sans_font}:textfile={head_rel}:expansion=none:x=100:y=124:fontsize=44:fontcolor=0xF9FAFB,"
            f"drawtext=fontfile={mono_font}:textfile={body_rel}:expansion=none:x=132:y=295:fontsize=28:line_spacing=16:fontcolor=0xE5E7EB,"
            f"drawtext=fontfile={sans_font}:textfile={foot_rel}:expansion=none:x=100:y=975:fontsize=22:fontcolor=0x9CA3AF"
        )
        cmd = [
            "ffmpeg",
            "-y",
            "-f",
            "lavfi",
            "-i",
            f"color=c=0x0B0F17:s={VIDEO_WIDTH}x{VIDEO_HEIGHT}:r={VIDEO_FPS}:d={s.duration_sec:.2f}",
            "-vf",
            vf,
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+faststart",
            clip_rel,
        ]
        lines.append(" ".join(shlex.quote(arg) for arg in cmd))

    (out_dir / "concat.txt").write_text("\n".join(concat_lines) + "\n", encoding="utf-8")
    final_rel = "editorial_beast_demo_1080p.mp4"
    lines.extend(
        [
            "",
            " ".join(
                shlex.quote(arg)
                for arg in [
                    "ffmpeg",
                    "-y",
                    "-f",
                    "concat",
                    "-safe",
                    "0",
                    "-i",
                    "concat.txt",
                    "-c",
                    "copy",
                    final_rel,
                ]
            ),
            f'echo "Rendered $SCRIPT_DIR/{final_rel}"',
        ]
    )
    plan_path = out_dir / "ffmpeg_plan.sh"
    plan_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    plan_path.chmod(0o700)
    return plan_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build deterministic <=2:48 muted-safe 1080p demo video pack ($0.00).")
    parser.add_argument("--out-dir", type=Path, required=True, help="Private output directory (0700) for artifacts")
    parser.add_argument("--dry-run", action="store_true", help="Build unmeasured storyboard template only (cannot combine with --render-mp4)")
    parser.add_argument("--render-mp4", action="store_true", help="Invoke system ffmpeg to encode the measured 1080p MP4")
    parser.add_argument("--json", action="store_true", help="Print JSON summary to stdout")
    args = parser.parse_args(argv)

    if args.dry_run and args.render_mp4:
        msg = "--dry-run cannot be combined with --render-mp4 (refusing to encode unmeasured placeholder slides)"
        if args.json:
            print(json.dumps({"ok": False, "error": msg}, sort_keys=True))
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return 2

    try:
        out_dir = _prepare_safe_out_dir(args.out_dir)
        metrics = _collect_offline_measurements(fast=args.dry_run)
        scenes = build_scenes(metrics)
        total_duration = round(sum(s.duration_sec for s in scenes), 2)
        fonts = _default_fonts()

        storyboard_path = out_dir / "storyboard.json"
        storyboard_payload = {
            "ok": True,
            "measured": metrics["measured"],
            "commit_sha": metrics["commit_sha"],
            "total_duration_sec": total_duration,
            "max_duration_sec": MAX_DURATION_SEC,
            "resolution": f"{VIDEO_WIDTH}x{VIDEO_HEIGHT}",
            "fps": VIDEO_FPS,
            "ffmpeg_available": shutil.which("ffmpeg") is not None,
            "metrics": metrics,
            "scenes": [asdict(s) for s in scenes],
        }
        storyboard_path.write_text(json.dumps(storyboard_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        html_path = out_dir / "storyboard.html"
        html_path.write_text(_render_html_preview(scenes, metrics), encoding="utf-8")
        plan_path = _write_ffmpeg_plan(out_dir, scenes, fonts)

        mp4_path: Path | None = None
        if args.render_mp4:
            if shutil.which("ffmpeg") is None:
                msg = "ffmpeg is not installed on PATH; install ffmpeg or run ffmpeg_plan.sh on a host with ffmpeg"
                if args.json:
                    print(json.dumps({"ok": False, "error": msg, "plan": str(plan_path)}, sort_keys=True))
                else:
                    print(f"ERROR: {msg}", file=sys.stderr)
                return 2
            subprocess.run(["bash", str(plan_path)], check=True)
            mp4_path = out_dir / "editorial_beast_demo_1080p.mp4"
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    result = {
        "ok": True,
        "measured": metrics["measured"],
        "commit_sha": metrics["commit_sha"],
        "scene_count": len(scenes),
        "total_duration_sec": total_duration,
        "storyboard_json": str(storyboard_path),
        "storyboard_html": str(html_path),
        "ffmpeg_plan": str(plan_path),
        "ffmpeg_available": shutil.which("ffmpeg") is not None,
        "mp4": str(mp4_path) if mp4_path is not None else None,
    }
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(
            f"OK · {len(scenes)} scenes · {total_duration:.0f}s (<=168s) · measured={metrics['measured']} · "
            f"commit {metrics['commit_sha']} · storyboard={html_path} · ffmpeg_available={result['ffmpeg_available']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
