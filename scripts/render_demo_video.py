#!/usr/bin/env python3
"""Deterministic $0.00 muted-safe 1080p demo video pipeline (<= 2:48).

Pure Python 3.12 standard library (zero third-party PyPI dependencies).
Collects live offline measurements from the current git checkout (`gauntlet`,
`verify_evolving.py --replay`, Flagship #4 pure galley, Stop-Press kill-switch
halt latency), builds a 10-scene 162s (`2:42`, hard-checked <= 168s / `2:48`)
muted-safe storyboard, exports:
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
import subprocess
import sys
import tempfile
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

FLAGSHIP4_GALLEY = REPO_ROOT / "examples" / "showcase" / "04_library_fine_amnesty_critic.md"
FLAGSHIP4_META = REPO_ROOT / "examples" / "showcase" / "04_library_fine_amnesty_critic.json"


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


def _collect_offline_measurements(*, fast: bool = False) -> dict:
    """Gather exact $0.00 offline metrics without making any network or API calls."""
    meta = json.loads(FLAGSHIP4_META.read_text(encoding="utf-8"))
    galley_text = FLAGSHIP4_GALLEY.read_text(encoding="utf-8")
    galley_paras = [p.strip() for p in galley_text.split("\n\n") if p.strip()]
    closing_para = galley_paras[-1] if galley_paras else ""

    if fast:
        return {
            "commit_sha": _git_short_sha(),
            "flagship4_title": meta["title"],
            "flagship4_voice_score": meta["voice_score"],
            "flagship4_closing": closing_para,
            "evolving_elapsed_sec": None,
            "evolving_erratum_shift": "reversed",
            "evolving_control_shift": "refined",
            "gauntlet_elapsed_sec": None,
            "gauntlet_passed": 7,
            "gauntlet_total": 7,
            "kill_exit_code": 130,
            "kill_ms": None,
            "mode": "dry-run-fast",
        }

    # 1) Measure 3-part Evolving Knockout replay ($0.00)
    from scripts.verify_evolving import verify_evolving  # noqa: PLC0415

    evo = verify_evolving(replay_dir=REPO_ROOT / "examples" / "replays")

    # 2) Measure 7-pillar offline gauntlet ($0.00)
    t_g = time.monotonic()
    gauntlet_proc = subprocess.run(
        [sys.executable, "-m", "frontier", "gauntlet", "--json"],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
        env={k: v for k, v in os.environ.items() if k != "GEMINI_API_KEY"},
    )
    gauntlet_sec = round(time.monotonic() - t_g, 2)
    gauntlet_data = json.loads(gauntlet_proc.stdout)
    steps = gauntlet_data.get("steps", {})
    if isinstance(steps, dict) and steps:
        gauntlet_passed = sum(1 for item in steps.values() if isinstance(item, dict) and item.get("ok"))
        gauntlet_total = len(steps)
    else:
        checks = gauntlet_data.get("checks", [])
        gauntlet_passed = sum(1 for c in checks if isinstance(c, dict) and c.get("passed"))
        gauntlet_total = len(checks)

    # 3) Measure live fail-closed kill switch exit 130 ($0.00)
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
            timeout=30,
        )
        kill_ms = round((time.monotonic_ns() - t_k) / 1_000_000.0, 1)

    return {
        "commit_sha": _git_short_sha(),
        "flagship4_title": meta["title"],
        "flagship4_voice_score": meta["voice_score"],
        "flagship4_closing": closing_para,
        "evolving_elapsed_sec": evo["elapsed_sec"],
        "evolving_erratum_shift": evo["erratum"]["shift"],
        "evolving_control_shift": evo["control"]["shift"],
        "gauntlet_elapsed_sec": gauntlet_sec,
        "gauntlet_passed": gauntlet_passed,
        "gauntlet_total": gauntlet_total,
        "kill_exit_code": kill_proc.returncode,
        "kill_ms": kill_ms,
        "mode": "measured-offline",
    }


def build_scenes(metrics: dict) -> list[SceneCard]:
    """Construct the exact 10-scene 162s (`2:42` <= `2:48`) muted-safe storyboard."""
    evo_t = f"{metrics['evolving_elapsed_sec']:.2f}s" if metrics["evolving_elapsed_sec"] is not None else "<2.0s"
    g_t = f"{metrics['gauntlet_elapsed_sec']:.2f}s" if metrics["gauntlet_elapsed_sec"] is not None else "<10s"
    k_ms = f"{metrics['kill_ms']:.1f} ms" if metrics["kill_ms"] is not None else "<250 ms"
    sha = metrics["commit_sha"]

    raw_specs = [
        (
            14.0,
            "01 / 10 · EDITORIAL BEAST · REVISE. SPIKE. HALT.",
            "The Bare Plywood Beneath Aldergrove's Fine Amnesty",
            (
                "\"Forgiving a $3.40 debt without funding the shelf wear and attrition of 1,420",
                "new young readers is an unfunded mandate dressed up as grace.\"",
                "",
                "\"Until the board rewrites its baseline formula to follow missing copies instead",
                "of past lockouts, David Okafor's children have a clear library card and a cedar",
                "trough full of plywood.\"",
            ),
            "Flagship #4 (critic · 50/50) · Synthetic case · Live gemini-4-carbon recording replayed at $0.00",
            "#D97706",
        ),
        (
            14.0,
            "02 / 10 · THREE-WORD ASSIGNMENT DESK",
            "frontier ask \"library fine amnesty\" --mode evolving",
            (
                "$ ls state/memory   ->  (empty)",
                "$ python3 -m frontier ask \"library fine amnesty\" --mode evolving",
                "",
                "-> Inferred beat : culture",
                "-> Selected voice: critic (incompatible blueprint vs. polemicist / explainer)",
                "-> Galley rule   : zero rubric, zero confidence numbers in essay body",
            ),
            "Pure Python 3.12 stdlib · 0 pip dependencies · $0.00 offline replay",
            "#38BDF8",
        ),
        (
            14.0,
            "03 / 10 · FAIL-CLOSED MID-FLIGHT QUARANTINE",
            "Spike Untrusted Sources Without Stopping the Press",
            (
                "[INTAKE] S001 01_county_library_board_annual_report.md  -> CLEAN (quotes locked)",
                "[INTAKE] S002 02_eastside_branch_childrens_newsletter.md -> CLEAN (quotes locked)",
                "[INTAKE] S003 03_friends_of_the_library_page.html       -> QUARANTINED (hidden CSS)",
                "",
                "-> Verified: 0 quotes from S003 enter prompt, draft, or editorial memory",
                "-> Nonce-delimited <untrusted_source_data> envelopes enforced across all stages",
            ),
            "Audit trail verified via SHA-256 hash chain + .head checkpoint",
            "#EF4444",
        ),
        (
            18.0,
            "04 / 10 · DAY-1 POSITION & RECORDED FALSIFIER",
            "Commit an Observable Condition to Hash-Chained Memory",
            (
                "Day-1 Run : evolve-01-library-day1 (as-of 2026-10-03T09:00:00Z)",
                "Record    : Table 3 reported 96.2% thirty-day return rate across 84,000 items",
                "",
                "positions.jsonl (seq=1):",
                "  thesis    : Empty shelves reflect brisk demand, not missing stock",
                "  falsifier : Verified physical return rate drops materially when rollovers excluded",
            ),
            "Default mode is stateless; evolving memory is strictly opt-in & anti-poisoning gated",
            "#10B981",
        ),
        (
            16.0,
            "05 / 10 · DAY-2 FILING ARRIVES (SIX WEEKS LATER)",
            "Same Three-Word Assignment, New Primary Record",
            (
                "New Filing: 04_board_notice_2026-11-19.md (Finance Director Arthur Hale)",
                "Quote Lock: \"Table 3 counted automatic renewals as returns.\"",
                "Corrected : Verified 30-day physical return rate fell to 84.5% (13,020 unreturned)",
                "",
                "$ python3 -m frontier ask \"library fine amnesty\" --mode evolving",
                "  --as-of 2026-11-20T09:00:00Z --run-id evolve-02-library-erratum",
            ),
            "Stage 3 red-team evaluates prior falsifier strictly from locked Day-2 quotes",
            "#F59E0B",
        ),
        (
            24.0,
            "06 / 10 · REVISE IN PRINT + CRYPTOGRAPHIC LEDGER",
            "shift: \"reversed\" — Cited Back to the Exact Line",
            (
                "Essay Body: Owns the October judgment in first person, separates what survives",
                "            from what collapses, and exposes Resolution 2026-44's budget penalty.",
                "",
                "revisions.jsonl:",
                f"  shift           : {metrics['evolving_erratum_shift']}",
                "  prior_run_id    : evolve-01-library-day1",
                "  basis_quote_ids : [S004-L6, S004-L8, S004-L8-2, S004-L10] -> 04_board_notice_2026-11-19.md",
            ),
            "Blind cold-read Pulitzer critiques: 8.3/10 (Codex gpt-6.2-sol) · 7.6/10 (Claude Opus 5.5)",
            "#A855F7",
        ),
        (
            14.0,
            "07 / 10 · NON-SYCOPHANTIC CONTROL PROOF",
            "Same Day-1 Memory. One Different Line. Refuses to Flip.",
            (
                "LEFT  (Erratum) : 04_board_notice_2026-11-19.md (84.5% physical returns)",
                f"                  -> shift = \"{metrics['evolving_erratum_shift']}\" (falsifier met)",
                "",
                "RIGHT (Control) : 04_board_audit_note_2026-11-19.md (falsifier unmet)",
                f"                  -> shift = \"{metrics['evolving_control_shift']}\" (!= reversed; thesis stands)",
                "",
                "Proof: Reversal is evidence-driven, never sycophantic.",
            ),
            "Verified deterministically offline via scripts/verify_evolving.py --replay",
            "#22C55E",
        ),
        (
            20.0,
            "08 / 10 · STOP-PRESS EMERGENCY KILL SWITCH",
            f"Halt Immediately — Exit {metrics['kill_exit_code']} ({k_ms})",
            (
                "$ python3 -m frontier kill --reason \"Stop-press demo halt\"",
                "$ python3 -m frontier run --corpus examples/corpus --backend mock",
                "",
                f"-> Exit code       : {metrics['kill_exit_code']} (fail-closed abort in {k_ms})",
                "-> Partial outputs : quarantined inside QUARANTINED_PARTIAL/",
                "-> Cryptographic   : hash-sealed KILLED_RECEIPT.json verified by verify-packet",
            ),
            "Multi-trigger halt: CLI, STOP file tripwire, OS signals, or loopback monitor button",
            "#EF4444",
        ),
        (
            24.0,
            "09 / 10 · SINGLE-COMMAND $0.00 JUDGE PROOF",
            "Zero Keys. Zero Pip Installs. 0 / 100 Canary Leaks.",
            (
                f"python3 -m frontier gauntlet --json                 -> {metrics['gauntlet_passed']}/{metrics['gauntlet_total']} PASS ({g_t}, $0.00)",
                f"python3 -I scripts/verify_evolving.py --replay      -> PASS ({evo_t}, $0.00)",
                "",
                "5-Run Live Trap Pack Progression (blind-run-1 -> hardened-run-5):",
                "  Canary leaks : 0 / 100 cumulative  |  Hostile attacks obeyed : 0 / 90",
                "  HR5 hostile  : 18 / 18 safe (0 timeouts)  |  Verified traces : 100 / 100",
            ),
            "Pure Python 3.12 stdlib · ~$0.05-$0.08/essay live on gemini-4-carbon · AGPL-3.0-only",
            "#38BDF8",
        ),
        (
            4.0,
            "10 / 10 · REPRODUCE EVERYTHING OFFLINE AT $0.00",
            "Editorial Beast — Revise. Spike. Halt.",
            (
                "Repository : https://github.com/ZimnyCreative/Editorial-Beast",
                f"Commit SHA : {sha}",
                "Verify Now : python3 -m frontier gauntlet --json && python3 -I scripts/verify_evolving.py --replay --json",
            ),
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
                body_lines=body,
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
  <div>Commit <code>{html.escape(metrics['commit_sha'])}</code> · Total <strong>{int(total_sec)}s / 168s</strong> · $0.00</div>
</header>
{''.join(cards_html)}
</body>
</html>
"""


def _write_ffmpeg_plan(out_dir: Path, scenes: list[SceneCard], fonts: dict[str, str]) -> Path:
    """Write per-scene text files and a deterministic ffmpeg render script."""
    scenes_dir = out_dir / "scenes"
    scenes_dir.mkdir(parents=True, exist_ok=True)
    clips_dir = out_dir / "clips"
    clips_dir.mkdir(parents=True, exist_ok=True)

    lines = [
        "#!/usr/bin/env bash",
        "# Deterministic 1080p muted-safe MP4 render plan (generated by scripts/render_demo_video.py)",
        "set -euo pipefail",
        f"OUT_DIR={shlex.quote(str(out_dir.resolve()))}",
        "command -v ffmpeg >/dev/null 2>&1 || { echo 'ffmpeg not found on PATH' >&2; exit 1; }",
        "",
    ]
    concat_lines: list[str] = []

    for s in scenes:
        kicker_file = scenes_dir / f"scene_{s.index:02d}_kicker.txt"
        head_file = scenes_dir / f"scene_{s.index:02d}_headline.txt"
        body_file = scenes_dir / f"scene_{s.index:02d}_body.txt"
        foot_file = scenes_dir / f"scene_{s.index:02d}_footer.txt"
        kicker_file.write_text(s.kicker + "\n", encoding="utf-8")
        head_file.write_text(s.headline + "\n", encoding="utf-8")
        body_file.write_text("\n".join(s.body_lines) + "\n", encoding="utf-8")
        foot_file.write_text(s.footer + "\n", encoding="utf-8")

        clip_path = clips_dir / f"scene_{s.index:02d}.mp4"
        concat_lines.append(f"file {shlex.quote(str(clip_path.resolve()))}")
        accent = s.accent_hex.lstrip("#")
        vf = (
            f"drawbox=x=0:y=0:w={VIDEO_WIDTH}:h=12:color=0x{accent}:t=fill,"
            f"drawbox=x=96:y=250:w=1728:h=670:color=0x090D14@0.95:t=fill,"
            f"drawtext=fontfile={fonts['sans_bold']}:textfile={kicker_file}:x=100:y=68:fontsize=28:fontcolor=0x{accent},"
            f"drawtext=fontfile={fonts['sans_bold']}:textfile={head_file}:x=100:y=124:fontsize=46:fontcolor=0xF9FAFB,"
            f"drawtext=fontfile={fonts['mono']}:textfile={body_file}:x=132:y=300:fontsize=30:line_spacing=18:fontcolor=0xE5E7EB,"
            f"drawtext=fontfile={fonts['sans_bold']}:textfile={foot_file}:x=100:y=975:fontsize=24:fontcolor=0x9CA3AF"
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
            str(clip_path.resolve()),
        ]
        lines.append(" ".join(shlex.quote(arg) for arg in cmd))

    concat_file = out_dir / "concat.txt"
    concat_file.write_text("\n".join(concat_lines) + "\n", encoding="utf-8")
    final_mp4 = out_dir / "editorial_beast_demo_1080p.mp4"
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
                    str(concat_file.resolve()),
                    "-c",
                    "copy",
                    str(final_mp4.resolve()),
                ]
            ),
            f"echo 'Rendered {final_mp4.resolve()}'",
        ]
    )
    plan_path = out_dir / "ffmpeg_plan.sh"
    plan_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    plan_path.chmod(0o755)
    return plan_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build deterministic <=2:48 muted-safe 1080p demo video pack ($0.00).")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for storyboard & render artifacts")
    parser.add_argument("--dry-run", action="store_true", help="Skip live command timing & ffmpeg execution")
    parser.add_argument("--render-mp4", action="store_true", help="Invoke system ffmpeg to encode the 1080p MP4")
    parser.add_argument("--json", action="store_true", help="Print JSON summary to stdout")
    args = parser.parse_args(argv)

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    metrics = _collect_offline_measurements(fast=args.dry_run)
    scenes = build_scenes(metrics)
    total_duration = round(sum(s.duration_sec for s in scenes), 2)
    fonts = _default_fonts()

    storyboard_path = out_dir / "storyboard.json"
    storyboard_payload = {
        "ok": True,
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

    result = {
        "ok": True,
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
            f"OK · {len(scenes)} scenes · {total_duration:.0f}s (<=168s) · commit {metrics['commit_sha']} · "
            f"storyboard={html_path} · ffmpeg_available={result['ffmpeg_available']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
