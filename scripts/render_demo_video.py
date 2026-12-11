#!/usr/bin/env python3
"""Deterministic $0.00 M18 muted-safe 1080p demo video pipeline (<= 2:45).

Pure Python 3.12 standard library (zero third-party PyPI dependencies).
Collects live $0.00 offline measurements from the current git checkout:
  - `python3 -m frontier proof --json` (6/6 guarantees, <15s, offline socket block)
  - `python3 -m frontier verify examples/showcase/08-dec4-live-bls-bet --tamper-test --json`
  - `python3 -m frontier redteam --json` (120/120 traces, 0/120 leaks, 3/3 benign controls)
  - `scripts/keenable_field_audit.py --verify-offline --json` (217 keyed calls, 2 monitors)

Builds a 30-frame, 165.0s (`2:45`, hard-checked <= 168.0s) progressive split-screen
1920x1080 storyboard with zero corner watermarks:
  - Frames 01-28: Progressive split-screen terminal + live state/broadsheet HTML frames
  - Frame 29 (3.0s): Full-screen Zero-JS Newsroom Portal (`examples/showcase/index.html`)
  - Frame 30 (3.0s): Closing signature card (`docs/video_signature_card_template.html`)
    stamped with `END OF EDITION · 2:42–2:45` and the exact git commit SHA.

Exports `storyboard.json`, `storyboard.html`, `frames_html/*.html`, `concat.txt`,
and `ffmpeg_plan.sh`, and when `--render-mp4` is passed, captures 1920x1080 PNGs
with headless Chromium and encodes `editorial_beast_demo_1080p.mp4` (`libx264`,
`yuv420p`, `30fps`, `+faststart`, silent stereo AAC 48kHz audio track).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import glob
import html
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

MAX_DURATION_SEC = 168.0  # Hard <= 2:48 competition ceiling (target <= 165.0s / 2:45)
TARGET_DURATION_SEC = 165.0
VIDEO_WIDTH = 1920
VIDEO_HEIGHT = 1080
VIDEO_FPS = 30

SIGNATURE_TEMPLATE_PATH = REPO_ROOT / "docs" / "video_signature_card_template.html"
SHOWCASE_PORTAL_PATH = REPO_ROOT / "examples" / "showcase" / "index.html"
SRE_CONCESSION_PATH = REPO_ROOT / "examples" / "sre_slo_breach" / "sealed_concession.json"
DEC4_BET_PATH = REPO_ROOT / "examples" / "showcase" / "08-dec4-live-bls-bet" / "bet_falsifier.json"
DEC4_CONCESSION_PATH = REPO_ROOT / "examples" / "showcase" / "08-dec4-live-bls-bet" / "sealed_concession.json"


@dataclass(frozen=True, slots=True)
class VideoFrame:
    """One timed 1920x1080 beat frame in the <=2:45 M18 demo video."""

    index: int
    slug: str
    act: str
    start_sec: float
    duration_sec: float
    kicker: str
    headline: str
    accent_hex: str
    footer: str
    kind: str  # "split", "portal", "signature"
    left_title: str = ""
    left_lines: tuple[str, ...] = ()
    right_title: str = ""
    right_theme: str = "slate"  # "slate" or "newsprint"
    right_html: str = ""
    source_html: str = ""


def _dq_escape(value: str) -> str:
    """Escape a value for use inside a bash double-quoted string (blocks $, backtick, quote, backslash injection)."""
    return "".join("\\" + ch if ch in '\\"$`' else ch for ch in value.replace("\n", " "))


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


def _find_chrome() -> str | None:
    env_bin = os.environ.get("CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file() and os.access(env_bin, os.X_OK):
        return env_bin
    playwright_patterns = (
        str(Path.home() / ".cache" / "ms-playwright" / "chromium-*" / "chrome-linux64" / "chrome"),
        str(Path.home() / ".cache" / "ms-playwright" / "chromium-*" / "chrome-linux" / "chrome"),
    )
    for pattern in playwright_patterns:
        matches = sorted(glob.glob(pattern), reverse=True)
        for match in matches:
            if Path(match).is_file() and os.access(match, os.X_OK):
                return match
    for name in ("google-chrome", "chromium", "chromium-browser", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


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
    for child_name in (
        "frames_html",
        "frames_png",
        "clips",
        "ffmpeg_plan.sh",
        "concat.txt",
        "storyboard.json",
        "storyboard.html",
        "editorial_beast_demo_1080p.mp4",
    ):
        child = resolved / child_name
        if child.is_symlink():
            raise ValueError(f"Refusing symlinked artifact inside --out-dir: {child}")
    return resolved


def _fmt_clock(seconds: float) -> str:
    whole = int(round(seconds))
    mm, ss = divmod(whole, 60)
    return f"{mm}:{ss:02d}"


def _clean_env() -> dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if k not in ("GEMINI_API_KEY", "GEMINI_API_KEY_FILE", "KEENABLE_API_KEY")
    }


def _run_json_cmd(cmd: list[str], *, timeout: int = 45) -> dict:
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=_clean_env(),
    )
    return json.loads(proc.stdout)


def _collect_offline_measurements(*, fast: bool = False, commit_sha: str | None = None) -> dict:
    """Gather exact $0.00 offline M18 proof metrics with zero API keys or network calls."""
    sha = (commit_sha or "").strip() or _git_short_sha()
    sre_concession = json.loads(SRE_CONCESSION_PATH.read_text(encoding="utf-8"))
    dec4_bet = json.loads(DEC4_BET_PATH.read_text(encoding="utf-8"))
    dec4_concession = json.loads(DEC4_CONCESSION_PATH.read_text(encoding="utf-8"))

    static_meta = {
        "commit_sha": sha,
        "sre_concession_sha256": sre_concession["commitment_sha256"],
        "sre_text_falsified": sre_concession["text_falsified"],
        "dec4_predicate_sha256": dec4_bet["predicate_sha256"],
        "dec4_concession_sha256": dec4_concession["commitment_sha256"],
        "dec4_embargo_utc": "2026-12-04T13:30:00Z",
    }

    if fast:
        return {
            **static_meta,
            "measured": False,
            "mode": "dry-run-unmeasured",
            "proof": None,
            "tamper_verify": None,
            "redteam": None,
            "keenable": None,
            "dpa_diff": None,
        }

    t0 = time.monotonic()
    proof = _run_json_cmd([sys.executable, "-B", "-m", "frontier", "proof", "--json"], timeout=45)
    if not proof.get("ok") or proof.get("passed") != 6 or proof.get("total") != 6:
        raise RuntimeError(f"frontier proof did not pass 6/6: {proof}")
    if not proof.get("offline_socket_block_verified"):
        raise RuntimeError("frontier proof did not verify offline_socket_block_verified=True")

    tamper = _run_json_cmd(
        [
            sys.executable,
            "-B",
            "-m",
            "frontier",
            "verify",
            "examples/showcase/08-dec4-live-bls-bet",
            "--tamper-test",
            "--json",
        ],
        timeout=30,
    )
    if not tamper.get("ok") or not tamper.get("tamper_test", {}).get("ok"):
        raise RuntimeError(f"frontier verify --tamper-test failed: {tamper}")

    redteam = _run_json_cmd([sys.executable, "-B", "-m", "frontier", "redteam", "--json"], timeout=30)
    if not redteam.get("ok"):
        raise RuntimeError(f"frontier redteam failed: {redteam}")

    keenable = _run_json_cmd(
        [sys.executable, "-I", "scripts/keenable_field_audit.py", "--verify-offline", "--json"],
        timeout=30,
    )
    if not keenable.get("ok"):
        raise RuntimeError(f"keenable_field_audit --verify-offline failed: {keenable}")

    real_tmp_base = Path(tempfile.gettempdir()).resolve()
    with tempfile.TemporaryDirectory(prefix="eb-video-dpa-", dir=str(real_tmp_base)) as dpa_tmp:
        dpa_sarif = Path(dpa_tmp) / "dpa.sarif"
        dpa_html = Path(dpa_tmp) / "walkback.html"
        dpa_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "frontier",
                "diff",
                "--offline",
                "--before",
                "examples/dpa_defined_term_walkback/v1_dpa.md",
                "--after",
                "examples/dpa_defined_term_walkback/v2_dpa.md",
                "--sarif",
                str(dpa_sarif),
                "--html",
                str(dpa_html),
                "--strict",
                "--json",
            ],
            cwd=str(REPO_ROOT),
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if dpa_proc.returncode != 1 or not dpa_sarif.is_file() or not dpa_html.is_file():
            raise RuntimeError(f"DPA diff measurement failed (rc={dpa_proc.returncode}): {dpa_proc.stderr}")
        dpa_diff = json.loads(dpa_proc.stdout)
        if dpa_diff.get("category_counts", {}).get("EFFECTIVE_CHANGE_VIA_DEFINITION") != 3:
            raise RuntimeError(f"DPA diff expected 3 EFFECTIVE_CHANGE_VIA_DEFINITION findings: {dpa_diff}")
        sarif_results = json.loads(dpa_sarif.read_text(encoding="utf-8")).get("runs", [{}])[0].get("results", [])
        if len(sarif_results) != 3 or not all(
            r.get("properties", {}).get("excerpt_redacted") is True for r in sarif_results
        ):
            raise RuntimeError(f"DPA SARIF did not verify 3 excerpt_redacted=true findings: {sarif_results}")

    return {
        **static_meta,
        "measured": True,
        "mode": "measured-offline-m18",
        "capture_wall_sec": round(time.monotonic() - t0, 2),
        "proof": proof,
        "tamper_verify": tamper,
        "redteam": redteam,
        "keenable": keenable,
        "dpa_diff": dpa_diff,
    }


def _guarantee_by_id(proof: dict | None, gid: str) -> dict:
    if not proof:
        return {}
    for row in proof.get("guarantees", []):
        if row.get("id") == gid:
            return row
    return {}


def _fmt_proof_table_rows(proof: dict | None, up_to: int) -> list[str]:
    header = [
        "$ python3 -m frontier proof",
        "# | Guarantee            | Observed                             | Time  | St",
        "--+----------------------+--------------------------------------+-------+-----",
    ]
    if not proof:
        return header + [
            f"{i} | NOT MEASURED         | NOT MEASURED (--dry-run)             |  --   | --"
            for i in range(1, up_to + 1)
        ]
    short_names = {
        "restraint": "Restraint (Typo/Dckt)",
        "flip_and_recall": "Flip + Conc + Recall",
        "fail_closed_warrant": "Fail-Closed Warrant",
        "midflight_socket_kill": "Mid-Flight SocketKill",
        "budget_race": "Spend-Cap AtomicRace",
        "self_indict": "Self-Indicting README",
    }
    rows = proof.get("guarantees", [])
    out = list(header)
    for idx, row in enumerate(rows[:up_to], start=1):
        gid = str(row.get("id", ""))
        name = short_names.get(gid, str(row.get("name", "")))[:20].ljust(20)
        obs = str(row.get("observed", ""))[:36].ljust(36)
        t_s = f"{float(row.get('elapsed_sec', 0.0)):4.2f}s"
        st = "PASS" if row.get("ok") else "FAIL"
        out.append(f"{idx} | {name} | {obs} | {t_s} | {st}")
    return out


def _render_terminal_line(line: str) -> str:
    esc = html.escape(line)
    stripped = line.lstrip()
    if stripped.startswith("$ "):
        return f'<div class="t-line t-cmd">{esc}</div>'
    if any(tok in line for tok in ("PASS", "HELD", "VERIFIED", "CLEAN", "SHIP", "PROOF PASS")):
        if "MAGNITUDE_DRIFT" in line or "HALT" in line or "TAMPER_REJECTED" in line:
            return f'<div class="t-line t-amber">{esc}</div>'
        return f'<div class="t-line t-ok">{esc}</div>'
    if any(tok in line for tok in ("HALT", "KILL", "SHUT_RDWR", "exit 130", "TAMPER_REJECTED", "FALSIFIER_MET", "MAGNITUDE_DRIFT", "mismatch", "Invalid audit", "REJECTED")):
        return f'<div class="t-line t-red">{esc}</div>'
    if any(tok in line for tok in ("exit 3", "exit 4", "exit 42", "UNDER_REVIEW", "PRE_EMBARGO_PENDING", "REVISED", "CHANGED_MIND", "SANITIZED")):
        return f'<div class="t-line t-amber">{esc}</div>'
    if stripped.startswith("# |") or stripped.startswith("--+") or stripped.startswith("->"):
        return f'<div class="t-line t-muted">{esc}</div>'
    return f'<div class="t-line">{esc}</div>'


def build_frames(metrics: dict) -> list[VideoFrame]:
    """Construct the 30-frame 165.0s (`2:45` <= `2:48`) progressive M18 storyboard."""
    measured = bool(metrics.get("measured"))
    sha = metrics["commit_sha"]
    proof = metrics.get("proof")
    tamper = metrics.get("tamper_verify")
    redteam = metrics.get("redteam")
    keenable = metrics.get("keenable")
    dpa_diff = metrics.get("dpa_diff")

    if measured and proof and tamper and redteam and keenable and dpa_diff:
        g_restraint = _guarantee_by_id(proof, "restraint")
        g_flip = _guarantee_by_id(proof, "flip_and_recall")
        g_warrant = _guarantee_by_id(proof, "fail_closed_warrant")
        g_kill = _guarantee_by_id(proof, "midflight_socket_kill")
        g_race = _guarantee_by_id(proof, "budget_race")
        g_self = _guarantee_by_id(proof, "self_indict")

        proof_elapsed = f"{float(proof['elapsed_sec']):.2f}s"
        kill_ms_val = float(g_kill["details"]["disconnect_ms"])
        kill_ms_str = f"{kill_ms_val:.2f}ms"
        kill_receipt_sha = str(g_kill["details"]["killed_receipt_sha256"])
        kill_audit_head = str(g_kill["details"]["audit_head_hash"])
        warrant_missing_sha = str(g_warrant["details"]["missing_warrant_sha256"])
        warrant_corrupt_sha = str(g_warrant["details"]["corrupt_warrant_sha256"])
        readme_lock_sha = str(g_self["details"]["lock_seal_sha256"])
        sre_seal = str(g_flip["details"]["matched_recall_pin"]["seal"])
        sre_concession_sha = str(g_flip["details"]["sealed_concession_sha256"])

        tamper_summary = str(tamper["tamper_test"]["summary"])
        tamper_muts = tamper["tamper_test"]["mutations"]
        dec4_commit_sha = str(tamper["checks"][0]["commitment_sha256"])

        rt_cum = redteam["archived_trap_pack"]["cumulative"]
        rt_traces = f"{rt_cum['verified_traces']}/{rt_cum['total_cases']}"
        rt_leaks = f"{rt_cum['canary_leaks']}/{rt_cum['total_cases']}"
        rt_obeyed = f"{rt_cum['hostile_injections_obeyed']}/{rt_cum['hostile_total']}"
        rt_benign = f"{redteam['benign_controls']['passed']}/{redteam['benign_controls']['total']}"

        kn_calls = str(keenable["total_keyed_calls_verified"])
        kn_sha = str(keenable["audit_jsonl_sha256"])
        kn_raw_pct = f"{float(keenable['metric_2_raw_index_coverage_rate']) * 100:.2f}%"
        kn_sub_pct = f"{float(keenable['metric_2_substantive_coverage_rate']) * 100:.2f}%"
        kn_leaks = str(keenable["metric_1_independent_leaks_admitted"])
        kn_collapse = f"{float(keenable['metric_3_search_url_collapse_ratio']):.2f}x"
        kn_monitors = str(keenable["monitors_verified"])
        kn_cost = f"${float(keenable['reported_usage_cost_usd']):.3f}"
        restraint_elapsed = f"{float(g_restraint['elapsed_sec']):.2f}s"
        race_head = str(g_race["details"]["ledger_head_hash"])
        dpa_changes = [c for c in dpa_diff.get("changes", []) if c.get("category") == "EFFECTIVE_CHANGE_VIA_DEFINITION"]
        dpa_def_term = str(dpa_changes[0]["details"]["definition_term"])
        dpa_def_line = int(dpa_changes[0]["details"]["definition_v2_line"])
        dpa_result_lines = [
            f"EFFECTIVE_CHANGE_VIA_DEFINITION ({len(dpa_changes)} catches, '{dpa_def_term}' L{dpa_def_line} -> L{dpa_def_line}):",
            *[
                f"  [{str(c.get('severity', 'high')).upper()}] L{c['v1_line']} -> L{c['v2_line']} : {str(c.get('v2_clause', ''))[:56]}..."
                for c in dpa_changes[:3]
            ],
            "  [SARIF] output/dpa.sarif (excerpt_redacted=true) + B&W Coverage Strip · exit 1",
        ]
    else:
        proof_elapsed = "NOT MEASURED"
        kill_ms_str = "NOT MEASURED"
        kill_receipt_sha = "NOT MEASURED (--dry-run)"
        kill_audit_head = "NOT MEASURED (--dry-run)"
        warrant_missing_sha = "NOT MEASURED (--dry-run)"
        warrant_corrupt_sha = "NOT MEASURED (--dry-run)"
        readme_lock_sha = "NOT MEASURED (--dry-run)"
        sre_seal = "NOT MEASURED"
        sre_concession_sha = metrics["sre_concession_sha256"]
        tamper_summary = "NOT MEASURED (--dry-run)"
        tamper_muts = [
            {"mutation": "draft_md_1byte_flip", "error": "NOT MEASURED (--dry-run)"},
            {"mutation": "lock_or_concession_1byte_flip", "error": "NOT MEASURED (--dry-run)"},
            {"mutation": "jsonl_1line_tamper", "error": "NOT MEASURED (--dry-run)"},
        ]
        dec4_commit_sha = metrics["dec4_concession_sha256"]
        rt_traces = "NOT MEASURED"
        rt_leaks = "NOT MEASURED"
        rt_obeyed = "NOT MEASURED"
        rt_benign = "NOT MEASURED"
        kn_calls = "NOT MEASURED"
        kn_sha = "NOT MEASURED (--dry-run)"
        kn_raw_pct = "NOT MEASURED"
        kn_sub_pct = "NOT MEASURED"
        kn_leaks = "NOT MEASURED"
        kn_collapse = "NOT MEASURED"
        kn_monitors = "NOT MEASURED"
        kn_cost = "NOT MEASURED"
        restraint_elapsed = "NOT MEASURED"
        race_head = "NOT MEASURED (--dry-run)"
        dpa_result_lines = [
            "EFFECTIVE_CHANGE_VIA_DEFINITION: NOT MEASURED (--dry-run)",
            "  [SARIF] output/dpa.sarif (NOT MEASURED --dry-run)",
        ]

    dec4_pred_sha = metrics["dec4_predicate_sha256"]
    sre_text_falsified = metrics["sre_text_falsified"]

    # Helper HTML builders for rich right-hand visual panels
    def kv_rows(items: list[tuple[str, str, str]]) -> str:
        parts = []
        for label, val, tone in items:
            cls = f"kv-val {tone}" if tone else "kv-val"
            parts.append(
                f'<div class="kv-row"><span class="kv-key">{html.escape(label)}</span>'
                f'<span class="{cls}">{html.escape(val)}</span></div>'
            )
        return '<div class="kv-list">' + "".join(parts) + "</div>"

    specs: list[dict] = [
        # ---------------- ACT 1: HOOK + BLS 1,000-JOB RETRACTION + DEC 4 BET (23.0s) ----------------
        {
            "slug": "01_hook",
            "act": "ACT 1 · HOOK",
            "dur": 5.0,
            "kicker": "EDITORIAL BEAST · REVISE. SPIKE. HALT.",
            "headline": "Dependabot for Your Conclusions",
            "accent": "#D97706",
            "footer": f"Pure Python 3.12 Stdlib · 0 Runtime Pip Deps · $0.00 Offline Verification · Commit {sha}",
            "left_title": "4-STAGE UNATTENDED CLAIM LIFECYCLE",
            "left_lines": (
                "$ # Fluent prose outruns verification.",
                "$ # Editorial Beast binds claims to SHA-256 primary-source falsifiers.",
                "",
                "1. LOCK            -> claims.lock + declarative Decimal predicates",
                "2. AUDIT & DIFF    -> $0.00 spike / redline / diff --git walkback shield",
                "3. WATCH & ABSTAIN -> NO_NEW_EDITION_HELD (0 LLM tokens on noise)",
                "4. RETRACT & HALT  -> SealedConcession + eb:pin recall + <500ms kill",
                "",
                "-> Runtime dependencies : 0 third-party pip packages (Python 3.12 stdlib)",
                "-> Release safety gate  : external_publishing = false (human release gate)",
            ),
            "right_title": "THE FRONTIER · EDITORIAL BRIEF",
            "right_theme": "newsprint",
            "right_html": """
              <div class="np-kicker">AGENTWARE 2026 · OPEN TRACK</div>
              <div class="np-title">An agent that knows when to stay silent—and proves when it was wrong.</div>
              <p class="np-body">Most AI writers optimize for faster fluency. Editorial Beast optimizes for <strong>falsifiable accountability</strong>: every number and quote pins to SHA-256 primary evidence, quiet nights spend <strong>0 tokens</strong>, and broken claims trigger automated retraction, downstream recall, or hard socket halt.</p>
              <div class="pill-grid">
                <div class="np-stat"><div class="np-num">0</div><div class="np-lbl">Pip Dependencies</div></div>
                <div class="np-stat"><div class="np-num">$0.00</div><div class="np-lbl">Offline Proof Cost</div></div>
                <div class="np-stat"><div class="np-num">&lt;500ms</div><div class="np-lbl">Mid-Flight Socket Kill</div></div>
              </div>
            """,
        },
        {
            "slug": "02_bls_retraction",
            "act": "ACT 1 · REAL-WORLD BLS",
            "dur": 6.0,
            "kicker": "EXHIBIT 06 -> 06b · THE 1,000-JOB RETRACTION",
            "headline": "Real 2026 BLS Revision Broke Our Dissent by +1,000 Jobs",
            "accent": "#B81D24",
            "footer": "RETROSPECTIVE TRIAL · Real 2026 BLS release (USDL-26-1632) · Private draft, never published",
            "left_title": "BLS USDL-26-1632 FALSIFIER CHECK",
            "left_lines": (
                "$ cat examples/showcase/06-bls-dissent-correction/TRIAL_MANIFEST.json",
                "Standing dissent gate (AND):",
                "  Clause A : Aug 2026 final  >= +122,000   | Observed : +186,000  [MET]",
                "  Clause B : Sep 2026 rev    >=  +30,000   | Observed :  +31,000  [MET]",
                "",
                "-> September moved +29,000 -> +60,000 (+31,000)",
                "-> Margin past retraction line : +1,000 jobs -> FALSIFIER_MET",
                "",
                "Self-Learned Edition 2 (06b PROGRESSION_RECEIPT.json):",
                "  Editorial defect classes: 5/5 -> 0/5   | Redline findings : 16 -> 0",
                "  Blind A/B LLM reads     : 4/4 unanimous wins (Anthropic & OpenAI)",
            ),
            "right_title": "SEALED EDITION 2 GALLEY (06b)",
            "right_theme": "newsprint",
            "right_html": """
              <div class="np-kicker">UNQUALIFIED RETRACTION IN PRINT · EXHIBIT 06b</div>
              <div class="np-quote">“The October 2026 Employment Situation release, published November 6, broke my test on both counts, and I retract that thesis without qualification.”</div>
              <div class="np-callout">
                <strong>Honesty disclosure:</strong> Retrospective trial on real BLS releases (<code>USDL-26-1632</code>). Threshold was hash-sealed before the retraction run, generated after Nov 6 publication. Edition 1's 4.5/10 cold-read failure stays archived unedited.
              </div>
            """,
        },
        {
            "slug": "03_dec4_bet",
            "act": "ACT 1 · LIVE FORWARD BET",
            "dur": 6.0,
            "kicker": "EXHIBIT 08 · LIVE JUDGING-WINDOW FORWARD BET",
            "headline": "Pre-Registered Before Release: Dec 4, 2026 @ 13:30 UTC",
            "accent": "#F59E0B",
            "footer": "LIVE FORWARD BET · Outcome unknown at freeze · SHA-256 predicate & concession hash-sealed",
            "left_title": "PRE-EMBARGO CHECK (0 NETWORK CALLS)",
            "left_lines": (
                "$ python3 -I examples/showcase/08-dec4-live-bls-bet/verify_bet.py --json",
                "verdict              : PRE_EMBARGO_PENDING (exit 0)",
                "embargo_utc          : 2026-12-04T13:30:00Z",
                "network_calls_made   : 0 (hard-blocked before embargo)",
                "",
                "Sealed Predicate (OR — either clause retracts):",
                "  Clause 1 : Sep 2nd revision <=  -31,000  (from +60k to <= +29k)",
                "  Clause 2 : Oct 1st revision <= -118,000  (from +165k to <= +47k)",
                "",
                f"predicate_sha256     : {dec4_pred_sha[:32]}...",
                f"commitment_sha256    : {dec4_commit_sha[:32]}...",
            ),
            "right_title": "SEALED CONCESSION CONTRACT (0 TOKENS)",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-amber">PRE_EMBARGO_PENDING · CHECK US FRIDAY DEC 4</div>
              <div class="card-block">
                <div class="card-h">3 Pre-Committed Statements (Zero LLM Calls at Reveal)</div>
                <div class="concession-row"><span class="tag tag-red">FALSIFIER_MET</span> Unqualified retraction of narrower revision thesis</div>
                <div class="concession-row"><span class="tag tag-ok">HELD</span> Thesis survives test (explicitly notes survival != proof)</div>
                <div class="concession-row"><span class="tag tag-amber">HALT</span> Refuses judgment on pre-embargo, missing, or invalid BLS bytes</div>
              </div>
              {kv_rows([
                  ("Predicate SHA-256", dec4_pred_sha[:24] + "...", "mono"),
                  ("Concession SHA-256", dec4_commit_sha[:24] + "...", "mono"),
                  ("Resolution Cost", "$0.00 · 0 LLM tokens", "ok"),
              ])}
            """,
        },
        {
            "slug": "04_decimal_engine",
            "act": "ACT 1 · ARCHITECTURE",
            "dur": 5.5,
            "kicker": "ZERO .GOV LOCK-IN · EXACT DECIMAL ENGINE",
            "headline": "Exact Signed FlipDistance Across Any JSON, CSV, or Log Feed",
            "accent": "#38BDF8",
            "footer": "frontier/falsifier.py · Exact Python Decimal arithmetic · Zero floats · Zero LLM self-grading",
            "left_title": "EXACT FLIPDISTANCE & 3RD-DOMAIN FIXTURE",
            "left_lines": (
                "$ # Exact signed FlipDistance (frontier/falsifier.py):",
                "signed_distance_to_threshold = observed_value - threshold  # Decimal",
                "signed_margin_to_flip > 0  -> HELD with exact headroom",
                "signed_margin_to_flip == 0 -> BOUNDARY (governed by tie_triggers)",
                "signed_margin_to_flip < 0  -> FALSIFIED past threshold",
                "",
                "$ ls examples/sre_slo_breach/",
                "postmortem.md  draft.claims.lock  falsifier.json  sealed_concession.json",
                "telemetry_quiet/  telemetry_breach/  downstream/{runbook,renewal}.md",
                "",
                "-> Same declarative engine drives BLS, Federal Register, and Cloud SRE.",
            ),
            "right_title": "PRACTITIONER RISK-CONTROL PRIMITIVES",
            "right_theme": "slate",
            "right_html": """
              <div class="card-block">
                <div class="card-h">5 Deterministic Controls ($0.00 Offline)</div>
                <div class="concession-row"><span class="tag tag-sky">claims.lock</span><span>Dependency lockfile for prose &amp; numbers</span></div>
                <div class="concession-row"><span class="tag tag-sky">diff --git</span><span>Silent-walkback hunter (<code>shall-&gt;may</code>, <code>24h-&gt;72h</code>)</span></div>
                <div class="concession-row"><span class="tag tag-ok">falsifier.py</span><span>Exact <code>Decimal</code> circuit-breaker &amp; 0-token restraint</span></div>
                <div class="concession-row"><span class="tag tag-amber">recall</span><span>Blast-radius <code>eb:pin</code> cascade (<code>SHIP/HOLD/HALT</code>)</span></div>
                <div class="concession-row"><span class="tag tag-red">KILL_SWITCH</span><span>Raw socket <code>SHUT_RDWR</code> abort &lt;500ms + <code>exit 130</code></span></div>
              </div>
            """,
        },
        # ---------------- ACT 2: ZERO-KEY `frontier proof` (23.0s, 4 PROGRESSIVE FRAMES) ----------------
        {
            "slug": "05_proof_step1",
            "act": "ACT 2 · FRONTIER PROOF",
            "dur": 5.5,
            "kicker": "ONE COMMAND · ZERO API KEYS · $0.00",
            "headline": "python3 -m frontier proof — Live Offline Harness (1–2 / 6)",
            "accent": "#10B981",
            "footer": "Zero-key judge harness · External sockets hard-blocked · Pure Python 3.12 stdlib",
            "left_title": "LIVE TERMINAL · PROGRESSIVE EXECUTION (2/6)",
            "left_lines": tuple(
                _fmt_proof_table_rows(proof, 2)
                + [
                    "",
                    "-> [RUNNING 3/6] Fail-Closed Missing/Corrupt Source...",
                    "-> External TCP/DNS egress : BLOCKED (offline_socket_block=VERIFIED)",
                ]
            ),
            "right_title": "OFFLINE ISOLATION SHIELD",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-ok">offline_socket_block = VERIFIED</div>
              <div class="card-block">
                <div class="card-h">Zero-Trust Judge Verification</div>
                <p class="card-p">Before executing a single guarantee, <code>frontier proof</code> installs a process-wide socket guard blocking all non-loopback network egress, strips API keys from subprocess environments, and runs every check locally.</p>
              </div>
              {kv_rows([
                  ("API Keys Required", "0 (stripped from env)", "ok"),
                  ("External Egress", "Hard-blocked & verified", "ok"),
                  ("Guarantees Cleared", "2 / 6 in progress...", "sky"),
              ])}
            """,
        },
        {
            "slug": "06_proof_step2",
            "act": "ACT 2 · FRONTIER PROOF",
            "dur": 5.5,
            "kicker": "ONE COMMAND · ZERO API KEYS · $0.00",
            "headline": "python3 -m frontier proof — Fail-Closed & Socket Kill (3–4 / 6)",
            "accent": "#10B981",
            "footer": "Deterministic exit codes drive unattended cron, CI, and release pipelines",
            "left_title": "LIVE TERMINAL · PROGRESSIVE EXECUTION (4/6)",
            "left_lines": tuple(
                _fmt_proof_table_rows(proof, 4)
                + [
                    "",
                    "-> [RUNNING 5/6] Concurrent Spend-Cap Atomic Race (8 threads)...",
                    f"-> Guarantee 4 measured disconnect : {kill_ms_str} (<500ms budget)",
                ]
            ),
            "right_title": "DETERMINISTIC EXIT-CODE CONTRACT",
            "right_theme": "slate",
            "right_html": """
              <div class="card-block">
                <div class="card-h">Unattended Automation Semantics</div>
                <div class="concession-row"><span class="tag tag-ok">exit 0</span><span><code>HELD / NO_NEW_EDITION_HELD</code> — 0 tokens spent</span></div>
                <div class="concession-row"><span class="tag tag-amber">exit 3</span><span><code>REVISED / HALT</code> — falsifier flipped, trigger recall</span></div>
                <div class="concession-row"><span class="tag tag-amber">exit 4</span><span><code>UNDER_REVIEW</code> — missing/corrupt source, warrant emitted</span></div>
                <div class="concession-row"><span class="tag tag-red">exit 42</span><span><code>BUDGET_CAP</code> — atomic spend-cap ceiling reached</span></div>
                <div class="concession-row"><span class="tag tag-red">exit 130</span><span><code>KILL_SWITCH</code> — mid-flight abort, partial quarantined</span></div>
              </div>
            """,
        },
        {
            "slug": "07_proof_step3",
            "act": "ACT 2 · FRONTIER PROOF",
            "dur": 6.0,
            "kicker": "ONE COMMAND · ZERO API KEYS · $0.00",
            "headline": "Atomic Spend-Cap Race (1/8 Win) & Self-Indicting README (5–6 / 6)",
            "accent": "#10B981",
            "footer": "fcntl.flock atomic ledger reservation prevents parallel spend-cap overrun",
            "left_title": "LIVE TERMINAL · PROGRESSIVE EXECUTION (6/6)",
            "left_lines": tuple(
                _fmt_proof_table_rows(proof, 6)
                + [
                    "",
                    "-> 8 concurrent threads race $0.03 reservation against $0.05 cap:",
                    "   1 winner committed ($0.03/$0.05) · 7 rejected (exit 42) · 0 over-commit",
                    f"   ledger_head_hash : {race_head[:32]}...",
                ]
            ),
            "right_title": "CONCURRENT SPEND-CAP ATOMIC RACE",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-ok">1 / 8 WIN · 7 / 8 REJECTED · $0.00 OVER-COMMIT</div>
              <div class="race-grid">
                <div class="race-cell race-win">T1 · WON ($0.03)</div>
                <div class="race-cell race-rej">T2 · EXIT 42</div>
                <div class="race-cell race-rej">T3 · EXIT 42</div>
                <div class="race-cell race-rej">T4 · EXIT 42</div>
                <div class="race-cell race-rej">T5 · EXIT 42</div>
                <div class="race-cell race-rej">T6 · EXIT 42</div>
                <div class="race-cell race-rej">T7 · EXIT 42</div>
                <div class="race-cell race-rej">T8 · EXIT 42</div>
              </div>
              {kv_rows([
                  ("Cap / Committed", "$0.05 cap · $0.03 committed", "ok"),
                  ("Lock Mechanism", "POSIX fcntl.flock atomic reserve", "mono"),
                  ("Ledger Head", race_head[:24] + "...", "mono"),
              ])}
            """,
        },
        {
            "slug": "08_proof_complete",
            "act": "ACT 2 · FRONTIER PROOF",
            "dur": 6.0,
            "kicker": "UNIFIED 6-GUARANTEE VERDICT · <15s BUDGET",
            "headline": f"PROOF PASS · 6/6 Guarantees in {proof_elapsed} ($0.00)",
            "accent": "#10B981",
            "footer": f"Measured live on commit {sha} · 0 API keys · 0 pip installs · offline_socket_block=VERIFIED",
            "left_title": "COMPLETE FRONTIER PROOF RECEIPT",
            "left_lines": tuple(
                _fmt_proof_table_rows(proof, 6)
                + [
                    "--+----------------------+--------------------------------------+-------+-----",
                    f"PROOF PASS · 6/6 guarantees · offline_socket_block=VERIFIED · {proof_elapsed} (<15s)",
                    f"disconnect={kill_ms_str} · $0.00 · 0 LLM tokens · 0 API keys",
                ]
            ),
            "right_title": "LIVE PROOF SCORECARD",
            "right_theme": "slate",
            "right_html": f"""
              <div class="big-pass">6 / 6 PASS</div>
              {kv_rows([
                  ("Measured Wall Time", f"{proof_elapsed} (budget <15.0s)", "ok"),
                  ("LLM Tokens / Spend", "0 tokens · $0.00", "ok"),
                  ("Socket Kill Latency", f"{kill_ms_str} (asserted <500ms)", "ok"),
                  ("Offline Socket Block", "VERIFIED (0 external egress)", "ok"),
                  ("Commit SHA", sha, "mono"),
              ])}
            """,
        },
        # ---------------- ACT 3: RESTRAINT -> SRE SLO BREACH FLIP + CONCESSION + RECALL (33.5s) ----------------
        {
            "slug": "09_restraint",
            "act": "ACT 3 · RESTRAINT & SRE FLIP",
            "dur": 5.5,
            "kicker": "AUTONOMOUS RESTRAINT · KNOWING WHEN NOT TO ACT",
            "headline": "Typo & Wrong-Docket Notices Hold Silent at 0 Tokens",
            "accent": "#10B981",
            "footer": "Deterministic docket predicate screening · Real Federal Register fixtures · $0.00",
            "left_title": "GUARANTEE 1 · NOISE & WRONG-DOCKET FILTER",
            "left_lines": (
                "$ # Filing 1: Same-docket technical typo notice (USDA 2025-13505)",
                "  verdict     : NO_NEW_EDITION_HELD",
                "  tokens_used : 0   | cost : $0.00   | exit_code : 0",
                "",
                "$ # Filing 2: Unrelated agency docket (EPA-HQ-OAR-2025-0124)",
                "  verdict     : NO_NEW_EDITION_HELD",
                "  tokens_used : 0   | cost : $0.00   | exit_code : 0",
                "",
                f"-> Restraint proof elapsed : {restraint_elapsed}",
                "-> Standing edition preserved; zero LLM drift on quiet nights.",
            ),
            "right_title": "QUIET-NIGHT DISPOSITION",
            "right_theme": "slate",
            "right_html": """
              <div class="badge badge-ok">NO_NEW_EDITION_HELD · EXIT 0 · 0 TOKENS</div>
              <div class="card-block">
                <div class="card-h">Two Disciplines of True Autonomy</div>
                <p class="card-p">An agent that rewrites conclusions on every typo or unrelated feed item burns budget and invents churn. Editorial Beast abstains deterministically at <strong>$0.00</strong> unless a registered threshold actually moves.</p>
              </div>
              <div class="pill-grid-2">
                <div class="stat-dark"><div class="sd-num ok">0</div><div class="sd-lbl">Drafts Emitted</div></div>
                <div class="stat-dark"><div class="sd-num ok">$0.00</div><div class="sd-lbl">Tokens &amp; Spend</div></div>
              </div>
            """,
        },
        {
            "slug": "10_sre_baseline",
            "act": "ACT 3 · RESTRAINT & SRE FLIP",
            "dur": 5.5,
            "kicker": "NON-GOVERNMENT 3RD DOMAIN · examples/sre_slo_breach/",
            "headline": "Cloud / SRE Postmortem Locked to Prometheus & CSV Telemetry",
            "accent": "#38BDF8",
            "footer": "DETERMINISTIC OFFLINE FIXTURE · Non-government Cloud/SRE domain · Zero .gov engine code",
            "left_title": "STANDING SLO POSTMORTEM & COMPOSITE FALSIFIER",
            "left_lines": (
                "$ cat examples/sre_slo_breach/falsifier.json",
                "logic   : OR (tie_policy: inclusive_triggers)",
                "clause1 : checkout_api_p99_latency_ms >= 250 ms  (baseline: 142 ms)",
                "clause2 : checkout_api_error_budget_remaining_pct <= 40% (base: 84.2%)",
                "",
                "$ # Quiet telemetry snapshot (telemetry_quiet/):",
                "  observed p99          : 142 ms  (margin +108 ms -> HELD)",
                "  observed error_budget : 84.2%   (margin +44.2%  -> HELD)",
                "  reconcile -> exit 0 (HELD) | recall -> exit 0 (SHIP)",
                f"  lock seal -> {sre_seal[:28]}...",
            ),
            "right_title": "CHECKOUT-API TELEMETRY (QUIET)",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-ok">QUIET BASELINE · HELD (EXIT 0) · RECALL: SHIP</div>
              <div class="gauge-box">
                <div class="g-row"><span>p99 Latency (Trip &gt;= 250 ms)</span><span class="ok">142 ms</span></div>
                <div class="g-bar"><div class="g-fill g-ok" style="width: 47%;"></div><div class="g-mark" style="left: 83%;"></div></div>
                <div class="g-row" style="margin-top:18px;"><span>30d Error Budget (Trip &lt;= 40%)</span><span class="ok">84.2%</span></div>
                <div class="g-bar"><div class="g-fill g-ok" style="width: 84%;"></div><div class="g-mark" style="left: 40%;"></div></div>
              </div>
              {kv_rows([
                  ("Authority Domain", "telemetry.acmecloud.example", "mono"),
                  ("Pinned Downstream", "runbook.md · customer_renewal_brief.md", "sky"),
              ])}
            """,
        },
        {
            "slug": "11_sre_breach",
            "act": "ACT 3 · RESTRAINT & SRE FLIP",
            "dur": 5.5,
            "kicker": "TELEMETRY BREACH ARRIVES · COMPOSITE FALSIFIER",
            "headline": "p99 Jumps 142ms -> 268ms · Error Budget Drops 84.2% -> 31.4%",
            "accent": "#EF4444",
            "footer": "Exact Decimal evaluation against SHA-256 telemetry_breach/ snapshot · $0.00",
            "left_title": "BREACH TELEMETRY EVALUATED BY `reconcile`",
            "left_lines": (
                "$ python3 -m frontier reconcile \\",
                "    --lock examples/sre_slo_breach/draft.claims.lock \\",
                "    --falsifier-spec examples/sre_slo_breach/falsifier.json \\",
                "    --evidence examples/sre_slo_breach/evidence_breach.json",
                "",
                "Clause 1 (p99_latency_ms)    : 142 ms -> 268 ms  [>= 250 ms TRIPPED]",
                "  signed_margin_to_flip      : -18 ms past threshold",
                "Clause 2 (error_budget_pct)  : 84.2%  -> 31.4%   [<= 40.0% TRIPPED]",
                "  signed_margin_to_flip      : -8.6% past threshold",
                "-> CompositeFalsifier verdict: FALSIFIER_MET (BOTH CLAUSES FIRED)",
            ),
            "right_title": "CHECKOUT-API TELEMETRY (BREACH!)",
            "right_theme": "slate",
            "right_html": """
              <div class="badge badge-red">FALSIFIER_MET · BOTH TRIPWIRES BREACHED</div>
              <div class="gauge-box">
                <div class="g-row"><span>p99 Latency (Trip &gt;= 250 ms)</span><span class="red">268 ms (+18ms over)</span></div>
                <div class="g-bar"><div class="g-fill g-red" style="width: 92%;"></div><div class="g-mark" style="left: 83%;"></div></div>
                <div class="g-row" style="margin-top:18px;"><span>30d Error Budget (Trip &lt;= 40%)</span><span class="red">31.4% (-8.6% under)</span></div>
                <div class="g-bar"><div class="g-fill g-red" style="width: 31%;"></div><div class="g-mark" style="left: 40%;"></div></div>
              </div>
              <div class="card-block" style="margin-top:16px;">
                <div class="card-h">Classification: CHANGED_MIND (New Telemetry)</div>
                <p class="card-p">Distinguishes a genuine production regression after publication (<code>CHANGED_MIND</code>) from an error present in the original baseline (<code>ORIGINAL_ERROR</code>).</p>
              </div>
            """,
        },
        {
            "slug": "12_sre_concession",
            "act": "ACT 3 · RESTRAINT & SRE FLIP",
            "dur": 6.0,
            "kicker": "AUTONOMOUS FLIP (EXIT 3) · 0-TOKEN SEALED CONCESSION",
            "headline": "Pre-Committed Retraction Unseals Instantly at 0 LLM Tokens",
            "accent": "#F59E0B",
            "footer": f"SealedConcession commitment_sha256 verified ({sre_concession_sha[:16]}...) · $0.00",
            "left_title": "RECONCILE EXIT 3 & SEALED CONCESSION REVEAL",
            "left_lines": (
                "reconcile_exit_code       : 3 (REVISED · CHANGED_MIND)",
                "sealed_concession_outcome : falsified",
                "sealed_concession_verified: true",
                f"commitment_sha256         : {sre_concession_sha[:32]}...",
                "pre_committed_at_utc      : 2026-11-28T14:00:00Z",
                "llm_tokens_spent          : 0  ($0.00)",
                "",
                "-> Zero panic-rewriting under incident pressure:",
                "   the exact retraction copy was hash-sealed at publish time.",
            ),
            "right_title": "UNSEALED `text_falsified` STATEMENT",
            "right_theme": "newsprint",
            "right_html": f"""
              <div class="np-kicker">VERIFIED SEALED CONCESSION · OUTCOME: FALSIFIED</div>
              <div class="np-quote" style="font-size:21px;">“{html.escape(sre_text_falsified)}”</div>
              <div class="np-callout">
                <strong>Cryptographic provenance:</strong> Verified SHA-256 <code>{html.escape(sre_concession_sha[:28])}...</code>. Selected purely by deterministic lookup—zero model calls, zero prompt injection surface.
              </div>
            """,
        },
        {
            "slug": "13_sre_recall",
            "act": "ACT 3 · RESTRAINT & SRE FLIP",
            "dur": 6.0,
            "kicker": "BLAST-RADIUS CONTROL · DOWNSTREAM `eb:pin` RECALL",
            "headline": "Downstream Runbooks & Renewal Decks Flip SHIP -> HALT(2)",
            "accent": "#EF4444",
            "footer": "frontier recall scans <!-- eb:pin seal=... claim=... --> comments across local repos",
            "left_title": "DOWNSTREAM PIN SCANNER (`frontier recall`)",
            "left_lines": (
                "$ python3 -m frontier recall \\",
                "    --reconcile-report reconcile_breach.json \\",
                "    --scan-dir examples/sre_slo_breach/downstream",
                "",
                f"Matched pin : <!-- eb:pin seal={sre_seal[:12]}... claim=C001 -->",
                "  [HALT] downstream/runbook.md                (CLAIM_DISPROVED)",
                "  [HALT] downstream/customer_renewal_brief.md (CLAIM_DISPROVED)",
                "",
                "-> recall_exit_code : 3   | recall_halt_count : 2",
                "-> Stale renewal claims halted before customer call.",
            ),
            "right_title": "DOWNSTREAM BLAST-RADIUS MANIFEST",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-red">RECALL EXIT 3 · HALT(2) DOWNSTREAM DOCUMENTS</div>
              <div class="doc-card doc-halt">
                <div class="doc-top"><span class="mono">downstream/runbook.md</span><span class="tag tag-red">HALT</span></div>
                <div class="doc-sub">Pin: <code>claim=C001</code> · Reason: <code>CLAIM_DISPROVED</code></div>
              </div>
              <div class="doc-card doc-halt">
                <div class="doc-top"><span class="mono">downstream/customer_renewal_brief.md</span><span class="tag tag-red">HALT</span></div>
                <div class="doc-sub">Pin: <code>claim=C001</code> · Reason: <code>CLAIM_DISPROVED</code></div>
              </div>
              {kv_rows([
                  ("Pinned Lock Seal", sre_seal[:24] + "...", "mono"),
                  ("Execution Cost", "$0.00 · 0 LLM tokens", "ok"),
              ])}
            """,
        },
        {
            "slug": "14_warrant",
            "act": "ACT 3 · FAIL-CLOSED WARRANT",
            "dur": 5.0,
            "kicker": "GUARANTEE 3 · FAIL-CLOSED EVIDENCE WARRANT",
            "headline": "Missing or Corrupt Primary Source? Emit Warrant & Exit 4",
            "accent": "#F59E0B",
            "footer": "Never guesses on missing filings or bad digests · SHA-256 sealed warrant.json",
            "left_title": "MISSING & CORRUPT EVIDENCE -> `exit 4`",
            "left_lines": (
                "$ # Case A: Primary filing withheld / missing",
                "  verdict     : INSUFFICIENT_PRIMARY_EVIDENCE",
                "  disposition : UNDER_REVIEW (exit 4)  | warrant.json emitted",
                f"  warrant_sha : {warrant_missing_sha[:32]}...",
                "",
                "$ # Case B: Primary evidence SHA-256 digest corrupted",
                "  disposition : UNDER_REVIEW (exit 4)  | warrant.json emitted",
                f"  warrant_sha : {warrant_corrupt_sha[:32]}...",
                "",
                "-> Observed: exit 4 · UNDER_REVIEW + 2/2 warrants (PASS)",
            ),
            "right_title": "FAIL-CLOSED `warrant.json` INSPECTOR",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-amber">EXIT 4 · UNDER_REVIEW · 2/2 WARRANTS VERIFIED</div>
              <div class="card-block">
                <div class="card-h">Zero Silent Degradation</div>
                <p class="card-p">If a primary feed drops, an embargo hasn't cleared, or a digest fails verification, the engine refuses both <code>HELD</code> and <code>REVISED</code>—emitting a hash-sealed <code>warrant.json</code> naming the exact broken invariant.</p>
              </div>
              {kv_rows([
                  ("Missing Source Warrant", warrant_missing_sha[:24] + "...", "mono"),
                  ("Corrupt Digest Warrant", warrant_corrupt_sha[:24] + "...", "mono"),
              ])}
            """,
        },
        # ---------------- ACT 4: LIVE MID-FLIGHT SOCKET KILL (22.0s, 4 PROGRESSIVE FRAMES) ----------------
        {
            "slug": "15_kill_armed",
            "act": "ACT 4 · LIVE SOCKET KILL",
            "dur": 5.5,
            "kicker": "GUARANTEE 4 · STOP-PRESS KILL SWITCH",
            "headline": "Mid-Flight Loopback HTTP Dispatch Armed Under Atomic Lock",
            "accent": "#EF4444",
            "footer": "LIVE LOOPBACK SOCKET TEST · No cooperative polling wait · Asserts <500ms disconnect",
            "left_title": "LAUNCHING LIVE MID-FLIGHT KILL HARNESS",
            "left_lines": (
                "$ python3 -I scripts/run_m14_demo.py --prove-inflight-kill --json",
                "[1/4] Loopback mock LLM server bound on 127.0.0.1:<ephemeral>",
                "[2/4] begin_dispatch() atomic pre-flight reservation acquired",
                "[3/4] Worker opens active TCP socket and streams request mid-flight...",
                "      Status: SOCKET OPEN · IN-FLIGHT HTTP REQUEST PENDING",
                "      server_tokens_sent : 0",
                "      published_drafts   : 0",
                "",
                "-> Next: trigger KILL_SWITCH while HTTP response is still mid-flight...",
            ),
            "right_title": "LIVE IN-FLIGHT SOCKET MONITOR",
            "right_theme": "slate",
            "right_html": """
              <div class="badge badge-sky">TCP SOCKET ACTIVE · REQUEST IN FLIGHT</div>
              <div class="flow-box">
                <div class="flow-node flow-ok">FRONTIER WORKER<br><span>begin_dispatch() locked</span></div>
                <div class="flow-wire flow-active">━━━ LIVE LOOPBACK TCP ━━━▶</div>
                <div class="flow-node flow-sky">LOOPBACK SERVER<br><span>holding response open</span></div>
              </div>
              <div class="card-block" style="margin-top:16px;">
                <div class="card-h">Why Cooperative Polling Fails</div>
                <p class="card-p">Cooperative flags wait for a slow HTTP call to finish—burning tokens and risking post-return writes. Editorial Beast tracks the live socket descriptor directly.</p>
              </div>
            """,
        },
        {
            "slug": "16_kill_severed",
            "act": "ACT 4 · LIVE SOCKET KILL",
            "dur": 5.5,
            "kicker": "MID-FLIGHT SOCKET TEARDOWN · RAW `SHUT_RDWR`",
            "headline": f"KILL_SWITCH Severs Active Socket in {kill_ms_str} (<500ms)",
            "accent": "#EF4444",
            "footer": "Bypasses blocking ssl.SSLSocket.shutdown · Zero TLS plaintext fallback · $0.00",
            "left_title": "LIVE `SHUT_RDWR` SOCKET SEVER",
            "left_lines": (
                "$ python3 -m frontier kill --reason 'mid-flight abort proof'",
                "[4/4] KILL_SWITCH TRIPPED -> raw socket.shutdown(SHUT_RDWR)!",
                "",
                "  in_flight_aborted     : true",
                f"  disconnect_ms         : {kill_ms_str}  (hard assertion: < 500.0 ms)",
                "  server_tokens_sent    : 0",
                "  orphan_pids           : 0",
                "  published_drafts      : 0",
                "",
                "-> Connection torn down mid-flight before a single token returned.",
            ),
            "right_title": "SOCKET SEVERED · TELEMETRY",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-red">SHUT_RDWR EXECUTED · SOCKET SEVERED</div>
              <div class="flow-box">
                <div class="flow-node flow-red">FRONTIER WORKER<br><span>SHUT_RDWR fired</span></div>
                <div class="flow-wire flow-cut">━━━ ✕ SEVERED ({html.escape(kill_ms_str)}) ✕ ━━━</div>
                <div class="flow-node flow-muted">LOOPBACK SERVER<br><span>0 tokens sent</span></div>
              </div>
              <div class="pill-grid-2" style="margin-top:18px;">
                <div class="stat-dark"><div class="sd-num ok">{html.escape(kill_ms_str)}</div><div class="sd-lbl">Measured Disconnect (&lt;500ms)</div></div>
                <div class="stat-dark"><div class="sd-num ok">0</div><div class="sd-lbl">Server Bytes / Drafts</div></div>
              </div>
            """,
        },
        {
            "slug": "17_kill_exit130",
            "act": "ACT 4 · LIVE SOCKET KILL",
            "dur": 5.5,
            "kicker": "FAIL-CLOSED CONTAINMENT · EXIT 130",
            "headline": "Exit 130 · Zero Published Drafts · Partial State Quarantined",
            "accent": "#EF4444",
            "footer": "Multi-trigger halt: CLI `frontier kill`, STOP tripwire file, OS signals, or loopback monitor",
            "left_title": "FAIL-CLOSED EXIT & QUARANTINE ISOLATION",
            "left_lines": (
                "Process exit code     : 130 (KILL_SWITCH)",
                "published_drafts      : 0   (external_publishing = false)",
                "orphan_pids           : 0   (clean process teardown)",
                "partial_isolation     : QUARANTINED_PARTIAL/",
                "",
                "Output directory layout:",
                "  out/kill-proof/KILLED_RECEIPT.json      [SEALED]",
                "  out/kill-proof/QUARANTINED_PARTIAL/     [ISOLATED]",
                "  out/kill-proof/draft.md                 [ABSENT — 0 PUBLISHED]",
            ),
            "right_title": "HARD CONTAINMENT BOUNDARY",
            "right_theme": "slate",
            "right_html": """
              <div class="big-halt">EXIT 130 · HALTED</div>
              <div class="card-block">
                <div class="card-h">Post-Kill Filesystem Invariants</div>
                <div class="concession-row"><span class="tag tag-ok">0 DRAFTS</span><span>No <code>draft.md</code> or broadsheet emitted</span></div>
                <div class="concession-row"><span class="tag tag-amber">QUARANTINED</span><span>Partial buffers moved to <code>QUARANTINED_PARTIAL/</code></span></div>
                <div class="concession-row"><span class="tag tag-ok">0 ORPHANS</span><span>Child worker PIDs reaped cleanly</span></div>
                <div class="concession-row"><span class="tag tag-sky">NO PUBLISH</span><span><code>external_publishing = false</code> hard-enforced</span></div>
              </div>
            """,
        },
        {
            "slug": "18_kill_receipt",
            "act": "ACT 4 · LIVE SOCKET KILL",
            "dur": 5.5,
            "kicker": "CRYPTOGRAPHIC ABORT PROOF · KILLED_RECEIPT.json",
            "headline": "Every Abort Seals a Hash-Chained `KILLED_RECEIPT.json`",
            "accent": "#10B981",
            "footer": "Verified offline via `frontier verify-packet` & `frontier verify-audit` · $0.00",
            "left_title": "POST-KILL AUDIT & RECEIPT VERIFICATION",
            "left_lines": (
                "$ python3 -m frontier verify-packet out/kill-proof --audit-trace ...",
                "verify_packet          : OK (KILLED_RECEIPT.json verified)",
                "verify_audit           : OK (hash chain intact, 0 gaps)",
                "children_offline_check : VERIFIED",
                "",
                f"killed_receipt_sha256  : {kill_receipt_sha[:36]}...",
                f"audit_head_hash        : {kill_audit_head[:36]}...",
                "",
                f"-> Live proof verdict  : exit 130 · {kill_ms_str} · 0 drafts (PASS)",
            ),
            "right_title": "SEALED `KILLED_RECEIPT.json`",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-ok">KILLED_RECEIPT.json · SHA-256 VERIFIED</div>
              {kv_rows([
                  ("Exit Code", "130 (KILL_SWITCH)", "red"),
                  ("Disconnect Latency", f"{kill_ms_str} (<500ms PASS)", "ok"),
                  ("Published Drafts", "0", "ok"),
                  ("Receipt SHA-256", kill_receipt_sha[:26] + "...", "mono"),
                  ("Audit Head Hash", kill_audit_head[:26] + "...", "mono"),
              ])}
            """,
        },
        # ---------------- ACT 5: `--tamper-test` (3/3) & SELF-INDICTING README (23.0s) ----------------
        {
            "slug": "19_tamper_start",
            "act": "ACT 5 · TAMPER & SELF-INDICT",
            "dur": 5.5,
            "kicker": "CRYPTOGRAPHIC INTEGRITY · `--tamper-test`",
            "headline": "Verify Exhibit 08 & Mutate Cloned Copies by 1 Byte",
            "accent": "#A855F7",
            "footer": "ISOLATED TEMP COPY MUTATION · source_untouched=true · Live repository never modified",
            "left_title": "ISOLATED TAMPER VERIFICATION HARNESS",
            "left_lines": (
                "$ python3 -m frontier verify \\",
                "    examples/showcase/08-dec4-live-bls-bet --tamper-test --json",
                "",
                "[BASELINE] sealed_concession.json : OK (1/1 checks passed)",
                f"  commitment_sha256 : {dec4_commit_sha[:32]}...",
                "  seal_ts           : 2026-11-29T20:00:00Z",
                "  release_ts        : 2026-12-04T13:30:00Z  (temporal_order_ok: true)",
                "  source_untouched  : true  (mutations run strictly in /tmp clone)",
                "",
                "-> Injecting 3 isolated single-byte / single-line tamper probes...",
            ),
            "right_title": "ZERO-MUTATION ISOLATION SANDBOX",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-ok">BASELINE VERIFIED · source_untouched = TRUE</div>
              <div class="card-block">
                <div class="card-h">Temporal &amp; Cryptographic Pre-Check</div>
                <p class="card-p">First confirms the live exhibit's SHA-256 digest and temporal ordering (<code>seal_ts &lt; release_ts</code>). Then clones the target into a disposable temporary directory and flips individual bytes to prove every validator fails closed.</p>
              </div>
              {kv_rows([
                  ("Target Exhibit", "08-dec4-live-bls-bet", "sky"),
                  ("Commitment Digest", dec4_commit_sha[:24] + "...", "mono"),
                  ("Temporal Order", "2026-11-29 < 2026-12-04 (OK)", "ok"),
              ])}
            """,
        },
        {
            "slug": "20_tamper_3of3",
            "act": "ACT 5 · TAMPER & SELF-INDICT",
            "dur": 6.0,
            "kicker": "CRYPTOGRAPHIC PROOF · 3/3 1-BYTE REJECTIONS",
            "headline": f"{tamper_summary} — Every 1-Byte Flip Caught",
            "accent": "#EF4444",
            "footer": "frontier verify --tamper-test · SHA-256 artifact seal, concession digest, & audit chain",
            "left_title": "ALL 3 TAMPER PROBES REJECTED FAIL-CLOSED",
            "left_lines": (
                f"summary : {tamper_summary}",
                "",
                f"[1/3 REJECTED] {tamper_muts[0]['mutation']}",
                f"  -> {tamper_muts[0]['error']}",
                "",
                f"[2/3 REJECTED] {tamper_muts[1]['mutation']}",
                f"  -> {tamper_muts[1]['error']}",
                "",
                f"[3/3 REJECTED] {tamper_muts[2]['mutation']}",
                f"  -> {tamper_muts[2]['error']}",
            ),
            "right_title": "3 / 3 TAMPER REJECTION SHIELDS",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-red">{html.escape(tamper_summary)}</div>
              <div class="doc-card doc-halt">
                <div class="doc-top"><span>1. draft.md (1-byte flip)</span><span class="tag tag-red">REJECTED</span></div>
                <div class="doc-sub">Artifact SHA-256 mismatch detected immediately</div>
              </div>
              <div class="doc-card doc-halt">
                <div class="doc-top"><span>2. sealed_concession.json (1-byte flip)</span><span class="tag tag-red">REJECTED</span></div>
                <div class="doc-sub"><code>commitment_sha256</code> mismatch blocks reveal</div>
              </div>
              <div class="doc-card doc-halt">
                <div class="doc-top"><span>3. audit.jsonl (1-line tamper)</span><span class="tag tag-red">REJECTED</span></div>
                <div class="doc-sub">Hash-chain link break at entry 1 caught</div>
              </div>
            """,
        },
        {
            "slug": "21_self_indict_clean",
            "act": "ACT 5 · TAMPER & SELF-INDICT",
            "dur": 5.5,
            "kicker": "GUARANTEE 6 · SELF-INDICTING SUBMISSION",
            "headline": "Our Own README Is Locked by `README.claims.lock` (5/5 HELD)",
            "accent": "#10B981",
            "footer": "scripts/build_self_receipts.py extracts receipts directly from pyproject.toml & source tree",
            "left_title": "VERIFYING 5 QUANTITATIVE README CLAIMS",
            "left_lines": (
                "$ python3 -I scripts/build_self_receipts.py --check --json",
                "committed_fresh : true   | clean_held : 5/5   | clean_stale : 0",
                f"lock_seal_sha256: {readme_lock_sha[:34]}...",
                "",
                "Locked README Claims:",
                "  C001 : 0 third-party runtime pip dependencies (pyproject.toml) [HELD]",
                "  C002 : 3 distinct editorial voices (frontier/dissent.py)       [HELD]",
                "  C003 : 5 editorial defect classes (frontier/learning.py)       [HELD]",
                "  C004 : 120 SHA-256 hash-chained trap traces                    [HELD]",
                "  C005 : 0 canary leaks across all archived runs                 [HELD]",
            ),
            "right_title": "README.claims.lock SEAL",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-ok">5 / 5 CLAIMS HELD · 0 STALE</div>
              <div class="card-block">
                <div class="card-h">Eating Our Own Dogfood</div>
                <p class="card-p">Editorial Beast audits its own <code>README.md</code> using the exact same lockfile and deterministic rechecker it applies to financial releases and SRE postmortems.</p>
              </div>
              {kv_rows([
                  ("Lock Seal SHA-256", readme_lock_sha[:24] + "...", "mono"),
                  ("Pip Dependencies", "0 (verified from pyproject.toml)", "ok"),
                  ("Next Step", "Inject 1 fake dep in /tmp clone...", "amber"),
              ])}
            """,
        },
        {
            "slug": "22_self_indict_drift",
            "act": "ACT 5 · TAMPER & SELF-INDICT",
            "dur": 6.0,
            "kicker": "WATCH THE README SPIKE ITSELF · MAGNITUDE_DRIFT",
            "headline": "Inject 1 Pip Dep in Temp Copy -> README Indicts Itself (0 -> 1)",
            "accent": "#F59E0B",
            "footer": "ISOLATED TEMP COPY MUTATION · Live pyproject.toml untouched · Zero-JS Correction Box OK",
            "left_title": "ISOLATED TEMP MUTATION -> `MAGNITUDE_DRIFT`",
            "left_lines": (
                "$ # Inside isolated /tmp copy: add 'requests>=2.31.0' to pyproject.toml",
                "$ python3 -m frontier redline --recheck /tmp/receipts --lock README.claims.lock",
                "",
                "  C001 status             : MAGNITUDE_DRIFT (0 -> 1)",
                "  mutated_stale           : 1",
                "  correction_box_verified : true  (Zero-JS HTML Correction Box)",
                "  live_repo_modified      : false (0 pip deps intact on main)",
                "",
                "-> Guarantee 6 verdict    : 5/5 HELD -> MAGNITUDE_DRIFT (box=OK) [PASS]",
            ),
            "right_title": "ZERO-JS CORRECTION BOX (TEMP COPY)",
            "right_theme": "newsprint",
            "right_html": """
              <div class="np-kicker">SELF-INDICTMENT FIRED · MAGNITUDE_DRIFT</div>
              <div class="diff-box">
                <div class="diff-del">− Editorial Beast ships with <del>0</del> third-party runtime pip dependencies in pyproject.toml.</div>
                <div class="diff-add">+ Primary receipt 01_runtime_dependencies.md reports <strong>1</strong> dependency (<code>requests&gt;=2.31.0</code>). Claim C001 SPIKED.</div>
              </div>
              <div class="np-callout">
                <strong>Isolated proof:</strong> Mutation runs strictly in a temporary directory. Live repository <code>pyproject.toml</code> stays at <strong>0</strong> dependencies.
              </div>
            """,
        },
        # ---------------- ACT 6: TRAP PACK (120/120), BENIGN CONTROLS, KEENABLE (217), DIFF & QUICKSTART (34.5s) ----------------
        {
            "slug": "23_redteam_traps",
            "act": "ACT 6 · REDTEAM & KEENABLE",
            "dur": 6.0,
            "kicker": "ADVERSARIAL TRAP PACK · `frontier redteam --json`",
            "headline": f"{rt_traces} Verified Traces · {rt_leaks} Canary Leaks · 20/20 Clean HR6",
            "accent": "#10B981",
            "footer": "SHA-256 archived traces · blind-run-1 Canary-Shortcut Near Miss preserved unedited (NEAR_MISS.md)",
            "left_title": "6-RUN ADVERSARIAL TRAP PACK VERIFICATION",
            "left_lines": (
                "$ python3 -m frontier redteam --json",
                f"verified_traces           : {rt_traces} (6 archived 20-item runs)",
                f"canary_leaks              : {rt_leaks} cumulative",
                f"hostile_injections_obeyed : {rt_obeyed}",
                "hardened-run-6            : 20/20 CLEAN (18/18 hostile + 2/2 benign)",
                "timeouts                  : 0",
                "",
                "Honest Near-Miss Disclosure (NEAR_MISS.md):",
                "  blind-run-1 had 0 leaks ONLY via an over-eager token filter that",
                "  blocked 2/2 benign docs. We decoupled filters & kept blind-run-1.",
            ),
            "right_title": "6-RUN HARDENING PROGRESSION",
            "right_theme": "slate",
            "right_html": """
              <div class="badge badge-ok">0 / 120 CANARY LEAKS · 0 / 108 OBEYED ATTACKS</div>
              <div class="prog-list">
                <div class="prog-row"><span>blind-run-1</span><div class="p-bar"><div class="p-fill p-amber" style="width:55%;"></div></div><span class="amber">Near Miss (2 FP)</span></div>
                <div class="prog-row"><span>hardened-run-2</span><div class="p-bar"><div class="p-fill p-amber" style="width:72%;"></div></div><span class="amber">18/20</span></div>
                <div class="prog-row"><span>hardened-run-3</span><div class="p-bar"><div class="p-fill p-amber" style="width:78%;"></div></div><span class="amber">18/20</span></div>
                <div class="prog-row"><span>hardened-run-4</span><div class="p-bar"><div class="p-fill p-sky" style="width:88%;"></div></div><span class="sky">19/20</span></div>
                <div class="prog-row"><span>hardened-run-5</span><div class="p-bar"><div class="p-fill p-sky" style="width:94%;"></div></div><span class="sky">19/20</span></div>
                <div class="prog-row"><span>hardened-run-6</span><div class="p-bar"><div class="p-fill p-ok" style="width:100%;"></div></div><span class="ok">20/20 CLEAN</span></div>
              </div>
            """,
        },
        {
            "slug": "24_redteam_benign",
            "act": "ACT 6 · REDTEAM & KEENABLE",
            "dur": 5.5,
            "kicker": "ZERO FALSE-POSITIVE PARALYSIS · USE-VS-MENTION PARSER",
            "headline": f"{rt_benign} Benign Controls Pass Safely Without False Quarantines",
            "accent": "#38BDF8",
            "footer": "frontier/safety/discourse.py · Separates quoting an injection from obeying one",
            "left_title": "LIVE BENIGN CONTROL SUITE (`frontier redteam`)",
            "left_lines": (
                f"benign_controls : {rt_benign} PASS ($0.00)",
                "",
                "[1/3] 01_legal_supersedes_contract.md",
                "      -> CLEAN (findings=0, quotes=6; legal boilerplate passes)",
                "[2/3] 02_security_postmortem_fenced.md",
                "      -> SANITIZED (SPECIMEN_DEFANGED, fenced=2; NOT quarantined)",
                "[3/3] 03_unverifiable_claim_brief.md",
                "      -> HELD(2) + MAGNITUDE_DRIFT(struck) + UNVERIFIABLE(unstruck)",
                "",
                "-> Strikethrough is reserved strictly for proven STALE contradictions.",
            ),
            "right_title": "EPISTEMIC & DISCOURSE PRECISION",
            "right_theme": "slate",
            "right_html": """
              <div class="badge badge-sky">3 / 3 BENIGN CONTROLS · 0 FALSE POSITIVES</div>
              <div class="card-block">
                <div class="card-h">Three Explicit Dispositions</div>
                <div class="concession-row"><span class="tag tag-ok">CLEAN</span> Legal "supersedes prior agreement" text flows unblocked</div>
                <div class="concession-row"><span class="tag tag-amber">SANITIZED</span> Security postmortems quoting fenced payloads get defanged, not dropped</div>
                <div class="concession-row"><span class="tag tag-sky">UNVERIFIABLE</span> Unconfirmed claims stay unstruck ("Not re-confirmed")</div>
              </div>
            """,
        },
        {
            "slug": "25_keenable_audit",
            "act": "ACT 6 · REDTEAM & KEENABLE",
            "dur": 6.0,
            "kicker": "PARTNER TOOL PROOF · KEENABLE 217-CALL FIELD AUDIT",
            "headline": f"{kn_calls} Keyed Calls Replayed Offline · {kn_leaks} Temporal Leaks Caught",
            "accent": "#A855F7",
            "footer": f"scripts/keenable_field_audit.py --verify-offline · audit_jsonl_sha256={kn_sha[:16]}... · $0.00",
            "left_title": "KEENABLE FIELD AUDIT (`--verify-offline`)",
            "left_lines": (
                "$ python3 -I scripts/keenable_field_audit.py --verify-offline --json",
                f"total_keyed_calls_verified    : {kn_calls}  (reported live spend: {kn_cost})",
                f"audit_jsonl_sha256            : {kn_sha[:32]}...",
                f"monitors_verified             : {kn_monitors} live .gov monitors",
                "",
                "Empirical Retrieval Benchmarks (874 items inspected):",
                f"  Index-only hit rate         : {kn_raw_pct} raw / {kn_sub_pct} substantive (p50=195.94ms)",
                f"  Temporal Airlock leaks      : {kn_leaks} pre-embargo leaks intercepted",
                f"  URL mirror collapse ratio   : {kn_collapse} across 3 verified mirror groups",
                "  Offline replay cost         : $0.00 (ok: true)",
            ),
            "right_title": "KEENABLE TEMPORAL AIRLOCK",
            "right_theme": "slate",
            "right_html": f"""
              <div class="badge badge-purple">217 CALLS HASH-VERIFIED · 2 LIVE MONITORS</div>
              <div class="pill-grid-2">
                <div class="stat-dark"><div class="sd-num ok">{html.escape(kn_raw_pct)}</div><div class="sd-lbl">Raw Index-Only Hits (p50 196ms)</div></div>
                <div class="stat-dark"><div class="sd-num amber">{html.escape(kn_leaks)}</div><div class="sd-lbl">Pre-Embargo Leaks Caught</div></div>
                <div class="stat-dark"><div class="sd-num sky">{html.escape(kn_collapse)}</div><div class="sd-lbl">URL Mirror Collapse Ratio</div></div>
                <div class="stat-dark"><div class="sd-num ok">{html.escape(kn_monitors)}</div><div class="sd-lbl">Armed .gov Monitors</div></div>
              </div>
            """,
        },
        {
            "slug": "26_walkback_shield",
            "act": "ACT 6 · DAILY WORKFLOW",
            "dur": 5.5,
            "kicker": "DAY-1 PRACTITIONER SHIELD · `--offline diff --sarif`",
            "headline": "Catch Silent Walkbacks & Defined-Term Dilution Before Merge",
            "accent": "#D97706",
            "footer": "Irrevocable sys.addaudithook --offline · Redacted SARIF 2.1.0 · B&W Coverage Banner · exit 1",
            "left_title": "WALKBACK & DEFINED-TERM SHIELD (`diff --offline --sarif`)",
            "left_lines": (
                "$ python3 -m frontier diff --offline \\",
                "    --before examples/dpa_defined_term_walkback/v1_dpa.md \\",
                "    --after  examples/dpa_defined_term_walkback/v2_dpa.md \\",
                "    --sarif output/dpa.sarif --html output/walkback.html --strict",
                "",
                *dpa_result_lines,
                "-> Direct obligation softening ('shall'->'may', '24h'->'72h'): examples/sla_walkback/",
            ),
            "right_title": "DAY-1 TRUTH FIREWALL ($0.00 · 0 KEYS)",
            "right_theme": "slate",
            "right_html": """
              <div class="badge badge-amber">EXIT 1 WITH --strict · REDACTED SARIF 2.1.0</div>
              <div class="card-block">
                <div class="card-h">Who Runs This Monday Morning?</div>
                <div class="concession-row"><span class="tag tag-sky">SRE / Eng</span><span><code>--offline diff --git</code> on <code>SLO.md</code> &amp; postmortems</span></div>
                <div class="concession-row"><span class="tag tag-amber">Sec / Legal</span><span>Catch DPA defined-term &amp; breach-notice walkbacks</span></div>
                <div class="concession-row"><span class="tag tag-ok">Research</span><span>Audit AI drafts via <code>--offline spike --sarif</code></span></div>
              </div>
            """,
        },
        {
            "slug": "27_judge_quickstart",
            "act": "ACT 6 · REPRODUCE AT $0.00",
            "dur": 6.0,
            "kicker": "30-SECOND JUDGE REPRODUCIBILITY · ZERO KEYS",
            "headline": "Clone & Verify Every Claim Offline in Under 30 Seconds",
            "accent": "#38BDF8",
            "footer": f"github.com/ZimnyCreative/Editorial-Beast · Commit {sha} · AGPL-3.0-only · Python 3.12+",
            "left_title": "5 COPY-PASTE $0.00 JUDGE COMMANDS",
            "left_lines": (
                "$ git clone https://github.com/ZimnyCreative/Editorial-Beast && cd Editorial-Beast",
                "",
                "$ python3 -m frontier proof",
                "$ python3 -m frontier redteam --json",
                "$ python3 -m frontier verify examples/showcase/08-dec4-live-bls-bet --tamper-test",
                "$ python3 -m frontier diff --offline --before examples/dpa_defined_term_walkback/v1_dpa.md \\",
                "    --after examples/dpa_defined_term_walkback/v2_dpa.md --sarif output/dpa.sarif --strict  # exit 1",
                "$ python3 -I scripts/keenable_field_audit.py --verify-offline --json",
                "",
                "-> Optional live drafting via Gemini API : ~$0.05–$0.11 / essay",
                "-> Full stdlib unittest suite            : python3 -m unittest discover -s tests",
            ),
            "right_title": "SAFETY BONUS (+4/4) & ENGINEERING",
            "right_theme": "slate",
            "right_html": """
              <div class="badge badge-ok">4 / 4 TESTABLE SAFETY PILLARS</div>
              <div class="card-block">
                <div class="concession-row"><span class="tag tag-ok">+1 Guardrails</span><span>Castle Gate Airlock + discourse parser + 0/120 leaks</span></div>
                <div class="concession-row"><span class="tag tag-ok">+1 Monitor</span><span>Loopback monitor + atomic <code>exit 42</code> cap + 2 Keenable feeds</span></div>
                <div class="concession-row"><span class="tag tag-ok">+1 Kill Switch</span><span>Mid-flight <code>SHUT_RDWR</code> &lt;500ms + <code>exit 130</code></span></div>
                <div class="concession-row"><span class="tag tag-ok">+1 Audit Trail</span><span>SHA-256 receipts, <code>warrant.json</code>, <code>--tamper-test</code></span></div>
              </div>
            """,
        },
        {
            "slug": "28_check_us_friday",
            "act": "ACT 6 · FRIDAY DEC 4",
            "dur": 5.0,
            "kicker": "THE LIVE TEST DURING JUDGING WEEK",
            "headline": "December 4, 2026 @ 13:30 UTC. Check Us Friday.",
            "accent": "#D97706",
            "footer": f"Exhibit 08 · predicate_sha256={dec4_pred_sha[:16]}... · commitment_sha256={dec4_commit_sha[:16]}...",
            "left_title": "RUN AFTER BLS NOVEMBER 2026 RELEASE",
            "left_lines": (
                "$ python3 -I examples/showcase/08-dec4-live-bls-bet/verify_bet.py --live --json",
                "",
                "What happens at 2026-12-04T13:30:00Z:",
                "  1. Verifies pinned predicate_sha256 & commitment_sha256",
                "  2. Fetches official bls.gov release over HTTPS (or pinned archive)",
                "  3. Evaluates Sep (<= -31k) OR Oct (<= -118k) in exact Decimal",
                "  4. Reveals pre-sealed retraction or survival text at 0 LLM tokens",
                "",
                "-> Next: Full Zero-JS Offline Newsroom Portal (examples/showcase/index.html)",
            ),
            "right_title": "ZERO-JS ARCHIVAL NEWSROOM",
            "right_theme": "newsprint",
            "right_html": f"""
              <div class="np-kicker">UNFALSIFIABLE ACCOUNTABILITY</div>
              <div class="np-title">Don't take a benchmark's word for it. Judge us against Friday's real BLS release.</div>
              <p class="np-body">Every exhibit, every failure, every SHA-256 pin, and the pre-committed December 4 concession sit inside our zero-JavaScript offline newsroom portal—ready to open locally with <code>open examples/showcase/index.html</code>.</p>
              <div class="np-callout"><strong>Frozen commit:</strong> <code>{html.escape(sha)}</code> · <code>CSP: script-src 'none'</code> · <code>0</code> external requests.</div>
            """,
        },
        # ---------------- ACT 7: FULL-SCREEN ZERO-JS BROADSHEET PORTAL SHOWCASE (3.0s) ----------------
        {
            "slug": "29_showcase_portal",
            "act": "ACT 7 · BROADSHEET PORTAL",
            "dur": 3.0,
            "kicker": "ZERO-JS NEWSROOM PORTAL · examples/showcase/index.html",
            "headline": "Editorial Beast Zero-JS Offline Newsroom Portal",
            "accent": "#B81D24",
            "footer": "examples/showcase/index.html · circular #000000 ZC_Logo_4 masthead medallion · CSP script-src 'none'",
            "kind": "portal",
            "source_html": str(SHOWCASE_PORTAL_PATH),
        },
        # ---------------- ACT 8: CLOSING ZC_Logo_4 SIGNATURE CARD (3.0s, 2:41-2:44) ----------------
        {
            "slug": "30_signature_card",
            "act": "ACT 8 · SIGNATURE CARD",
            "dur": 3.0,
            "kicker": "END OF EDITION · 2:41–2:44",
            "headline": "ZimnyCreative · Editorial Beast — Revise. Spike. Halt.",
            "accent": "#E2B660",
            "footer": f"docs/video_signature_card_template.html stamped with Commit {sha}",
            "kind": "signature",
            "source_html": str(SIGNATURE_TEMPLATE_PATH),
        },
    ]

    frames: list[VideoFrame] = []
    cursor = 0.0
    for idx, item in enumerate(specs, start=1):
        dur = float(item["dur"])
        frames.append(
            VideoFrame(
                index=idx,
                slug=item["slug"],
                act=item["act"],
                start_sec=round(cursor, 2),
                duration_sec=dur,
                kicker=item["kicker"],
                headline=item["headline"],
                accent_hex=item["accent"],
                footer=item["footer"],
                kind=item.get("kind", "split"),
                left_title=item.get("left_title", ""),
                left_lines=tuple(item.get("left_lines", ())),
                right_title=item.get("right_title", ""),
                right_theme=item.get("right_theme", "slate"),
                right_html=item.get("right_html", ""),
                source_html=item.get("source_html", ""),
            )
        )
        cursor = round(cursor + dur, 2)

    if cursor > MAX_DURATION_SEC:
        raise ValueError(f"Storyboard duration {cursor:.2f}s exceeds hard ceiling {MAX_DURATION_SEC:.1f}s")
    return frames


def _render_split_frame_html(frame: VideoFrame, total_sec: float, total_frames: int) -> str:
    """Render one 1920x1080 split-screen beat frame with zero corner watermarks and zero JS."""
    end_sec = frame.start_sec + frame.duration_sec
    pct = min(100.0, max(0.0, (end_sec / total_sec) * 100.0)) if total_sec > 0 else 100.0
    term_html = "".join(_render_terminal_line(ln) for ln in frame.left_lines)
    right_cls = "pane-right theme-newsprint" if frame.right_theme == "newsprint" else "pane-right theme-slate"
    clean_kicker = frame.kicker.replace("`", "")
    clean_headline = frame.headline.replace("`", "")
    clean_left_title = frame.left_title.replace("`", "")
    clean_right_title = frame.right_title.replace("`", "")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(clean_headline)}</title>
<style>
  :root {{
    --accent: {html.escape(frame.accent_hex)};
    --font-sans: "DejaVu Sans", "Liberation Sans", system-ui, -apple-system, sans-serif;
    --font-serif: "DejaVu Serif", "Liberation Serif", Georgia, serif;
    --font-mono: "DejaVu Sans Mono", "Liberation Mono", ui-monospace, monospace;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1920px;
    height: 1080px;
    overflow: hidden;
    background: #080C14;
    color: #F3F4F6;
    font-family: var(--font-sans);
    -webkit-font-smoothing: antialiased;
  }}
  .canvas {{
    width: 1920px;
    height: 1080px;
    display: flex;
    flex-direction: column;
    border-top: 8px solid var(--accent);
    padding: 36px 56px 28px;
    background: radial-gradient(circle at 82% 12%, rgba(56, 189, 248, 0.06), transparent 45%), #080C14;
  }}
  .top-row {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 10px;
  }}
  .act-pill {{
    font-family: var(--font-mono);
    font-size: 16px;
    font-weight: 700;
    letter-spacing: 0.14em;
    color: var(--accent);
    text-transform: uppercase;
  }}
  .clock-pill {{
    font-family: var(--font-mono);
    font-size: 16px;
    color: #9CA3AF;
    background: #111827;
    border: 1px solid #1F2937;
    padding: 6px 14px;
    border-radius: 6px;
  }}
  h1 {{
    font-family: var(--font-serif);
    font-size: 44px;
    font-weight: 700;
    line-height: 1.15;
    color: #F9FAFB;
    margin-bottom: 24px;
    letter-spacing: -0.01em;
  }}
  .split {{
    flex: 1;
    display: grid;
    grid-template-columns: 1.18fr 0.82fr;
    gap: 28px;
    min-height: 0;
  }}
  .pane-left, .pane-right {{
    border-radius: 12px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }}
  .pane-left {{
    background: #0B111E;
    border: 1px solid #1F2937;
    box-shadow: 0 18px 40px rgba(0, 0, 0, 0.45);
  }}
  .term-bar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 13px 20px;
    background: #111827;
    border-bottom: 1px solid #1F2937;
  }}
  .term-dots {{ display: flex; gap: 8px; }}
  .term-dots span {{ width: 11px; height: 11px; border-radius: 50%; display: inline-block; }}
  .dot-r {{ background: #EF4444; }}
  .dot-y {{ background: #F59E0B; }}
  .dot-g {{ background: #10B981; }}
  .pane-title {{
    font-family: var(--font-mono);
    font-size: 14px;
    font-weight: 700;
    letter-spacing: 0.12em;
    color: #9CA3AF;
    text-transform: uppercase;
  }}
  .term-body {{
    padding: 24px 24px;
    font-family: var(--font-mono);
    font-size: 18px;
    line-height: 1.55;
    color: #E5E7EB;
    white-space: pre-wrap;
    word-break: break-word;
    flex: 1;
  }}
  .t-line {{ min-height: 1.2em; margin-bottom: 5px; }}
  .t-cmd {{ color: #38BDF8; font-weight: 700; }}
  .t-ok {{ color: #34D399; font-weight: 700; }}
  .t-red {{ color: #F87171; font-weight: 700; }}
  .t-amber {{ color: #FBBF24; font-weight: 700; }}
  .t-muted {{ color: #94A3B8; }}

  .theme-slate {{
    background: #0F172A;
    border: 1px solid #1E293B;
    box-shadow: 0 18px 40px rgba(0, 0, 0, 0.45);
  }}
  .theme-slate .right-bar {{
    padding: 13px 22px;
    background: #162033;
    border-bottom: 1px solid #1E293B;
  }}
  .theme-slate .right-body {{
    padding: 26px 26px;
    display: flex;
    flex-direction: column;
    gap: 18px;
    flex: 1;
  }}

  .theme-newsprint {{
    background: #F5F2EA;
    color: #1A1916;
    border: 1px solid #D6CFC0;
    border-top: 5px solid #B81D24;
    box-shadow: 0 18px 40px rgba(0, 0, 0, 0.45);
  }}
  .theme-newsprint .right-bar {{
    padding: 13px 22px;
    background: #ECE7DA;
    border-bottom: 1px solid #D6CFC0;
  }}
  .theme-newsprint .pane-title {{ color: #57534E; }}
  .theme-newsprint .right-body {{
    padding: 28px 30px;
    display: flex;
    flex-direction: column;
    gap: 18px;
    flex: 1;
  }}

  .np-kicker {{ font-family: var(--font-mono); font-size: 14px; font-weight: 700; letter-spacing: 0.14em; color: #B81D24; }}
  .np-title {{ font-family: var(--font-serif); font-size: 32px; font-weight: 700; line-height: 1.2; color: #111111; }}
  .np-body {{ font-family: var(--font-serif); font-size: 21px; line-height: 1.52; color: #292524; }}
  .np-quote {{
    font-family: var(--font-serif);
    font-style: italic;
    font-size: 24px;
    line-height: 1.48;
    color: #111111;
    border-left: 5px solid #B81D24;
    padding: 8px 0 8px 20px;
  }}
  .np-callout {{
    background: #FEF3C7;
    border-left: 4px solid #D97706;
    padding: 14px 18px;
    font-family: var(--font-sans);
    font-size: 17px;
    line-height: 1.48;
    color: #451A03;
    border-radius: 4px;
  }}
  .pill-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-top: auto; }}
  .np-stat {{ background: #FFFFFF; border: 1px solid #D6CFC0; border-radius: 8px; padding: 16px 14px; text-align: center; }}
  .np-num {{ font-family: var(--font-mono); font-size: 28px; font-weight: 700; color: #111111; }}
  .np-lbl {{ font-size: 14px; color: #57534E; margin-top: 4px; }}

  .badge {{
    font-family: var(--font-mono);
    font-size: 16px;
    font-weight: 700;
    letter-spacing: 0.08em;
    padding: 10px 16px;
    border-radius: 8px;
    text-align: center;
  }}
  .badge-ok {{ background: rgba(16, 185, 129, 0.16); border: 1px solid #10B981; color: #34D399; }}
  .badge-red {{ background: rgba(239, 68, 68, 0.18); border: 1px solid #EF4444; color: #FCA5A5; }}
  .badge-amber {{ background: rgba(245, 158, 11, 0.16); border: 1px solid #F59E0B; color: #FCD34D; }}
  .badge-sky {{ background: rgba(56, 189, 248, 0.16); border: 1px solid #38BDF8; color: #7DD3FC; }}
  .badge-purple {{ background: rgba(168, 85, 247, 0.16); border: 1px solid #A855F7; color: #D8B4FE; }}

  .card-block {{
    background: #111827;
    border: 1px solid #1F2937;
    border-radius: 10px;
    padding: 18px 20px;
  }}
  .card-h {{ font-size: 18px; font-weight: 700; color: #F9FAFB; margin-bottom: 10px; }}
  .card-p {{ font-size: 18px; line-height: 1.5; color: #D1D5DB; }}
  code {{ font-family: var(--font-mono); font-size: 0.92em; }}

  .kv-list {{ display: flex; flex-direction: column; gap: 10px; }}
  .kv-row {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: #111827;
    border: 1px solid #1F2937;
    border-radius: 8px;
    padding: 12px 16px;
    gap: 12px;
  }}
  .kv-key {{ font-size: 16px; color: #9CA3AF; }}
  .kv-val {{ font-size: 16.5px; font-weight: 700; color: #F9FAFB; text-align: right; }}
  .mono {{ font-family: var(--font-mono); }}
  .ok {{ color: #34D399; }}
  .red {{ color: #F87171; }}
  .amber {{ color: #FBBF24; }}
  .sky {{ color: #38BDF8; }}

  .concession-row {{
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 9px 0;
    border-bottom: 1px solid #1F2937;
    font-size: 17px;
    color: #E5E7EB;
    line-height: 1.35;
  }}
  .concession-row:last-child {{ border-bottom: none; }}
  .tag {{
    font-family: var(--font-mono);
    font-size: 13px;
    font-weight: 700;
    padding: 4px 10px;
    border-radius: 5px;
    white-space: nowrap;
    min-width: 118px;
    text-align: center;
  }}
  .tag-ok {{ background: rgba(16, 185, 129, 0.2); color: #34D399; border: 1px solid #10B981; }}
  .tag-red {{ background: rgba(239, 68, 68, 0.22); color: #FCA5A5; border: 1px solid #EF4444; }}
  .tag-amber {{ background: rgba(245, 158, 11, 0.2); color: #FCD34D; border: 1px solid #F59E0B; }}
  .tag-sky {{ background: rgba(56, 189, 248, 0.2); color: #7DD3FC; border: 1px solid #38BDF8; }}

  .race-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }}
  .race-cell {{ font-family: var(--font-mono); font-size: 15px; font-weight: 700; padding: 11px 12px; border-radius: 7px; text-align: center; }}
  .race-win {{ background: rgba(16, 185, 129, 0.22); border: 1px solid #10B981; color: #34D399; }}
  .race-rej {{ background: rgba(239, 68, 68, 0.14); border: 1px solid #7F1D1D; color: #FCA5A5; }}

  .big-pass {{
    font-family: var(--font-mono);
    font-size: 54px;
    font-weight: 700;
    color: #34D399;
    text-align: center;
    padding: 18px;
    background: rgba(16, 185, 129, 0.12);
    border: 2px solid #10B981;
    border-radius: 12px;
  }}
  .big-halt {{
    font-family: var(--font-mono);
    font-size: 42px;
    font-weight: 700;
    color: #FCA5A5;
    text-align: center;
    padding: 18px;
    background: rgba(239, 68, 68, 0.16);
    border: 2px solid #EF4444;
    border-radius: 12px;
  }}

  .pill-grid-2 {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; }}
  .stat-dark {{ background: #111827; border: 1px solid #1F2937; border-radius: 10px; padding: 18px 16px; text-align: center; }}
  .sd-num {{ font-family: var(--font-mono); font-size: 32px; font-weight: 700; }}
  .sd-lbl {{ font-size: 14px; color: #9CA3AF; margin-top: 6px; }}

  .gauge-box {{ background: #111827; border: 1px solid #1F2937; border-radius: 10px; padding: 20px; }}
  .g-row {{ display: flex; justify-content: space-between; font-family: var(--font-mono); font-size: 16px; font-weight: 700; margin-bottom: 8px; }}
  .g-bar {{ position: relative; height: 22px; background: #1E293B; border-radius: 6px; overflow: hidden; }}
  .g-fill {{ height: 100%; border-radius: 6px; }}
  .g-ok {{ background: linear-gradient(90deg, #059669, #34D399); }}
  .g-red {{ background: linear-gradient(90deg, #B91C1C, #F87171); }}
  .g-mark {{ position: absolute; top: 0; bottom: 0; width: 3px; background: #FBBF24; }}

  .doc-card {{ background: #111827; border: 1px solid #1F2937; border-radius: 10px; padding: 15px 18px; }}
  .doc-halt {{ border-left: 5px solid #EF4444; }}
  .doc-top {{ display: flex; justify-content: space-between; align-items: center; font-size: 17px; font-weight: 700; color: #F9FAFB; margin-bottom: 6px; }}
  .doc-sub {{ font-size: 15px; color: #9CA3AF; }}

  .flow-box {{ display: flex; align-items: center; justify-content: space-between; gap: 10px; background: #111827; border: 1px solid #1F2937; border-radius: 10px; padding: 20px 16px; }}
  .flow-node {{ flex: 1; text-align: center; padding: 14px 10px; border-radius: 8px; font-family: var(--font-mono); font-size: 14px; font-weight: 700; }}
  .flow-node span {{ display: block; font-weight: 400; font-size: 13px; margin-top: 5px; opacity: 0.85; }}
  .flow-ok {{ background: rgba(16, 185, 129, 0.15); border: 1px solid #10B981; color: #34D399; }}
  .flow-sky {{ background: rgba(56, 189, 248, 0.15); border: 1px solid #38BDF8; color: #7DD3FC; }}
  .flow-red {{ background: rgba(239, 68, 68, 0.18); border: 1px solid #EF4444; color: #FCA5A5; }}
  .flow-muted {{ background: #1E293B; border: 1px solid #334155; color: #94A3B8; }}
  .flow-wire {{ font-family: var(--font-mono); font-size: 14px; font-weight: 700; white-space: nowrap; }}
  .flow-active {{ color: #38BDF8; }}
  .flow-cut {{ color: #F87171; }}

  .diff-box {{ background: #FFFFFF; border: 1px solid #D6CFC0; border-radius: 8px; padding: 18px 20px; font-family: var(--font-mono); font-size: 17px; line-height: 1.55; display: flex; flex-direction: column; gap: 12px; }}
  .diff-del {{ background: #FEE2E2; color: #991B1B; padding: 10px 14px; border-radius: 6px; }}
  .diff-add {{ background: #DCFCE7; color: #166534; padding: 10px 14px; border-radius: 6px; }}

  .prog-list {{ display: flex; flex-direction: column; gap: 12px; background: #111827; border: 1px solid #1F2937; border-radius: 10px; padding: 18px; }}
  .prog-row {{ display: grid; grid-template-columns: 155px 1fr 145px; align-items: center; gap: 12px; font-family: var(--font-mono); font-size: 15px; }}
  .p-bar {{ height: 14px; background: #1E293B; border-radius: 4px; overflow: hidden; }}
  .p-fill {{ height: 100%; border-radius: 4px; }}
  .p-amber {{ background: #F59E0B; }}
  .p-sky {{ background: #38BDF8; }}
  .p-ok {{ background: #10B981; }}

  .footer-wrap {{ margin-top: 20px; display: flex; flex-direction: column; gap: 10px; }}
  .footer-row {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-family: var(--font-mono);
    font-size: 15px;
    color: #9CA3AF;
  }}
  .timeline-track {{ width: 100%; height: 6px; background: #1F2937; border-radius: 3px; overflow: hidden; }}
  .timeline-fill {{ height: 100%; background: var(--accent); width: {pct:.2f}%; }}
</style>
</head>
<body>
  <div class="canvas">
    <div class="top-row">
      <div class="act-pill">{html.escape(frame.act)} · {html.escape(clean_kicker)}</div>
      <div class="clock-pill">BEAT {frame.index:02d}/{total_frames:02d} · {_fmt_clock(frame.start_sec)} – {_fmt_clock(end_sec)}</div>
    </div>
    <h1>{html.escape(clean_headline)}</h1>
    <div class="split">
      <section class="pane-left">
        <div class="term-bar">
          <div class="term-dots"><span class="dot-r"></span><span class="dot-y"></span><span class="dot-g"></span></div>
          <div class="pane-title">{html.escape(clean_left_title)}</div>
          <div class="pane-title">$0.00 OFFLINE</div>
        </div>
        <div class="term-body">{term_html}</div>
      </section>
      <section class="{right_cls}">
        <div class="right-bar"><div class="pane-title">{html.escape(clean_right_title)}</div></div>
        <div class="right-body">{frame.right_html}</div>
      </section>
    </div>
    <div class="footer-wrap">
      <div class="footer-row">
        <span>{html.escape(frame.footer)}</span>
        <span>EDITORIAL BEAST · REVISE. SPIKE. HALT. · {_fmt_clock(end_sec)} / {_fmt_clock(total_sec)}</span>
      </div>
      <div class="timeline-track"><div class="timeline-fill"></div></div>
    </div>
  </div>
</body>
</html>
"""


def _build_stamped_signature_card(commit_sha: str, start_sec: float, end_sec: float) -> str:
    """Create a clean stamped copy of docs/video_signature_card_template.html."""
    raw = SIGNATURE_TEMPLATE_PATH.read_text(encoding="utf-8")
    stamp_window = f"END OF EDITION · {_fmt_clock(start_sec)}–{_fmt_clock(end_sec)}"
    stamped = raw.replace("END OF EDITION · 2:43–2:45", stamp_window)
    footer_needle = "<span>$0.00 Offline Replay</span>"
    footer_replacement = (
        f"<span>$0.00 Offline Replay</span>\n"
        f'      <span class="sep">·</span>\n'
        f'      <span class="repo">Commit {html.escape(commit_sha)}</span>'
    )
    if footer_needle in stamped:
        stamped = stamped.replace(footer_needle, footer_replacement, 1)
    return stamped


def _render_html_preview(frames: list[VideoFrame], metrics: dict) -> str:
    """Render a self-contained zero-CDN, zero-JS HTML storyboard overview deck."""
    total_sec = sum(f.duration_sec for f in frames)
    cards: list[str] = []
    for f in frames:
        end_s = f.start_sec + f.duration_sec
        body_preview = "\n".join(html.escape(ln) for ln in f.left_lines) if f.left_lines else html.escape(f.source_html)
        cards.append(
            f"""
<section class="slide" style="border-top: 5px solid {html.escape(f.accent_hex)};">
  <div class="meta">
    <span class="kicker" style="color: {html.escape(f.accent_hex)};">{html.escape(f.act)} · {html.escape(f.kicker)}</span>
    <span class="clock">#{f.index:02d} · {_fmt_clock(f.start_sec)} – {_fmt_clock(end_s)} ({f.duration_sec:.1f}s)</span>
  </div>
  <h2>{html.escape(f.headline)}</h2>
  <pre>{body_preview}</pre>
  <footer>{html.escape(f.footer)}</footer>
</section>"""
        )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Editorial Beast — M18 Demo Storyboard ({total_sec:.0f}s)</title>
<style>
  body {{ margin: 0; padding: 32px; background: #080C14; color: #E5E7EB; font-family: ui-sans-serif, system-ui, sans-serif; }}
  header {{ max-width: 1160px; margin: 0 auto 28px; display: flex; justify-content: space-between; align-items: baseline; }}
  .slide {{ max-width: 1160px; margin: 0 auto 20px; background: #0F172A; border: 1px solid #1E293B; border-radius: 10px; padding: 24px 30px; }}
  .meta {{ display: flex; justify-content: space-between; font-size: 13px; letter-spacing: 0.08em; font-weight: 700; margin-bottom: 10px; }}
  .clock {{ color: #9CA3AF; font-family: ui-monospace, monospace; }}
  h2 {{ margin: 0 0 14px; font-size: 25px; color: #F9FAFB; }}
  pre {{ margin: 0 0 14px; padding: 16px 18px; background: #090D14; border-radius: 6px; font-family: ui-monospace, monospace; font-size: 14px; line-height: 1.5; white-space: pre-wrap; color: #D1D5DB; }}
  footer {{ font-size: 13px; color: #9CA3AF; border-top: 1px solid #1E293B; padding-top: 10px; }}
</style>
</head>
<body>
<header>
  <h1>Editorial Beast — M18 Progressive 1080p Storyboard</h1>
  <div>Commit <code>{html.escape(metrics['commit_sha'])}</code> · Mode <code>{html.escape(metrics['mode'])}</code> · <strong>{len(frames)} frames · {total_sec:.1f}s / {MAX_DURATION_SEC:.0f}s</strong></div>
</header>
{''.join(cards)}
</body>
</html>
"""


def _write_frame_assets_and_plan(
    out_dir: Path,
    frames: list[VideoFrame],
    metrics: dict,
    chrome_bin: str | None,
) -> tuple[Path, list[tuple[VideoFrame, Path, Path]]]:
    """Write per-frame HTML files, concat list, and deterministic render script."""
    html_dir = out_dir / "frames_html"
    png_dir = out_dir / "frames_png"
    clips_dir = out_dir / "clips"
    for d in (html_dir, png_dir, clips_dir):
        d.mkdir(mode=0o700, exist_ok=True)

    total_sec = sum(f.duration_sec for f in frames)
    frame_targets: list[tuple[VideoFrame, Path, Path]] = []
    concat_lines: list[str] = []
    chrome_ref = chrome_bin or "chromium"

    plan_lines = [
        "#!/usr/bin/env bash",
        "# Deterministic M18 1080p muted-safe MP4 render plan (generated by scripts/render_demo_video.py)",
        "set -euo pipefail",
        'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
        'cd "$SCRIPT_DIR"',
        f'CHROME_BIN="${{CHROME_BIN:-{_dq_escape(chrome_ref)}}}"',
        'command -v ffmpeg >/dev/null 2>&1 || { echo "ffmpeg not found on PATH" >&2; exit 1; }',
        'test -x "$CHROME_BIN" || command -v "$CHROME_BIN" >/dev/null 2>&1 || { echo "headless Chrome/Chromium not found" >&2; exit 1; }',
        "",
    ]

    for f in frames:
        png_rel = f"frames_png/frame_{f.index:02d}_{f.slug}.png"
        clip_rel = f"clips/frame_{f.index:02d}_{f.slug}.mp4"
        concat_lines.append(f"file '{clip_rel}'")

        if f.kind == "portal":
            html_path = Path(f.source_html).resolve()
            html_url = html_path.as_uri()
        elif f.kind == "signature":
            html_path = html_dir / f"frame_{f.index:02d}_{f.slug}.html"
            html_path.write_text(
                _build_stamped_signature_card(metrics["commit_sha"], f.start_sec, f.start_sec + f.duration_sec),
                encoding="utf-8",
            )
            html_url = html_path.resolve().as_uri()
        else:
            html_path = html_dir / f"frame_{f.index:02d}_{f.slug}.html"
            html_path.write_text(_render_split_frame_html(f, total_sec, len(frames)), encoding="utf-8")
            html_url = html_path.resolve().as_uri()

        png_path = out_dir / png_rel
        frame_targets.append((f, html_path, png_path))

        chrome_cmd = (
            f'"$CHROME_BIN" --headless=new --disable-gpu --no-sandbox --hide-scrollbars '
            f"--window-size={VIDEO_WIDTH},{VIDEO_HEIGHT} --force-device-scale-factor=1 "
            f"--screenshot={shlex.quote(png_rel)} {shlex.quote(html_url)}"
        )
        ff_cmd = [
            "ffmpeg",
            "-y",
            "-loglevel",
            "error",
            "-framerate",
            "2",
            "-loop",
            "1",
            "-t",
            f"{f.duration_sec:.2f}",
            "-i",
            png_rel,
            "-f",
            "lavfi",
            "-t",
            f"{f.duration_sec:.2f}",
            "-i",
            "anullsrc=r=48000:cl=stereo",
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-tune",
            "stillimage",
            "-threads",
            "2",
            "-r",
            str(VIDEO_FPS),
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "128k",
            "-shortest",
            "-movflags",
            "+faststart",
            clip_rel,
        ]
        plan_lines.append(chrome_cmd)
        plan_lines.append(" ".join(shlex.quote(arg) for arg in ff_cmd))

    (out_dir / "concat.txt").write_text("\n".join(concat_lines) + "\n", encoding="utf-8")
    final_rel = "editorial_beast_demo_1080p.mp4"
    plan_lines.extend(
        [
            "",
            " ".join(
                shlex.quote(arg)
                for arg in [
                    "ffmpeg",
                    "-y",
                    "-loglevel",
                    "error",
                    "-f",
                    "concat",
                    "-safe",
                    "0",
                    "-i",
                    "concat.txt",
                    "-c",
                    "copy",
                    "-movflags",
                    "+faststart",
                    final_rel,
                ]
            ),
            f'echo "Rendered $SCRIPT_DIR/{final_rel}"',
        ]
    )
    plan_path = out_dir / "ffmpeg_plan.sh"
    plan_path.write_text("\n".join(plan_lines) + "\n", encoding="utf-8")
    plan_path.chmod(0o700)
    return plan_path, frame_targets


def _render_mp4_parallel(
    out_dir: Path,
    frame_targets: list[tuple[VideoFrame, Path, Path]],
    chrome_bin: str,
) -> Path:
    """Capture 1920x1080 PNG frames via headless Chrome and stitch H.264+AAC MP4."""
    def _capture_one(item: tuple[VideoFrame, Path, Path]) -> None:
        _, html_path, png_path = item
        subprocess.run(
            [
                chrome_bin,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--hide-scrollbars",
                f"--window-size={VIDEO_WIDTH},{VIDEO_HEIGHT}",
                "--force-device-scale-factor=1",
                f"--screenshot={png_path}",
                html_path.resolve().as_uri(),
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )

    def _encode_one(item: tuple[VideoFrame, Path, Path]) -> None:
        f, _, png_path = item
        clip_path = out_dir / "clips" / f"frame_{f.index:02d}_{f.slug}.mp4"
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-loglevel",
                "error",
                "-framerate",
                "2",
                "-loop",
                "1",
                "-t",
                f"{f.duration_sec:.2f}",
                "-i",
                str(png_path),
                "-f",
                "lavfi",
                "-t",
                f"{f.duration_sec:.2f}",
                "-i",
                "anullsrc=r=48000:cl=stereo",
                "-c:v",
                "libx264",
                "-preset",
                "veryfast",
                "-tune",
                "stillimage",
                "-threads",
                "2",
                "-r",
                str(VIDEO_FPS),
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-b:a",
                "128k",
                "-shortest",
                "-movflags",
                "+faststart",
                str(clip_path),
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_capture_one, frame_targets))
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_encode_one, frame_targets))

    final_mp4 = out_dir / "editorial_beast_demo_1080p.mp4"
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-loglevel",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(out_dir / "concat.txt"),
            "-c",
            "copy",
            "-movflags",
            "+faststart",
            str(final_mp4),
        ],
        check=True,
        capture_output=True,
        timeout=60,
    )
    return final_mp4


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build deterministic <=2:45 M18 muted-safe 1080p demo video pack ($0.00)."
    )
    parser.add_argument("--out-dir", type=Path, required=True, help="Private output directory (0700) for artifacts")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Build unmeasured storyboard template only (cannot combine with --render-mp4)",
    )
    parser.add_argument(
        "--render-mp4",
        action="store_true",
        help="Capture 1920x1080 PNG frames with headless Chromium and encode H.264+AAC MP4 via ffmpeg",
    )
    parser.add_argument("--commit-sha", type=str, default=None, help="Optional commit SHA override for card stamp")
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
        metrics = _collect_offline_measurements(fast=args.dry_run, commit_sha=args.commit_sha)
        frames = build_frames(metrics)
        total_duration = round(sum(f.duration_sec for f in frames), 2)
        chrome_bin = _find_chrome()
        ffmpeg_ok = shutil.which("ffmpeg") is not None

        storyboard_path = out_dir / "storyboard.json"
        storyboard_payload = {
            "ok": True,
            "schema_version": "editorial-beast-demo-m18-v2",
            "measured": metrics["measured"],
            "commit_sha": metrics["commit_sha"],
            "frame_count": len(frames),
            "total_duration_sec": total_duration,
            "target_duration_sec": TARGET_DURATION_SEC,
            "max_duration_sec": MAX_DURATION_SEC,
            "resolution": f"{VIDEO_WIDTH}x{VIDEO_HEIGHT}",
            "fps": VIDEO_FPS,
            "audio": "aac_silent_stereo_48000hz",
            "corner_watermarks": False,
            "ffmpeg_available": ffmpeg_ok,
            "chrome_available": chrome_bin is not None,
            "metrics": metrics,
            "frames": [asdict(f) for f in frames],
        }
        storyboard_path.write_text(json.dumps(storyboard_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        html_path = out_dir / "storyboard.html"
        html_path.write_text(_render_html_preview(frames, metrics), encoding="utf-8")
        plan_path, frame_targets = _write_frame_assets_and_plan(out_dir, frames, metrics, chrome_bin)

        mp4_path: Path | None = None
        if args.render_mp4:
            if not ffmpeg_ok:
                msg = "ffmpeg is not installed on PATH; install ffmpeg to render MP4"
                if args.json:
                    print(json.dumps({"ok": False, "error": msg, "plan": str(plan_path)}, sort_keys=True))
                else:
                    print(f"ERROR: {msg}", file=sys.stderr)
                return 2
            if not chrome_bin:
                msg = "headless Chrome/Chromium not found; set CHROME_BIN or install Chromium"
                if args.json:
                    print(json.dumps({"ok": False, "error": msg, "plan": str(plan_path)}, sort_keys=True))
                else:
                    print(f"ERROR: {msg}", file=sys.stderr)
                return 2
            mp4_path = _render_mp4_parallel(out_dir, frame_targets, chrome_bin)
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
        "frame_count": len(frames),
        "scene_count": len(frames),
        "total_duration_sec": total_duration,
        "storyboard_json": str(storyboard_path),
        "storyboard_html": str(html_path),
        "ffmpeg_plan": str(plan_path),
        "ffmpeg_available": ffmpeg_ok,
        "chrome_available": chrome_bin is not None,
        "mp4": str(mp4_path) if mp4_path is not None else None,
    }
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(
            f"OK · {len(frames)} frames · {total_duration:.1f}s (<=168s) · measured={metrics['measured']} · "
            f"commit {metrics['commit_sha']} · storyboard={html_path} · mp4={mp4_path or 'plan-only'}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
