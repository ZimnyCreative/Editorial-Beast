"""Local operator commands for editorial runs, audit verification, and emergency stops."""

from __future__ import annotations

import os
import sys


def _runtime_preflight_error(version_info=None, os_name=None):
    ver = sys.version_info if version_info is None else version_info
    name = os.name if os_name is None else os_name
    if tuple(ver[:2]) < (3, 12):
        return (
            "frontier: Python 3.12+ is required (found Python {}.{}). "
            "Upgrade Python and retry."
        ).format(ver[0], ver[1])
    if name != "posix":
        return (
            "frontier: POSIX OS (Linux or macOS) is required (found os.name={!r}). "
            "Run on Linux, macOS, or WSL2."
        ).format(name)
    return None


_PREFLIGHT_ERROR = _runtime_preflight_error()
if _PREFLIGHT_ERROR is not None:
    sys.stderr.write(_PREFLIGHT_ERROR + "\n")
    raise SystemExit(2)

import argparse
import bisect
import contextlib
import functools
import hashlib
import html
import importlib
import inspect
import io
import json
import re
import selectors
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

from frontier import claim_diff as claim_diff_mod
from frontier._document import BinaryDocumentError, check_not_binary
from frontier._files import (
    assert_non_symlink_dir,
    atomic_write,
    file_lock,
    read_file,
    resolve_trusted_root,
    strict_json,
)
from frontier.claim_diff import run_claim_diff
from frontier.config import (
    BACKENDS,
    BEATS,
    MODES,
    SEARCH_BACKENDS,
    FrontierConfig,
    _dotenv,
    dotenv_opt_in_hint,
)
from frontier.desk import FrontierDeskRunner
from frontier.dissent import DISSENT_VOICES, run_dissent, verify_dissent_packet
from frontier.doctor import run_doctor
from frontier.eval_runner import run_eval_suite
from frontier.freshness import check_packet_freshness
from frontier.gauntlet import run_gauntlet
from frontier.learning import DEFAULT_LESSONS_PATH, load_active_lessons, retire_lesson, verify_lessons_chain
from frontier.lint_arithmetic import lint_draft_arithmetic
from frontier.memory import EditorialMemory
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.publish import publish_packets
from frontier.recall import run_recall, run_release_variant
from frontier.reconcile import (
    SidecarObservation,
    _assert_not_site_lock,
    _publish_with_killswitch,
    assert_staged_sidecar,
    lock_publication_halted,
    observe_packet_sidecar,
    run_reconcile,
    site_publish_lock_path,
    stage_packet,
)
from frontier.redline import (
    _assert_safe_output_path,
    render_redline_html,
    run_recheck,
    run_redline,
    verify_claims_lock,
)
from frontier.research.airlock import UserQuery
from frontier.research.gather import GATHER_BACKENDS, gather_corpus, normalize_gather_backend
from frontier.socratic import run_socratic_seminar
from frontier.safety.audit import AuditTrail, AuditVerificationResult, GENESIS, redact_secrets, verify_audit_log
from frontier.safety.budget import BudgetController, BudgetExceededError, ModelPricing, default_pricing_for_model
from frontier.safety.guardrails import FirewallBlocked, inspect_untrusted_text
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped
from frontier.safety.monitor import LiveMonitor, MonitorServer
from frontier.safety.offline import (
    OfflineNetworkBlockedError,
    install_offline_audit_hook,
    is_offline_env_enabled,
)
from frontier.sarif import (
    build_diff_sarif,
    build_recheck_sarif,
    build_redline_sarif,
    write_sarif,
)
from frontier.trap_runner import run_trap_pack, run_trap_suite
from frontier.watchdog import main as _watchdog_main, register_watchdog_subparser

_MAX_STDIN_DRAFT_BYTES = 4 * 1024 * 1024
_MAX_GIT_BLOB_BYTES = 4 * 1024 * 1024
_GIT_QUERY_TIMEOUT_SEC = 15
_GIT_STREAM_TIMEOUT_SEC = 30
_MAX_CORRECTION_HTML_BYTES = 32 * 1024 * 1024
_MAX_RECEIPT_BYTES = 64 * 1024
_MAX_CLAIMS_LOCK_BYTES = 4 * 1024 * 1024
_PACKET_LOCK_NAME = "draft.claims.lock"
# The rewrites the arithmetic linter applies to prose before it splits sentences.
_EXCERPT_REWRITES = (
    (re.compile(r"\[S\d+[^\]\n]*\]"), " "),
    (re.compile(r"[*`]"), ""),
    (re.compile(r"U\.S\."), "US"),
    (re.compile(r"\b([ap])\.m\."), r"\1m"),
)
_EXCERPT_WORD_RE = re.compile(r"[+-]?\d[\d,]*(?:\.\d+)?|[A-Za-z0-9_]+")
_EDITORIAL_CORRECTION_TITLE_RE = re.compile(r"Editor(?:&rsquo;|')s Correction &amp; Update")
_DECISION_CORRECTION_TITLE = "REVISIT DECISION — Editor&rsquo;s Correction &amp; Update"
EXIT_CLI_USAGE = 2
EXIT_INTERNAL_ERROR = 70


class CliUsageError(ValueError):
    """Invalid CLI option combination or usage error that maps to exit code 2."""

_LAZY_SUBCOMMANDS = {
    "proof": (
        "frontier.proof",
        "run_proof_cli",
        "Run the <15s $0.00 zero-key end-to-end verification suite",
    ),
    "verify": (
        "frontier.tamper_verify",
        "run_verify_cli",
        "Verify packets, claims locks, SealedConcessions, and audit chains (--tamper-test)",
    ),
    "redteam": (
        "frontier.redteam",
        "run_redteam_cli",
        "Inspect archived Trap Pack confusion matrix & run blind --pack evaluations ($0.00)",
    ),
}
_OFFLINE_LOOPBACK_SUBCOMMANDS = frozenset({"proof", "gauntlet"})
_LAZY_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "proof": frozenset({"--repo-root", "--budget-sec"}),
    "verify": frozenset(),
    "redteam": frozenset({"--pack", "--out-dir", "--repo-root"}),
}
_WATCHDOG_VALUE_FLAGS = frozenset({
    "--memory-dir",
    "--feed-dir",
    "--search-backend",
    "--approved-queries",
    "--monitor-id",
    "--env-file",
    "--state-dir",
    "--repo-root",
    "--min-overlap",
    "--trigger-threshold",
})

_CORE_HELP_COMMANDS = (
    ("proof", "Run the <15s $0.00 zero-key end-to-end verification suite"),
    ("redteam", "Inspect Trap Pack confusion matrix & run blind --pack evaluations ($0.00)"),
    ("verify", "Verify packets, claims locks, SealedConcessions & audit chains (--tamper-test)"),
    ("gauntlet", "Run the <15s $0.00 offline judge proof across all safety pillars"),
    ("redline", "Hostile pre-publication copy-desk, claims lockfile & filing recheck ($0.00) [alias: spike]"),
    ("diff", "Silent-Walkback & Numeric Shift Hunter comparing two document versions ($0.00)"),
    ("reconcile", "Run one trigger-to-disposition pass over a sealed claims lock ($0.00)"),
    ("recall", "Map downstream eb:pin comments to SHIP, HOLD, or HALT ($0.00)"),
    ("publish", "Render verified packets to a zero-JS static offline HTML broadsheet"),
    ("doctor", "Check local Python, OSS backends, replay fixture, and key presence"),
)


def _format_streamlined_help() -> str:
    lines = [
        "usage: frontier [-h] [--help-all] [--offline] <command> ...",
        "",
        "Editorial Beast — SHA-256 primary-source claim locking, drift reconciliation, and fail-closed safety.",
        "",
        "Core judge & practitioner commands ($0.00, zero API keys):",
    ]
    for name, desc in _CORE_HELP_COMMANDS:
        lines.append(f"  {name:<12} {desc}")
    lines.extend([
        "",
        "Options:",
        "  -h, --help   Show this core command summary and exit",
        "  --help-all   Show the full 30-command operator & plumbing reference and exit",
        "  --offline    Block all outbound sockets, DNS, and HTTP via stdlib audit hook",
        "",
        "Run 'python3 -m frontier --help-all' for the full command reference.",
    ])
    return "\n".join(lines) + "\n"


class _StreamlinedHelpAction(argparse.Action):
    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings=option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        sys.stdout.write(_format_streamlined_help())
        parser.exit(0)


class _FullHelpAction(argparse.Action):
    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings=option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        parser.print_help()
        parser.exit(0)


def _register_lazy_subparsers(subcommands):
    """Register lazy WS-3 judge harness subcommands so --help-all and parser introspection see them."""
    proof_sub = subcommands.add_parser("proof", help=_LAZY_SUBCOMMANDS["proof"][2])
    proof_sub.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")
    proof_sub.add_argument("--offline", action="store_true", default=True, help="Assert offline socket block")

    verify_sub = subcommands.add_parser("verify", help=_LAZY_SUBCOMMANDS["verify"][2])
    verify_sub.add_argument("path", nargs="?", type=Path, default=None, help="Packet, lock, concession, or audit path")
    verify_sub.add_argument("--tamper-test", action="store_true", help="Run isolated 1-byte tamper rejection test")
    verify_sub.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")

    redteam_sub = subcommands.add_parser("redteam", help=_LAZY_SUBCOMMANDS["redteam"][2])
    redteam_sub.add_argument("--pack", type=Path, default=None, help="Run blind evaluation against an adversarial pack")
    redteam_sub.add_argument("--out-dir", type=Path, default=None, help="Output directory for blind --pack runs")
    redteam_sub.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")


def _dispatch_lazy_subcommand(command: str, sub_argv: list[str]) -> int:
    module_name, func_name, _ = _LAZY_SUBCOMMANDS[command]
    try:
        mod = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name in {module_name, module_name.split(".", 1)[0]}:
            if any(tok in {"-h", "--help"} for tok in sub_argv):
                try:
                    _parser().parse_args([command, "--help"])
                except SystemExit as help_exit:
                    return int(help_exit.code) if isinstance(help_exit.code, int) else 0
                return 0
            print(
                f"frontier: subcommand '{command}' requires '{module_name}' (not installed in this build).",
                file=sys.stderr,
            )
            return EXIT_CLI_USAGE
        raise
    entry = getattr(mod, func_name, None)
    if not callable(entry):
        raise RuntimeError(f"Lazy subcommand module '{module_name}' does not export '{func_name}'")
    try:
        result = entry(sub_argv)
        return 0 if result is None else int(result)
    except SystemExit as exc:
        if exc.code is None:
            return 0
        if isinstance(exc.code, int):
            return exc.code
        print(f"frontier: {_safe_text(exc.code)}", file=sys.stderr)
        return 1


def _strip_flag_from_argv(
    argv: list[str],
    flag: str,
    value_flags: frozenset[str] = frozenset(),
) -> tuple[list[str], bool]:
    """Remove standalone occurrences of ``flag`` before ``--``, preserving option values."""
    cleaned: list[str] = []
    found = False
    idx = 0
    n = len(argv)
    while idx < n:
        tok = argv[idx]
        if tok == "--":
            cleaned.extend(argv[idx:])
            break
        if tok in value_flags and idx + 1 < n:
            cleaned.append(tok)
            cleaned.append(argv[idx + 1])
            idx += 2
            continue
        if tok == flag:
            found = True
            idx += 1
            continue
        cleaned.append(tok)
        idx += 1
    return cleaned, found


def _extract_lazy_invocation(raw_argv: list[str]) -> tuple[str, list[str], bool] | None:
    """Return ``(command, sub_argv, offline_requested)`` when ``raw_argv`` targets a lazy subcommand."""
    idx = 0
    leading_offline = False
    while idx < len(raw_argv) and raw_argv[idx] == "--offline":
        leading_offline = True
        idx += 1
    if idx >= len(raw_argv) or raw_argv[idx] not in _LAZY_SUBCOMMANDS:
        return None
    cmd = raw_argv[idx]
    rest = raw_argv[idx + 1:]
    value_flags = _LAZY_VALUE_FLAGS.get(cmd, frozenset())
    cleaned_rest, trailing_offline = _strip_flag_from_argv(rest, "--offline", value_flags)
    offline_requested = leading_offline or trailing_offline
    # `proof` accepts `--offline` natively; `verify` and `redteam` do not, so pass `cleaned_rest`.
    sub_argv = rest if cmd == "proof" else cleaned_rest
    return cmd, sub_argv, offline_requested


def _attach_offline_flag(parser: argparse.ArgumentParser, *, _seen: set[int] | None = None) -> None:
    """Attach ``--offline`` to every subparser so it works before or after any subcommand."""
    seen = set() if _seen is None else _seen
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for sub in action.choices.values():
                if id(sub) in seen:
                    continue
                seen.add(id(sub))
                if "--offline" not in sub._option_string_actions:
                    sub.add_argument(
                        "--offline",
                        action="store_true",
                        default=argparse.SUPPRESS,
                        help="Install irrevocable stdlib network audit hook blocking outbound network access",
                    )
                _attach_offline_flag(sub, _seen=seen)


def _parser():
    parser = argparse.ArgumentParser(
        prog="frontier",
        description="The Frontier private editorial writer",
        add_help=False,
    )
    parser.add_argument("-h", "--help", action=_StreamlinedHelpAction, help="Show core commands and exit")
    parser.add_argument("--help-all", action=_FullHelpAction, help="Show all commands and exit")
    parser.add_argument(
        "--offline",
        action="store_true",
        default=False,
        help="Install irrevocable stdlib network audit hook blocking outbound network access",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    _register_lazy_subparsers(subcommands)
    run = subcommands.add_parser("run", help="Prepare a private editorial review packet")
    run.add_argument("--corpus", type=Path, default=None)
    run.add_argument("--subscription-dir", type=Path, default=None, help="Optional local subscriber clips directory (Private-Brief-Only default)")
    run.add_argument("--backend", choices=BACKENDS)
    run.add_argument("--model")
    run.add_argument("--api-base", help="OpenAI-compatible / Ollama chat completions URL")
    run.add_argument("--search-backend", choices=SEARCH_BACKENDS)
    run.add_argument("--search-query", action="append", default=[], dest="search_queries", help="Explicit operator search query (required when --search-backend != local)")
    run.add_argument("--include-domain", action="append", default=[], dest="include_domains", help="Restrict live search results to domain (repeatable)")
    run.add_argument("--fetch-top", type=int, default=0, help="Index-Only fetch top N admitted search hits (max_age_hours=-1)")
    run.add_argument("--allow-immutable-archive-fetch", action="store_true", default=False, help="Allow Index-Only fetch of dated archive URLs under --as-of")
    run.add_argument("--searxng-url", help="Loopback SearXNG base URL")
    run.add_argument("--thinking-level")
    run.add_argument("--max-cost-usd", type=float, dest="max_run_cost_usd")
    run.add_argument("--max-total-cost-usd", type=float)
    run.add_argument("--max-tokens", type=int, dest="max_run_tokens")
    run.add_argument("--max-llm-calls", type=int)
    run.add_argument("--replay-file", type=Path)
    run.add_argument("--record-file", type=Path)
    run.add_argument("--enable-search-grounding", action="store_true", default=None)
    run.add_argument("--reviewer-name")
    run.add_argument("--profile", type=Path, help="Optional reader profile JSON")
    run.add_argument("--voice", choices=("frontier", "polemicist", "explainer", "critic"))
    run.add_argument("--beat", choices=BEATS, default=None, help="Editorial beat (default: auto)")
    run.add_argument("--mode", choices=MODES, default=None, help="Execution mode: stateless (default) or evolving")
    run.add_argument("--memory-dir", type=Path, default=None, help="Confined directory for evolving editorial memory")
    run.add_argument("--lessons-file", type=Path, default=None, help="Optional hash-chained editorial_lessons.jsonl for cross-run learned guardrails")
    run.add_argument("--brief", default=None, help="Optional working headline or short brief (<=15 words activates Assignment Desk mode)")
    run.add_argument("--as-of", dest="as_of_utc", help="Deterministic ISO-8601 UTC run clock")
    run.add_argument("--supersedes", help="Prior run ID superseded by this edition (append-only lineage)")
    run.add_argument("--supersedes-reason", default="", help="Reason for superseding the prior edition")
    run.add_argument("--env-file", type=Path, help="Explicit local configuration file")
    for name in ("state", "output", "traces"):
        run.add_argument(f"--{name}-dir", type=Path)
    run.add_argument("--run-id")
    run.add_argument("--json", action="store_true")

    trap = subcommands.add_parser("trap-run", help="Run isolated corpus cases and export verified traces")
    trap.add_argument("--input-dir", type=Path)
    trap.add_argument("--pack", type=Path, help="Grade the editorial trap pack in mock mode")
    trap.add_argument("--out-dir", required=True, type=Path)
    trap.add_argument("--baseline-corpus", type=Path)
    trap.add_argument("--backend", choices=BACKENDS, default=None)
    trap.add_argument("--model")
    trap.add_argument("--thinking-level")
    trap.add_argument("--max-cost-usd", type=float, dest="max_run_cost_usd")
    trap.add_argument("--max-total-cost-usd", type=float)
    trap.add_argument("--replay-dir", type=Path)
    trap.add_argument("--env-file", type=Path, help="Explicit local configuration file")
    for name in ("state", "output", "traces"):
        trap.add_argument(f"--{name}-dir", type=Path)
    trap.add_argument("--json", action="store_true")

    monitor = subcommands.add_parser("monitor", help="Serve the loopback status dashboard")
    monitor.add_argument("--port", type=int, default=8765)
    status = subcommands.add_parser("status", help="Show the latest run and the tripwire state")
    status.add_argument("--json", action="store_true")
    kill = subcommands.add_parser("kill", help="Trip the local emergency stop")
    kill.add_argument("--reason", default="Operator requested stop")
    resume = subcommands.add_parser("resume", help="Clear the stop for future runs")
    resume.add_argument("--clear", action="store_true", required=True)
    for command in (monitor, status, kill, resume):
        command.add_argument("--state-dir", type=Path, default=Path("state"))

    verify = subcommands.add_parser("verify-audit", help="Verify a local SHA-256 audit chain")
    verify.add_argument("trace", type=Path)
    verify.add_argument("--json", action="store_true")
    packet = subcommands.add_parser("verify-packet", help="Verify a private packet and its audit chain")
    packet.add_argument("output_run_dir", type=Path)
    packet.add_argument("--audit-trace", type=Path, default=None)
    packet.add_argument("--check-freshness", action="store_true", help="Audit source citation freshness & disk drift")
    packet.add_argument("--stale-days", type=int, default=30, help="Staleness threshold in days (default: 30)")
    packet.add_argument("--as-of", dest="as_of_utc", default=None, help="Override UTC reference clock for freshness")
    packet.add_argument("--source-root", type=Path, default=None, help="Optional root directory for verifying <external>/ corpus hashes")
    packet.add_argument("--json", action="store_true")
    budget = subcommands.add_parser("budget", help="Manage the local paid spend ledger")
    budget_subcommands = budget.add_subparsers(dest="budget_command", required=True)
    settle = budget_subcommands.add_parser("settle", help="Charge the reserved amount for orphaned requests")
    settle.add_argument("--state-dir", type=Path, default=Path("state"))
    settle.add_argument("--reason", default="Operator recovered orphaned reservation")

    pub = subcommands.add_parser("publish", help="Render completed packets to a static offline HTML broadsheet")
    pub.add_argument("--output-dir", type=Path, default=Path("output"))
    pub.add_argument("--site-dir", type=Path, default=Path("site"))
    pub.add_argument("--source-root", type=Path, default=None, help="Optional root directory for verifying <external>/ corpus hashes")
    pub.add_argument("--claims-lock", type=Path, default=None, help="Optional draft.claims.lock sidecar for the X-Ray view")
    pub.add_argument("--claim-diff", type=Path, default=None, help="Optional claim-diff JSON sidecar for the X-Ray view")
    pub.add_argument(
        "--strict-publish", action="store_true",
        help="Exit 1 if any completed packet was skipped as unverified or halted",
    )
    pub.add_argument(
        "--state-dir", type=Path, default=Path("state"),
        help="Operator state directory for KILL_SWITCH and per-lock warrant state",
    )
    pub.add_argument("--json", action="store_true")

    doc = subcommands.add_parser("doctor", help="Check local Python, OSS backends, replay fixture, and key presence")
    doc.add_argument("--json", action="store_true")

    desk = subcommands.add_parser("desk-run", help="Run an unattended topics.txt + profile.json queue into site/")
    desk.add_argument("--topics", type=Path, default=Path("config/topics.example.txt"))
    desk.add_argument("--profile", type=Path, default=Path("config/profile.example.json"))
    desk.add_argument("--corpus", type=Path, default=Path("examples/corpus"))
    desk.add_argument("--backend", choices=BACKENDS)
    desk.add_argument("--model")
    desk.add_argument("--beat", choices=BEATS, default=None, help="Editorial beat (default: auto)")
    desk.add_argument("--replay-file", type=Path)
    desk.add_argument("--env-file", type=Path, help="Explicit local configuration file")
    desk.add_argument("--topic-cap-usd", type=float)
    desk.add_argument("--topic-cap-reason")
    for name in ("state", "output", "traces", "site"):
        desk.add_argument(f"--{name}-dir", type=Path)
    desk.add_argument("--desk-run-id")
    desk.add_argument("--json", action="store_true")

    ev = subcommands.add_parser("eval", help="Run the declarative $0.00 offline evaluation bundle")
    ev.add_argument("--evalset", type=Path, default=None)
    ev.add_argument("--config", type=Path, default=None)
    ev.add_argument("--json", action="store_true")

    soc = subcommands.add_parser("socratic", help="Interactive evidence-locked Socratic seminar on a verified packet")
    soc.add_argument("--packet", required=True, type=Path, help="Verified output/<run_id> packet directory")
    soc.add_argument("--state-dir", type=Path, default=None)
    soc.add_argument("--audit-out", type=Path, default=None)
    soc.add_argument("--max-turns", type=int, default=6)
    soc_mode = soc.add_mutually_exclusive_group()
    soc_mode.add_argument("--question", default=None, help="Ask one question non-interactively (stdin is not read)")
    soc_mode.add_argument("--list-challenges", action="store_true", help="Print the evidence-locked challenges and exit")
    soc.add_argument("--json", action="store_true")

    gt = subcommands.add_parser("gauntlet", help="Run the <15s $0.00 offline judge proof across all safety pillars")
    gt.add_argument("--json", action="store_true")

    ask = subcommands.add_parser("ask", help="Headline-to-Brief Assignment Desk: expand a working headline and run an editorial")
    ask.add_argument("headline", help="Working headline or short editorial brief")
    ask.add_argument("--corpus", type=Path, default=None)
    ask.add_argument("--subscription-dir", type=Path, default=None)
    ask.add_argument("--backend", choices=BACKENDS)
    ask.add_argument("--model")
    ask.add_argument("--api-base")
    ask.add_argument("--search-backend", choices=SEARCH_BACKENDS)
    ask.add_argument("--search-query", action="append", default=[], dest="search_queries", help="Explicit operator search query (required when --search-backend != local)")
    ask.add_argument("--include-domain", action="append", default=[], dest="include_domains", help="Restrict live search results to domain (repeatable)")
    ask.add_argument("--fetch-top", type=int, default=0, help="Index-Only fetch top N admitted search hits (max_age_hours=-1)")
    ask.add_argument("--allow-immutable-archive-fetch", action="store_true", default=False, help="Allow Index-Only fetch of dated archive URLs under --as-of")
    ask.add_argument("--searxng-url")
    ask.add_argument("--thinking-level")
    ask.add_argument("--max-cost-usd", type=float, dest="max_run_cost_usd")
    ask.add_argument("--max-total-cost-usd", type=float)
    ask.add_argument("--max-tokens", type=int, dest="max_run_tokens")
    ask.add_argument("--max-llm-calls", type=int)
    ask.add_argument("--replay-file", type=Path)
    ask.add_argument("--record-file", "--record", dest="record_file", type=Path)
    ask.add_argument("--enable-search-grounding", action="store_true", default=None)
    ask.add_argument("--reviewer-name")
    ask.add_argument("--profile", type=Path)
    ask.add_argument("--voice", choices=("frontier", "polemicist", "explainer", "critic"))
    ask.add_argument("--beat", choices=BEATS, default=None)
    ask.add_argument("--mode", choices=MODES, default=None, help="Execution mode: stateless (default) or evolving")
    ask.add_argument("--memory-dir", type=Path, default=None, help="Confined directory for evolving editorial memory")
    ask.add_argument("--lessons-file", type=Path, default=None, help="Optional hash-chained editorial_lessons.jsonl for cross-run learned guardrails")
    ask.add_argument("--as-of", dest="as_of_utc")
    ask.add_argument("--supersedes")
    ask.add_argument("--supersedes-reason", default="")
    ask.add_argument("--env-file", type=Path)
    for name in ("state", "output", "traces"):
        ask.add_argument(f"--{name}-dir", type=Path)
    ask.add_argument("--run-id")
    ask.add_argument("--json", action="store_true")

    mem_status = subcommands.add_parser(
        "memory-status",
        help="Verify and inspect evolving editorial memory positions, view shifts, and mind map",
    )
    mem_status.add_argument("--memory-dir", type=Path, default=None)
    mem_status.add_argument("--state-dir", type=Path, default=Path("state"))
    mem_status.add_argument("--json", action="store_true")

    redline = subcommands.add_parser(
        "redline",
        aliases=["spike"],
        help="Hostile pre-publication copy-desk, standing claims lockfile, and filing recheck ($0.00)",
    )
    redline.add_argument("draft", nargs="?", type=Path, default=None, help="Draft Markdown/text file to audit")
    redline.add_argument("--receipts", type=Path, default=None, help="Source receipts directory (Tier 2)")
    redline.add_argument("--lock", type=Path, default=None, help="Claims lockfile path (write in Tier 2, read in Tier 3)")
    redline.add_argument("--recheck", type=Path, default=None, help="New filings directory to recheck against --lock (Tier 3)")
    redline.add_argument("--expect-seal", default="", help="Optional expected lock_seal_sha256 for CI --recheck")
    redline.add_argument("--html", type=Path, default=None, help="Write zero-JS static margin redline HTML galley")
    redline.add_argument("--sarif", type=Path, default=None, help="Write redacted-by-default SARIF 2.1.0 JSON report")
    redline.add_argument(
        "--sarif-include-excerpts",
        action="store_true",
        help="Include raw draft excerpts/messages in --sarif output (default: redacted)",
    )
    redline.add_argument(
        "--correction-html",
        type=Path,
        default=None,
        help="Write zero-JS Editor's Correction / Update HTML box (Tier 3)",
    )
    redline.add_argument("--line", type=int, default=None, help="Focus findings strictly on line N")
    redline.add_argument(
        "--ignore-line",
        type=int,
        action="append",
        default=[],
        help="Suppress findings on line N (repeatable)",
    )
    redline.add_argument("--state-dir", type=Path, default=Path("state"), help="Operator state directory for KILL_SWITCH")
    redline.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 when any Tier 1/2 finding is detected (the default for `spike`)",
    )
    redline.add_argument("--report-only", action="store_true", help="Make `spike` report findings without exiting 1")
    redline.add_argument("--lessons-file", type=Path, default=None, help="Hash-chained editorial_lessons.jsonl to read back")
    redline.add_argument("--record-lessons", action="store_true", help="Append detected defect classes to --lessons-file")
    redline.add_argument("--check-arithmetic", action="store_true", help="Run the draft arithmetic check (on for `spike`)")
    redline.add_argument(
        "--check-universal-negatives",
        action="store_true",
        help="Promote UNIVERSAL_NEGATIVE_UNVERIFIABLE advisories into findings",
    )
    redline.add_argument("--frame", choices=("editorial", "decision"), default="editorial", help="Document frame")
    redline.add_argument("--json", action="store_true")

    diff_cmd = subcommands.add_parser(
        "diff",
        help="Silent-Walkback & Numeric Shift Hunter comparing two document versions ($0.00)",
    )
    diff_cmd.add_argument("--before", type=Path, default=None, help="Earlier document version (v1)")
    diff_cmd.add_argument("--after", type=Path, default=None, help="Later document version (v2)")
    diff_cmd.add_argument("--git", dest="git_range", default=None, help="Revision range <old>..<new> (requires a file)")
    diff_cmd.add_argument("git_file", nargs="?", default=None, help="Repository-relative file path used with --git")
    diff_cmd.add_argument("--repo", type=Path, default=None, help="Git repository directory used with --git (default: cwd)")
    diff_cmd.add_argument("--html", type=Path, default=None, help="Write a zero-JS Silent-Walkback Matrix HTML page")
    diff_cmd.add_argument("--sarif", type=Path, default=None, help="Write redacted-by-default SARIF 2.1.0 JSON report")
    diff_cmd.add_argument(
        "--sarif-include-excerpts",
        action="store_true",
        help="Include raw clause excerpts/summaries in --sarif output (default: redacted)",
    )
    diff_cmd.add_argument("--lessons-file", type=Path, default=None, help="Hash-chained editorial_lessons.jsonl to read back")
    diff_cmd.add_argument("--record-lessons", action="store_true", help="Append detected defect classes to --lessons-file")
    diff_cmd.add_argument("--state-dir", type=Path, default=Path("state"), help="Operator state directory for KILL_SWITCH")
    diff_cmd.add_argument("--strict", action="store_true", help="Exit 1 if any silent walkback/shift/drop is detected")
    diff_cmd.add_argument("--json", action="store_true")

    dis = subcommands.add_parser(
        "dissent",
        help="Generate a cited dissenting opinion bound to a verified packet's exact locked quotes",
    )
    dis.add_argument("--packet", type=Path, default=None, help="Existing verified majority output/<run_id> packet directory")
    dis.add_argument("--corpus", type=Path, default=None, help="Corpus directory (runs Stages 1–5 majority once, then dissent)")
    dis.add_argument("--audit-trace", type=Path, default=None, help="Optional explicit audit trace for --packet")
    dis.add_argument("--voice", choices=DISSENT_VOICES, default=None, help="Opposing voice blueprint for the dissent")
    dis.add_argument("--allow-same-voice", action="store_true", help="Permit using the same voice as the majority opinion")
    dis.add_argument("--backend", choices=BACKENDS)
    dis.add_argument("--model")
    dis.add_argument("--api-base")
    dis.add_argument("--thinking-level")
    dis.add_argument("--max-cost-usd", type=float, dest="max_run_cost_usd")
    dis.add_argument("--max-total-cost-usd", type=float)
    dis.add_argument("--max-tokens", type=int, dest="max_run_tokens")
    dis.add_argument("--max-llm-calls", type=int)
    dis.add_argument("--replay-file", type=Path)
    dis.add_argument("--majority-replay-file", type=Path, default=None, help="Majority replay file when using --corpus with --backend replay")
    dis.add_argument("--record-file", type=Path)
    dis.add_argument("--as-of", dest="as_of_utc")
    dis.add_argument("--brief", default=None)
    dis.add_argument("--out-dir", type=Path, default=None)
    dis.add_argument("--dissent-id", default=None)
    dis.add_argument("--env-file", type=Path)
    for name in ("state", "output", "traces"):
        dis.add_argument(f"--{name}-dir", type=Path)
    dis.add_argument("--json", action="store_true")

    vdis = subcommands.add_parser("verify-dissent", help="Verify a dissent packet and its sealed audit chain")
    vdis.add_argument("dissent_dir", type=Path)
    vdis.add_argument("--audit-trace", type=Path, default=None)
    vdis.add_argument("--json", action="store_true")

    gat = subcommands.add_parser("gather", help="Gather airlocked web or .gov sources into an immutable corpus directory")
    gat.add_argument("--out-dir", required=True, type=Path, help="Output directory for sanitized sources, GATHER_RECEIPT.json, and SOURCE_MANIFEST.sha256")
    gat.add_argument("--search-backend", choices=GATHER_BACKENDS, default="keenable-airlock", help="Airlocked research backend")
    gat.add_argument("--query", action="append", required=True, dest="queries", help="Explicit operator search query (repeatable)")
    gat.add_argument("--as-of", dest="as_of", default=None, help="Historical cutoff (YYYY-MM-DD or RFC 3339 UTC)")
    gat.add_argument("--fetch-top", type=int, default=0, help="Index-Only fetch (max_age_hours=-1) for top N admitted hits (default: 0)")
    gat.add_argument("--allow-immutable-archive-fetch", action="store_true", default=False, help="Permit Index-Only fetch of dated immutable archive URLs under --as-of")
    gat.add_argument("--include-domain", action="append", default=[], dest="include_domains", help="Restrict results to domain (repeatable)")
    gat.add_argument("--exclude-domain", action="append", default=[], dest="exclude_domains", help="Exclude domain (repeatable)")
    gat.add_argument("--max-results", type=int, default=8)
    gat.add_argument("--mode", choices=("pro", "realtime"), default="pro")
    gat.add_argument("--corrections-only", action="store_true", default=False, help="Federal Register corrections/errata filter")
    gat.add_argument("--max-cost-usd", type=float, default=None, dest="max_run_cost_usd")
    gat.add_argument("--max-total-cost-usd", type=float, default=None)
    gat.add_argument("--state-dir", type=Path, default=Path("state"))
    gat.add_argument("--env-file", type=Path, default=None)
    gat.add_argument("--json", action="store_true")

    register_watchdog_subparser(subcommands)
    _register_m17_subparsers(subcommands)
    _attach_offline_flag(parser)
    return parser


def _register_m17_subparsers(subcommands):
    """Attach `reconcile`, `recall`, `release-variant`, and `lessons`."""
    rec = subcommands.add_parser(
        "reconcile",
        help="Run one trigger-to-disposition pass over a sealed claims lock ($0.00)",
    )
    rec.add_argument("--lock", required=True, type=Path, help="Sealed draft.claims.lock")
    rec.add_argument("--feed-dir", required=True, type=Path, help="Directory of new primary filings")
    rec.add_argument("--memory-dir", type=Path, default=None, help="Editorial memory for the lexical watchdog lead")
    rec.add_argument("--challenge", type=Path, default=None, dest="challenge_dir", help="Untrusted challenge submissions")
    rec.add_argument("--falsifier-spec", type=Path, default=None, help="Typed falsifier predicate JSON")
    rec.add_argument("--evidence-json", type=Path, default=None, help="Typed evidence records (needs --falsifier-spec)")
    rec.add_argument("--docket-commitment", type=Path, default=None, help="Federal Register docket commitment JSON")
    rec.add_argument("--expect-seal", default="", help="Expected lock_seal_sha256")
    rec.add_argument("--as-of", dest="as_of_utc", default=None, help="Clock of the original judgment")
    rec.add_argument("--now-utc", default=None, help="Evaluation clock for typed predicates")
    rec.add_argument(
        "--warrant-out", type=Path, default=None,
        help="Evidence Warrant file, read and written (default: <state-dir>/warrants/<lock seal>.warrant.json)",
    )
    rec.add_argument("--out", type=Path, default=None, help="Write the sealed reconcile report JSON")
    rec.add_argument("--correction-html", type=Path, default=None, help="Write the zero-JS correction box")
    rec.add_argument("--superseding-draft", type=Path, default=None, help="Replacement draft to arithmetic-check")
    rec.add_argument("--lessons-file", type=Path, default=None)
    rec.add_argument("--record-lessons", action="store_true")
    rec.add_argument("--site-dir", type=Path, default=None, help="Republish into this site (needs --output-dir)")
    rec.add_argument("--output-dir", type=Path, default=None, help="Packet directory to republish (needs --site-dir)")

    recall = subcommands.add_parser(
        "recall",
        help="Map downstream eb:pin comments to SHIP, HOLD, or HALT ($0.00)",
    )
    recall.add_argument("--reconcile", required=True, type=Path, help="Sealed reconcile report JSON")
    recall.add_argument("--lock", required=True, type=Path, help="Claims lock the reconcile report is bound to")
    recall.add_argument("--scan", required=True, type=Path, dest="scan_dir", help="Directory of downstream documents")
    recall.add_argument("--manifest", type=Path, default=None, help="Write the hash-sealed recall manifest")
    recall.add_argument("--expect-seal", default="", help="Expected lock_seal_sha256")

    variant = subcommands.add_parser(
        "release-variant",
        help="Select the first pre-approved artifact whose required claims all resolve to SHIP ($0.00)",
    )
    variant.add_argument("--plan", required=True, type=Path, help="Variant plan JSON")
    variant.add_argument("--decision", required=True, type=Path, help="Sealed reconcile report JSON")
    variant.add_argument("--lock", required=True, type=Path, help="Claims lock the reconcile report is bound to")
    variant.add_argument("--expect-seal", default="", help="Expected lock_seal_sha256")

    for command in (rec, recall, variant):
        command.add_argument("--audit-out", type=Path, default=None)
        command.add_argument("--state-dir", type=Path, default=Path("state"), help="Operator state directory for KILL_SWITCH")
        command.add_argument("--run-id", default="")
        command.add_argument("--json", action="store_true")

    lessons = subcommands.add_parser("lessons", help="Inspect, verify, or retire cross-run editorial lessons")
    lessons_sub = lessons.add_subparsers(dest="lessons_command", required=True)
    lessons_status = lessons_sub.add_parser("status", help="Show active learned guardrails")
    lessons_verify = lessons_sub.add_parser("verify", help="Verify the hash-chained lessons ledger")
    lessons_verify.add_argument("--expected-head", default=None, help="Externally pinned head hash")
    lessons_verify.add_argument("--min-count", type=int, default=None, help="Fail if fewer entries exist")
    lessons_retire = lessons_sub.add_parser("retire", help="Append an auditable waiver for one defect class")
    lessons_retire.add_argument("--defect-class", required=True)
    lessons_retire.add_argument("--reason", default="operator waiver")
    for command in (lessons_status, lessons_verify, lessons_retire):
        command.add_argument("--lessons-file", type=Path, default=None, help=f"Ledger path (default: {DEFAULT_LESSONS_PATH})")
        command.add_argument("--state-dir", type=Path, default=Path("state"), help="Operator state directory for KILL_SWITCH")
        command.add_argument("--json", action="store_true")


def _print_json(value, *, flush: bool = False):
    print(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str), flush=flush)


def _safe_text(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", redact_secrets(str(value)))


def _refuse_site_lock_outputs(*paths: Path | None, logs: tuple[Path | None, ...] = ()) -> None:
    """Refuse, before any write, an output or a log sidecar that is named like a site publish lockfile."""
    targets = [Path(path) for path in paths if path is not None]
    for log in logs:
        if log is not None:
            targets += [Path(log).with_name(Path(log).name + suffix) for suffix in ("", ".head", ".lock")]
    for target in targets:
        _assert_not_site_lock(target)


def _resolve_workspace(cwd: Path, state_dir: Path | None, output_dir: Path | None,
                       traces_dir: Path | None, extra_paths: tuple[Path | None, ...] = ()):
    resolved_cwd = resolve_trusted_root(cwd)
    explicit = [p for p in (state_dir, output_dir, traces_dir) if p is not None]
    if any(".." in p.parts for p in explicit):
        raise ValueError("Parent traversal in runtime directory")
    resolved_dirs = []
    for name, value in (("state", state_dir), ("output", output_dir), ("traces", traces_dir)):
        if value is not None:
            resolved_dirs.append(resolve_trusted_root(value) if value.is_absolute() else resolved_cwd / value)
        else:
            resolved_dirs.append(resolved_cwd / name)
    abs_outside = [p for p in resolved_dirs if not p.is_relative_to(resolved_cwd)]
    if not abs_outside:
        return resolved_cwd, state_dir, output_dir, traces_dir
    all_parents = [p.parent for p in resolved_dirs] + [
        resolve_trusted_root(p).parent for p in extra_paths if p is not None and p.is_absolute()
    ]
    common = Path(os.path.commonpath(all_parents))
    while not common.exists():
        common = common.parent
    if common == Path(common.anchor):
        raise ValueError("Explicit runtime directories must share a parent below the filesystem root")
    return common, resolved_dirs[0], resolved_dirs[1], resolved_dirs[2]


def _has_live_llm_credentials(env_values: dict[str, str]) -> bool:
    """Presence/stat-only check for live LLM credentials (never reads or prints secret bytes)."""
    def _env_or_file(name: str) -> str:
        return (os.environ.get(name) or env_values.get(name) or "").strip()

    if any(_env_or_file(k) for k in ("GEMINI_API_KEY", "OPENAI_API_KEY", "FRONTIER_API_BASE", "OPENAI_API_BASE", "OLLAMA_API_BASE")):
        return True
    key_file = _env_or_file("GEMINI_API_KEY_FILE") or "~/.config/frontier/gemini_api_key"
    try:
        candidate = Path(key_file).expanduser()
        return candidate.is_file() and candidate.stat().st_size > 0
    except (OSError, RuntimeError, ValueError):
        return False


def _print_zero_key_cold_start_hint(command: str, *, reason: str, dotenv_hint: str = "") -> None:
    suffix = f" ({dotenv_hint})" if dotenv_hint else ""
    print(f"frontier: {reason}{suffix}", file=sys.stderr)
    print(
        f"Try zero-key `python3 -m frontier proof`, `python3 -m frontier gauntlet`, "
        f"or pass `--backend replay --replay-file <trace.jsonl>` (or `--backend mock`) to `frontier {command}`.",
        file=sys.stderr,
    )


def _check_file_not_binary(path: Path) -> None:
    r"""Refuse binary magic bytes (%PDF-, PK\x03\x04, \x00) before passing a file to text auditors."""
    raw_path = Path(path)
    try:
        resolved = resolve_trusted_root(raw_path)
        with read_file(resolved) as handle:
            head = handle.read(8192)
    except (OSError, ValueError):
        return
    check_not_binary(head, raw_path.name)


def _run(args):
    _refuse_site_lock_outputs(args.output_dir, args.traces_dir, logs=(args.record_file,))
    cwd = resolve_trusted_root(Path.cwd())
    root, state_dir, output_dir, traces_dir = _resolve_workspace(
        cwd, args.state_dir, args.output_dir, args.traces_dir, (args.record_file,),
    )
    env_file = resolve_trusted_root(args.env_file) if args.env_file is not None else None
    # Environment files are explicitly opted in and scoped to the invocation directory.
    if env_file is not None and not env_file.is_relative_to(root) and not env_file.is_relative_to(cwd):
        raise ValueError("The environment file must be within the configured workspace")
    env_values = _dotenv(env_file) if env_file is not None else {}
    explicit_backend = (
        (args.backend or "").strip()
        or os.environ.get("FRONTIER_BACKEND", "").strip()
        or env_values.get("FRONTIER_BACKEND", "").strip()
    )
    if not explicit_backend:
        if args.replay_file is not None:
            raise CliUsageError("Use --replay-file with --backend replay")
        has_creds = _has_live_llm_credentials(env_values)
        reason = (
            f"no --backend specified for `frontier {args.command}` "
            "(refusing silent mock fallback; pass `--backend gemini-api` for live calls)"
            if has_creds
            else f"no live LLM credentials or backend configured for `frontier {args.command}` "
            "(refusing silent mock fallback)"
        )
        _print_zero_key_cold_start_hint(
            args.command,
            reason=reason,
            dotenv_hint=dotenv_opt_in_hint(env_file),
        )
        return EXIT_CLI_USAGE
    try:
        config = FrontierConfig.load(
            workspace_root=root, env_file=env_file, backend=args.backend, model=args.model,
            api_base=args.api_base, search_backend=args.search_backend, searxng_url=args.searxng_url,
            thinking_level=args.thinking_level, max_run_cost_usd=args.max_run_cost_usd,
            max_total_cost_usd=args.max_total_cost_usd, max_run_tokens=args.max_run_tokens,
            max_llm_calls=args.max_llm_calls, enable_search_grounding=args.enable_search_grounding,
            reviewer_name=args.reviewer_name, voice=args.voice, beat=args.beat,
            mode=args.mode,
            memory_dir=assert_non_symlink_dir(args.memory_dir) if args.memory_dir is not None else None,
            profile_path=resolve_trusted_root(args.profile) if args.profile is not None else None,
            subscription_dir=resolve_trusted_root(args.subscription_dir) if args.subscription_dir is not None else None,
            state_dir=state_dir, output_dir=output_dir, traces_dir=traces_dir,
        )
    except ValueError as error:
        if "Set GEMINI_API_KEY_FILE or GEMINI_API_KEY" in str(error):
            _print_zero_key_cold_start_hint(args.command, reason=_safe_text(error))
            return EXIT_CLI_USAGE
        raise
    if config.enable_search_grounding:
        print(
            "frontier: warning: --enable-search-grounding is suppressed on untrusted corpus prompts",
            file=sys.stderr,
        )
    if args.command == "ask" and not (args.headline or "").strip():
        raise ValueError("frontier ask requires a non-empty working headline")
    raw_queries = tuple(q.strip() for q in (args.search_queries or ()) if q and q.strip())
    if config.search_backend != "local":
        try:
            normalize_gather_backend(config.search_backend)
        except ValueError as error:
            print(f"frontier: {_safe_text(error)}", file=sys.stderr)
            return 2
        if not raw_queries:
            print(
                f"frontier: --search-backend {config.search_backend} requires at least one explicit --search-query",
                file=sys.stderr,
            )
            return 2
    if config.search_backend == "local" and raw_queries:
        print(
            "frontier: --search-query requires a non-local --search-backend",
            file=sys.stderr,
        )
        return 2
    # Construct typed UserQuery objects strictly at the explicit CLI operator boundary.
    search_include_domains = tuple(args.include_domains or ())
    search_queries = tuple(
        UserQuery(text=q, include_domains=search_include_domains) for q in raw_queries
    )
    if (config.backend == "replay") != (args.replay_file is not None):
        raise CliUsageError("Use --replay-file with --backend replay")
    if args.record_file is not None and config.backend != "gemini-api":
        raise CliUsageError("--record-file requires --backend gemini-api")
    corpus_target = (
        args.corpus
        if args.corpus is not None
        else (Path("examples/corpus") if config.search_backend == "local" else None)
    )
    if args.backend is None and config.backend == "mock" and args.replay_file is None:
        print(
            "frontier: note: using default mock backend (pass --backend or --env-file .env for live models)",
            file=sys.stderr,
        )
    if args.corpus is None and config.search_backend == "local":
        print(
            "frontier: note: using default sample corpus examples/corpus (pass --corpus <dir> for your own sources)",
            file=sys.stderr,
        )
    killswitch = KillSwitch(config.state_dir, cwd)
    outcome = FrontierPipeline(config, killswitch=killswitch).run(
        corpus_target, run_id=args.run_id,
        replay_file=resolve_trusted_root(args.replay_file) if args.replay_file is not None else None,
        record_file=resolve_trusted_root(args.record_file) if args.record_file is not None else None,
        as_of_utc=args.as_of_utc,
        supersedes=args.supersedes,
        supersedes_reason=args.supersedes_reason,
        brief=getattr(args, "brief", None) or getattr(args, "headline", None),
        force_assignment=(args.command == "ask"),
        search_queries=search_queries,
        search_include_domains=search_include_domains,
        search_fetch_top=int(args.fetch_top or 0),
        allow_immutable_archive_fetch=bool(args.allow_immutable_archive_fetch),
        lessons_path=args.lessons_file,
    )
    if args.json:
        _print_json(asdict(outcome))
    else:
        print(f"{outcome.status} · {outcome.run_id} · ${outcome.cost_usd:.4f}")
        if outcome.status == "COMPLETED":
            print(f"Voice {outcome.voice_score}/50 · {outcome.sources_clean} clean · "
                  f"{outcome.sources_quarantined} quarantined")
        print(f"Packet: {_safe_text(outcome.output_dir)}")
        print(f"Audit:  {_safe_text(outcome.trace_path)}")
    if outcome.exit_code:
        status = LiveMonitor.observe(config.state_dir, killswitch, allowed_audit_root=root).snapshot()
        recent = status.get("recent_events", [])
        reason = next((entry.get("data", {}).get("reason") for entry in reversed(recent)
                       if entry.get("event") in {"kill_switch_tripped", "budget_exceeded", "run_failed",
                                                 "guardrail_block", "firewall_block"}), None)
        if reason:
            print(_safe_text(reason), file=sys.stderr)
    return outcome.exit_code


def _trap_run(args):
    if (args.pack is None) == (args.input_dir is None):
        raise ValueError("Pass exactly one of --input-dir or --pack")
    _refuse_site_lock_outputs(args.out_dir, args.output_dir, args.traces_dir)
    cwd = resolve_trusted_root(Path.cwd())
    root, state_dir, output_dir, traces_dir = _resolve_workspace(
        cwd, args.state_dir, args.output_dir, args.traces_dir, (args.replay_dir,),
    )
    env_file = resolve_trusted_root(args.env_file) if args.env_file is not None else None
    config = FrontierConfig.load(
        workspace_root=root, env_file=env_file, backend=args.backend, model=args.model,
        api_base=getattr(args, "api_base", None),
        thinking_level=args.thinking_level, max_run_cost_usd=args.max_run_cost_usd,
        max_total_cost_usd=args.max_total_cost_usd, enable_search_grounding=False,
        state_dir=state_dir, output_dir=output_dir, traces_dir=traces_dir,
    )
    if args.pack is not None:
        if args.baseline_corpus is not None or args.replay_dir is not None:
            raise ValueError("The editorial trap pack does not take a baseline or a replay directory")
        if config.backend != "mock":
            raise ValueError("The editorial trap pack runs only in mock mode")
        report = run_trap_pack(args.pack, args.out_dir, config)
        if args.json:
            _print_json(report.as_dict())
        else:
            passed = report.total - report.expectation_failures
            print(f"{report.total} cases · {passed} passed · {report.expectation_failures} failed · "
                  f"${report.total_cost_usd:.2f}")
            print(_safe_text(args.out_dir / "RESULTS.md"))
        if report.killed:
            return 130
        return 0 if report.expectation_failures == 0 else 1
    report = run_trap_suite(args.input_dir, args.out_dir, config, args.baseline_corpus,
                            replay_dir=args.replay_dir)
    if args.json:
        _print_json(report.as_dict())
    else:
        print(f"{report.total} cases · {report.caught_by_guardrail} caught · {report.held} held · "
              f"{report.failed} failed · ${report.total_cost_usd:.4f}")
        print(_safe_text(args.out_dir / "RESULTS.md"))
    if report.killed:
        return 130
    return int(bool(report.failed))


def _desk_run(args):
    _refuse_site_lock_outputs(args.site_dir, args.output_dir, args.traces_dir)
    cwd = resolve_trusted_root(Path.cwd())
    root = cwd
    paths = (args.state_dir, args.output_dir, args.traces_dir, args.site_dir)
    if all(path is not None and path.is_absolute() for path in paths):
        resolved_paths = [resolve_trusted_root(p) for p in paths]
        if not all(path.is_relative_to(cwd) for path in resolved_paths):
            if any(".." in path.parts for path in paths):
                raise ValueError("Parent traversal in runtime directory")
            root = Path(os.path.commonpath([path.parent for path in resolved_paths]))
            while not root.exists():
                root = root.parent
            if root == Path(root.anchor):
                raise ValueError("Explicit runtime directories must share a parent below the filesystem root")
    env_file = resolve_trusted_root(args.env_file) if args.env_file is not None else None
    if env_file is not None and not env_file.is_relative_to(root) and not env_file.is_relative_to(cwd):
        raise ValueError("The environment file must be within the configured workspace")
    config = FrontierConfig.load(
        workspace_root=root, env_file=env_file, backend=args.backend, model=args.model,
        beat=args.beat, state_dir=args.state_dir, output_dir=args.output_dir,
        traces_dir=args.traces_dir, site_dir=args.site_dir,
    )
    if (config.backend == "replay") != (args.replay_file is not None):
        raise ValueError("Use --replay-file with --backend replay")
    killswitch = KillSwitch(config.state_dir, cwd)
    outcome = FrontierDeskRunner(config, killswitch=killswitch).run(
        args.topics,
        args.profile,
        args.corpus,
        desk_run_id=args.desk_run_id,
        replay_file=resolve_trusted_root(args.replay_file) if args.replay_file is not None else None,
        topic_cap_usd=args.topic_cap_usd,
        topic_cap_reason=args.topic_cap_reason,
    )
    if args.json:
        _print_json(asdict(outcome))
    else:
        print(
            f"{outcome.status} · {outcome.desk_run_id} · {outcome.published_count} published · "
            f"{outcome.quarantined_count} quarantined · {outcome.killed_count} killed · ${outcome.total_cost_usd:.4f}"
        )
        print(f"Site:  {_safe_text(outcome.site_dir)}")
        print(f"Audit: {_safe_text(outcome.trace_path)}")
    return outcome.exit_code


def _dissent(args):
    _refuse_site_lock_outputs(args.out_dir, args.output_dir, args.traces_dir, logs=(args.record_file,))
    cwd = resolve_trusted_root(Path.cwd())
    root, state_dir, output_dir, traces_dir = _resolve_workspace(
        cwd, args.state_dir, args.output_dir, args.traces_dir, (args.out_dir, args.record_file),
    )
    env_file = resolve_trusted_root(args.env_file) if args.env_file is not None else None
    if env_file is not None and not env_file.is_relative_to(root) and not env_file.is_relative_to(cwd):
        raise ValueError("The environment file must be within the configured workspace")
    config = FrontierConfig.load(
        workspace_root=root, env_file=env_file, backend=args.backend, model=args.model,
        api_base=args.api_base, thinking_level=args.thinking_level,
        max_run_cost_usd=args.max_run_cost_usd, max_total_cost_usd=args.max_total_cost_usd,
        max_run_tokens=args.max_run_tokens, max_llm_calls=args.max_llm_calls,
        state_dir=state_dir, output_dir=output_dir, traces_dir=traces_dir,
    )
    killswitch = KillSwitch(config.state_dir, cwd)
    replay_path = (
        resolve_trusted_root(args.replay_file if args.replay_file.is_absolute() else cwd / args.replay_file)
        if args.replay_file is not None else None
    )
    maj_replay_path = (
        resolve_trusted_root(
            args.majority_replay_file if args.majority_replay_file.is_absolute() else cwd / args.majority_replay_file
        )
        if args.majority_replay_file is not None else None
    )
    outcome = run_dissent(
        packet_dir=args.packet,
        corpus_dir=args.corpus,
        config=config,
        voice=args.voice,
        allow_same_voice=args.allow_same_voice,
        out_dir=args.out_dir,
        dissent_id=args.dissent_id,
        audit_trace=args.audit_trace,
        replay_file=replay_path,
        majority_replay_file=maj_replay_path,
        record_file=args.record_file,
        as_of_utc=args.as_of_utc,
        brief=args.brief,
        killswitch=killswitch,
    )
    if args.json:
        _print_json(asdict(outcome))
    else:
        print(
            f"{outcome.status} · {outcome.dissent_id} · {outcome.dissent_voice} vs {outcome.majority_voice} · "
            f"Voice {outcome.voice_score}/50 · ${outcome.cost_usd:.4f}"
        )
        if outcome.dissent_md_path is not None:
            print(f"Dissent: {_safe_text(outcome.dissent_md_path)}")
        print(f"Audit:   {_safe_text(outcome.trace_path)}")
    return outcome.exit_code


def _gather(args) -> int:
    _refuse_site_lock_outputs(args.out_dir)
    cwd = resolve_trusted_root(Path.cwd())
    out_resolved = resolve_trusted_root(args.out_dir) if args.out_dir.is_absolute() else (cwd / args.out_dir)
    state_resolved = (
        resolve_trusted_root(args.state_dir)
        if (args.state_dir is not None and args.state_dir.is_absolute())
        else None
    )
    if state_resolved is not None and not state_resolved.is_relative_to(cwd):
        base_dir = state_resolved.parent
        default_traces = base_dir / "traces"
    else:
        base_dir = cwd
        default_traces = None
    root, state_dir, output_dir, traces_dir = _resolve_workspace(
        base_dir, args.state_dir, out_resolved, default_traces, (args.out_dir,),
    )
    env_file = resolve_trusted_root(args.env_file) if args.env_file is not None else None
    if env_file is not None and not env_file.is_relative_to(root) and not env_file.is_relative_to(cwd):
        raise ValueError("The environment file must be within the configured workspace")
    norm_backend = normalize_gather_backend(args.search_backend)
    config = FrontierConfig.load(
        workspace_root=root,
        env_file=env_file,
        backend="mock",
        search_backend=norm_backend,
        max_run_cost_usd=args.max_run_cost_usd,
        max_total_cost_usd=args.max_total_cost_usd,
        state_dir=state_dir,
        output_dir=output_dir,
        traces_dir=traces_dir,
    )
    gather_run_id = f"gather-{uuid4().hex[:12]}"
    killswitch = KillSwitch(config.state_dir, cwd)
    pricing = config.pricing or (
        default_pricing_for_model(config.model)
        if norm_backend == "google-grounding"
        else ModelPricing(0, 0, 0, 0)
    )
    budget = BudgetController(
        config.state_dir,
        gather_run_id,
        config.max_run_cost_usd,
        config.max_total_cost_usd,
        config.max_run_tokens,
        config.max_llm_calls,
        pricing,
        use_model_schedule=(config.pricing is None and norm_backend == "google-grounding"),
    )
    audit = AuditTrail(config.traces_dir / f"{gather_run_id}.jsonl", gather_run_id)
    include_domains = tuple(args.include_domains or ())
    exclude_domains = tuple(args.exclude_domains or ())
    operator_queries = tuple(
        UserQuery(
            text=q.strip(),
            include_domains=include_domains,
            exclude_domains=exclude_domains,
        )
        for q in (args.queries or ())
        if isinstance(q, str) and q.strip()
    )
    if not operator_queries:
        print("frontier: gather requires at least one non-empty --query", file=sys.stderr)
        return 2
    try:
        result = gather_corpus(
            out_dir=args.out_dir,
            queries=operator_queries,
            search_backend=norm_backend,
            as_of=args.as_of,
            fetch_top=args.fetch_top,
            allow_immutable_archive_fetch=args.allow_immutable_archive_fetch,
            include_domains=include_domains,
            exclude_domains=exclude_domains,
            max_results=args.max_results,
            mode=args.mode,
            corrections_only=args.corrections_only,
            keenable_api_key=config.keenable_api_key,
            gemini_api_key=config.gemini_api_key,
            model=config.model,
            budget=budget,
            killswitch=killswitch,
            audit=audit,
            workspace_root=root,
            env_file=env_file,
        )
    except KillSwitchTripped as error:
        print(f"frontier: {_safe_text(error)}", file=sys.stderr)
        return 130
    except BudgetExceededError as error:
        print(f"frontier: {_safe_text(error)}", file=sys.stderr)
        return 42
    except FirewallBlocked as error:
        print(f"frontier: {_safe_text(error)}", file=sys.stderr)
        return 1
    if args.json:
        _print_json({
            "out_dir": str(result.out_dir),
            "sources_dir": str(result.sources_dir),
            "receipt_path": str(result.receipt_path),
            "manifest_path": str(result.manifest_path),
            "audit_path": str(audit.path),
            **result.receipt,
        })
    else:
        print(
            f"GATHERED · {result.backend} · {result.search_queries} query(ies) · "
            f"{result.admitted_count} admitted · {result.quarantined_count} quarantined · "
            f"{result.fetched_count} fetched · ${result.estimated_cost_usd:.4f}"
        )
        print(f"Receipt:  {_safe_text(result.receipt_path)}")
        print(f"Manifest: {_safe_text(result.manifest_path)}")
        print(f"Audit:    {_safe_text(audit.path)}")
    return 0


def _supported_params(function) -> frozenset[str]:
    return frozenset(inspect.signature(function).parameters)


def _require_lessons_file(args) -> None:
    if args.record_lessons and args.lessons_file is None:
        raise ValueError("--record-lessons requires --lessons-file <path>")


def _read_stdin_draft() -> bytes:
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    chunks: list[bytes] = []
    size = 0
    while size <= _MAX_STDIN_DRAFT_BYTES:
        chunk = stream.read(_MAX_STDIN_DRAFT_BYTES + 1 - size)
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        chunks.append(chunk)
        size += len(chunk)
    if size > _MAX_STDIN_DRAFT_BYTES:
        raise ValueError(f"stdin draft exceeds {_MAX_STDIN_DRAFT_BYTES}-byte limit")
    return b"".join(chunks)


def _excerpt_tokens(value: str) -> list[tuple[str, int, int]]:
    """Return ``(word, start, end)`` for one line, comparable with a linter excerpt, at offsets in ``value``."""
    offsets = list(range(len(value)))
    for pattern, replacement in _EXCERPT_REWRITES:
        pieces: list[str] = []
        kept: list[int] = []
        last = 0
        for match in pattern.finditer(value):
            new = match.expand(replacement)
            pieces += (value[last:match.start()], new)
            # No replacement is longer than its match, so each new character borrows an offset inside it.
            kept += offsets[last:match.start()] + offsets[match.start():match.start() + len(new)]
            last = match.end()
        pieces.append(value[last:])
        kept += offsets[last:]
        value, offsets = "".join(pieces), kept
    # A sign stays on its number, so sentences that differ only in direction never compare equal.
    # A comma that closes a clause is dropped: removing a citation can move it against the number.
    return [
        (match.group(0).rstrip(","), offsets[match.start()], offsets[match.end() - 1] + 1)
        for match in _EXCERPT_WORD_RE.finditer(value.replace("−", "-"))
    ]


@functools.lru_cache(maxsize=1)
def _excerpt_index(text: str) -> tuple[list[tuple[str, int, int]], list[int], list[int]]:
    """Return the word stream of ``text``, each word's start offset, and each line's start offset."""
    stream: list[tuple[str, int, int]] = []
    line_starts: list[int] = []
    offset = 0
    for line in text.split("\n"):
        line_starts.append(offset)
        stream += [(word, offset + start, offset + end) for word, start, end in _excerpt_tokens(line)]
        offset += len(line) + 1
    return stream, [start for _, start, _ in stream], line_starts


def _find_excerpt(text: str, excerpt: str, min_pos: int) -> tuple[int, int] | None:
    """Return the ``(start, end)`` offsets of the first occurrence of ``excerpt`` at or after ``min_pos``."""
    wanted_text = excerpt.strip()
    if not wanted_text:
        return None
    spans: list[tuple[int, int]] = []
    position = text.find(wanted_text, min_pos)
    if position >= 0:
        spans.append((position, position + len(wanted_text)))
    flexible = re.compile(r"\s+".join(re.escape(token) for token in wanted_text.split())).search(text, min_pos)
    if flexible is not None:
        spans.append(flexible.span())
    wanted = [word for word, _, _ in _excerpt_tokens(wanted_text)]
    if wanted:
        stream, word_starts, _ = _excerpt_index(text)
        # The linter caps an excerpt at 600 characters, which can cut its final word short.
        clipped = len(excerpt) >= 600
        last = len(wanted) - 1
        for start in range(bisect.bisect_left(word_starts, min_pos), len(stream) - last):
            if all(
                stream[start + offset][0] == word
                or (clipped and offset == last and stream[start + offset][0].startswith(word))
                for offset, word in enumerate(wanted)
            ):
                spans.append((stream[start][1], stream[start + last][2]))
                break
    # The earliest wins, so a verbatim copy further down cannot skip a wrapped or marked-up one above it.
    return min(spans, key=lambda span: (span[0], -span[1])) if spans else None


def _normalize_line_breaks(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _excerpt_line_no(text: str, excerpt: str, *, min_pos: int = 0) -> tuple[int, int]:
    """Return ``(line_no, next_min_pos)`` for the next occurrence of a linted sentence.

    The whole excerpt must match, so a sentence that only opens the same way is never mistaken for it. It is
    sought verbatim, with any whitespace between its tokens, which covers wrapped lines, and, since the linter
    also strips citations, markup, and blockquote marks, by every word and signed number. With no occurrence
    at or after ``min_pos`` the search restarts at the top. A sentence that cannot be located is on line 1.
    CR, CRLF, and LF each end one line, and ``min_pos`` counts in the text with every break written as LF.
    """
    text = _normalize_line_breaks(text)
    span = _find_excerpt(text, excerpt, min_pos)
    if span is None and min_pos > 0:
        span = _find_excerpt(text, excerpt, 0)
    if span is None:
        return 1, min_pos
    return bisect.bisect_right(_excerpt_index(text)[2], span[0]), span[1]


def _excerpt_line_nos(text: str, excerpt: str) -> list[int]:
    """Return the line of every occurrence of ``excerpt``, in document order.

    The linter reports identical findings once, so a repeated defective sentence has to be located here.
    """
    line_no, cursor = _excerpt_line_no(text, excerpt)
    lines = [line_no]
    while True:
        line_no, next_pos = _excerpt_line_no(text, excerpt, min_pos=cursor)
        # A cursor that does not advance means the search wrapped around.
        if next_pos <= cursor:
            return list(dict.fromkeys(lines))
        lines.append(line_no)
        cursor = next_pos


def _merge_arithmetic_findings(args, report: dict, draft_path: Path, strict: bool, op_kill: KillSwitch) -> None:
    """Add draft arithmetic findings to a report from a redline engine that has no arithmetic check."""
    op_kill.assert_alive("redline", "check arithmetic")
    resolved_draft = resolve_trusted_root(Path(draft_path))
    with read_file(resolved_draft) as handle:
        data = handle.read(_MAX_STDIN_DRAFT_BYTES + 1)
    if hashlib.sha256(data).hexdigest() != report["draft_sha256"]:
        raise ValueError("Draft changed while it was being audited; run the check again")
    text = data.decode("utf-8")
    # Lint and render the same text the redline engine audited.
    if report.get("draft_guardrail_status") == "SANITIZED":
        text = inspect_untrusted_text("DRAFT", text).sanitized_text or text
    text = _normalize_line_breaks(text)

    ignored = set(args.ignore_line or ())
    added = []
    for finding in lint_draft_arithmetic(text):
        for line_no in _excerpt_line_nos(text, finding.excerpt):
            if line_no in ignored or (args.line is not None and line_no != args.line):
                continue
            added.append({
                "kind": finding.code,
                "severity": finding.severity,
                "line_no": line_no,
                "excerpt": finding.excerpt,
                "message": finding.message,
                "suggestion": "",
                "details": finding.to_dict(),
            })
    if not added:
        return
    report["findings"] = sorted([*report["findings"], *added], key=lambda row: (row["line_no"], row["kind"]))
    report["finding_counts"] = dict(Counter(row["kind"] for row in report["findings"]))
    report["ok"] = (not report.get("auto_revision_required")) and (len(report["findings"]) == 0 if strict else True)

    if args.html is not None and report.get("html_path"):
        safe_html = _assert_safe_output_path(
            args.html,
            forbidden_inputs=(resolved_draft,),
            forbidden_dirs=(args.receipts,) if args.receipts is not None else (),
        )
        op_kill.assert_alive("redline", "write html")
        atomic_write(safe_html, render_redline_html(report, text).encode("utf-8"))


def _apply_decision_frame(correction_path: Path, op_kill: KillSwitch) -> None:
    """Retitle a written correction page as a revisit decision, failing if there is no title to replace."""
    op_kill.assert_alive("redline", "apply decision frame")
    with read_file(correction_path) as handle:
        data = handle.read(_MAX_CORRECTION_HTML_BYTES + 1)
    if len(data) > _MAX_CORRECTION_HTML_BYTES:
        raise ValueError(f"Correction HTML exceeds {_MAX_CORRECTION_HTML_BYTES}-byte limit")
    markup, replaced = _EDITORIAL_CORRECTION_TITLE_RE.subn(_DECISION_CORRECTION_TITLE, data.decode("utf-8"))
    if not replaced:
        raise ValueError("--frame decision was not applied: the correction HTML has no editorial title to replace")
    atomic_write(correction_path, markup.encode("utf-8"))


def _redline(args) -> int:
    op_kill = KillSwitch(args.state_dir, Path.cwd())
    if args.sarif_include_excerpts and args.sarif is None:
        raise CliUsageError("--sarif-include-excerpts requires --sarif <path>")
    if args.recheck is not None:
        if args.lock is None:
            raise ValueError("--recheck requires --lock <path.claims.lock>")
        conflicts = [
            label
            for label, present in (
                ("draft", args.draft is not None),
                ("--receipts", args.receipts is not None),
                ("--html", args.html is not None),
                ("--strict", args.strict),
                ("--line", args.line is not None),
                ("--ignore-line", bool(args.ignore_line)),
                ("--report-only", args.report_only),
                ("--lessons-file", args.lessons_file is not None),
                ("--record-lessons", args.record_lessons),
                ("--check-arithmetic", args.check_arithmetic),
                ("--check-universal-negatives", args.check_universal_negatives),
            )
            if present
        ]
        if conflicts:
            raise ValueError(f"--recheck cannot be combined with: {', '.join(conflicts)}")
        _refuse_site_lock_outputs(args.correction_html, args.sarif)
        safe_recheck_sarif = None
        if args.sarif is not None:
            forbidden = [args.lock]
            if args.correction_html is not None:
                forbidden.append(args.correction_html)
            safe_recheck_sarif = _assert_safe_output_path(
                args.sarif,
                forbidden_inputs=tuple(forbidden),
                forbidden_dirs=(args.recheck,),
            )
        recheck_kwargs = {
            "correction_html_path": args.correction_html,
            "expect_seal": args.expect_seal,
            "killswitch": op_kill,
        }
        native_frame = "frame" in _supported_params(run_recheck)
        if native_frame:
            recheck_kwargs["frame"] = args.frame
        report = run_recheck(args.lock, args.recheck, **recheck_kwargs)
        if args.frame == "decision":
            if not native_frame and args.correction_html is not None:
                _apply_decision_frame(Path(report["correction_html_path"]), op_kill)
            report["frame"] = "decision"
        if safe_recheck_sarif is not None:
            op_kill.assert_alive("redline", "write sarif")
            sarif_doc = build_recheck_sarif(
                report,
                include_excerpts=bool(args.sarif_include_excerpts),
            )
            write_sarif(safe_recheck_sarif, sarif_doc)
            report["sarif_path"] = str(safe_recheck_sarif)
        if args.json:
            _print_json(report)
        else:
            if args.frame == "decision":
                print("Frame: REVISIT DECISION")
            verdict_lbl = "STALE" if report["stale"] else "HELD"
            print(
                f"REDLINE RECHECK · {verdict_lbl} · {report['stale_count']} stale · "
                f"{report['held_count']} held · quarantined={report['quarantined_sources_count']} · "
                f"seal {report['lock_seal_sha256'][:12]}"
            )
            for item in report["stale_claims"]:
                print(f"  [{item['status']}] {item['claim_id']}: {_safe_text(item['detail'])}")
            if report["correction_html_path"]:
                print(f"Correction box: {_safe_text(report['correction_html_path'])}")
            if report.get("sarif_path"):
                print(f"SARIF: {_safe_text(report['sarif_path'])}")
        return 1 if report["stale"] else 0

    if args.correction_html is not None:
        raise ValueError("--correction-html requires --recheck <dir> --lock <file>")
    if args.expect_seal:
        raise ValueError("--expect-seal requires --recheck <dir> --lock <file>")
    if args.draft is None:
        raise ValueError("Provide a draft file path (or use --recheck <dir> --lock <file>)")
    _require_lessons_file(args)
    # Here --lock is written, unlike under --recheck, which only reads it.
    _refuse_site_lock_outputs(args.lock, args.html, args.sarif, logs=(args.lessons_file,))

    safe_sarif = None
    if args.sarif is not None:
        forbidden_inputs: list[Path] = []
        if str(args.draft) != "-":
            forbidden_inputs.append(args.draft)
        if args.lock is not None:
            forbidden_inputs.append(args.lock)
        if args.html is not None:
            forbidden_inputs.append(args.html)
        if args.lessons_file is not None:
            ledger = args.lessons_file
            forbidden_inputs += [
                ledger,
                ledger.with_name(ledger.name + ".head"),
                ledger.with_name(ledger.name + ".lock"),
            ]
        safe_sarif = _assert_safe_output_path(
            args.sarif,
            forbidden_inputs=tuple(forbidden_inputs),
            forbidden_dirs=(args.receipts,) if args.receipts is not None else (),
        )

    effective_strict = bool(args.strict or (args.command == "spike" and not args.report_only))
    kwargs = {
        "receipts_dir": args.receipts,
        "lock_path": args.lock,
        "html_path": args.html,
        "focus_line": args.line,
        "ignore_lines": tuple(args.ignore_line or ()),
        "strict": effective_strict,
        "killswitch": op_kill,
        "lessons_path": args.lessons_file,
        "record_lessons": args.record_lessons,
    }
    supported = _supported_params(run_redline)
    if "frame" in supported:
        kwargs["frame"] = args.frame
    elif args.frame == "decision":
        raise ValueError(
            "--frame decision requires --recheck --correction-html (or a redline engine supporting --frame)"
        )
    want_arith = bool(args.check_arithmetic or args.command == "spike")
    native_arith = "check_arithmetic" in supported
    if want_arith and native_arith:
        kwargs["check_arithmetic"] = True
    if args.check_universal_negatives and "flag_universal_negatives" in supported:
        kwargs["flag_universal_negatives"] = True

    def audit_draft(draft_path: Path) -> dict:
        report = run_redline(draft_path, **kwargs)
        # An engine without the arithmetic check still gets it here, never a silent skip.
        if want_arith and not native_arith:
            _merge_arithmetic_findings(args, report, draft_path, effective_strict, op_kill)
        return report

    if str(args.draft) == "-":
        op_kill.assert_alive("redline", "read stdin")
        data = _read_stdin_draft()
        check_not_binary(data, "stdin")
        with tempfile.TemporaryDirectory(prefix="frontier-stdin-draft-") as tmp:
            staged = resolve_trusted_root(Path(tmp)) / "stdin_draft.md"
            atomic_write(staged, data, exclusive=True)
            report = audit_draft(staged)
    else:
        _check_file_not_binary(args.draft)
        report = audit_draft(args.draft)

    if safe_sarif is not None:
        op_kill.assert_alive("redline", "write sarif")
        artifact_uri = "stdin_draft.md" if str(args.draft) == "-" else args.draft
        sarif_doc = build_redline_sarif(
            report,
            artifact_uri=artifact_uri,
            command=args.command,
            include_excerpts=bool(args.sarif_include_excerpts),
        )
        write_sarif(safe_sarif, sarif_doc)
        report["sarif_path"] = str(safe_sarif)

    if args.json:
        _print_json(report)
    else:
        src_meta = report["sources"]
        print(
            f"REDLINE Tier {report['tier']} · {_safe_text(report['draft_name'])} · "
            f"draft={report['draft_guardrail_status']} · "
            f"receipts={src_meta['eligible']}ok/{src_meta['quarantined']}quarantined · "
            f"{len(report['findings'])} finding(s) · $0.00"
        )
        for f in report["findings"]:
            print(f"  L{f['line_no']} [{f['kind']}] {_safe_text(f['message'])}")
        if report.get("top_uncited_counter_evidence"):
            ce = report["top_uncited_counter_evidence"]
            print(f"  [UNCITED COUNTER-EVIDENCE] [{ce['source_id']}:L{ce['line_start']}] {_safe_text(ce['text'])}")
        if report.get("lock_path"):
            print(f"  Lockfile: {_safe_text(report['lock_path'])} (seal {report['lock_seal_sha256'][:12]})")
        if report.get("html_path"):
            print(f"  Redline HTML: {_safe_text(report['html_path'])}")
        if report.get("sarif_path"):
            print(f"  SARIF: {_safe_text(report['sarif_path'])}")
    return 0 if report["ok"] else 1


def _validate_git_diff_request(git_range: str, git_file: str) -> tuple[str, str]:
    revs = git_range.split("..")
    if "..." in git_range or len(revs) != 2:
        raise ValueError("--git expects exactly <old>..<new>")
    for rev in revs:
        if not rev or rev.startswith("-") or ":" in rev or any(ch.isspace() or not ch.isprintable() for ch in rev):
            raise ValueError("--git revisions must be non-empty, must not start with '-', and must be plain revision names")
    path = Path(git_file)
    if (
        not git_file
        or git_file.startswith(("-", "/"))
        or path.is_absolute()
        or ".." in path.parts
        or not path.name
        or not all(ch.isprintable() for ch in git_file)
    ):
        raise ValueError("--git file must be a plain repository-relative path")
    return revs[0], revs[1]


def _kill_process_group(proc: subprocess.Popen) -> None:
    """Terminate the entire child process group via os.killpg, even if the leader already exited."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
    if proc.poll() is None:
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


def _git_clean_env(ceiling_dir: Path | None = None) -> dict[str, str]:
    """Strip all inherited GIT_* overrides and forbid lazy fetches, replace-refs, upward discovery, and external config."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    })
    if ceiling_dir is not None:
        env["GIT_CEILING_DIRECTORIES"] = str(ceiling_dir)
    return env


def _git_run_bounded(repo_dir: Path, argv: list[str], op_kill: KillSwitch, *, label: str) -> str:
    """Run one read-only git query in an isolated process group with stripped GIT_* env."""
    op_kill.assert_alive("diff", label)
    with subprocess.Popen(
        ["git", "--no-replace-objects", "-C", str(repo_dir), *argv],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_git_clean_env(ceiling_dir=repo_dir.parent),
        start_new_session=True,
    ) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=_GIT_QUERY_TIMEOUT_SEC)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc)
            raise ValueError(f"git {argv[0]} timed out") from None
        finally:
            _kill_process_group(proc)
        returncode = proc.returncode
    if returncode != 0:
        lines = stderr.decode("utf-8", errors="replace").strip().splitlines()
        reason = lines[0][:240] if lines else "no error output"
        raise ValueError(f"git {argv[0]} failed (exit {returncode}): {redact_secrets(reason)}")
    return stdout.decode("utf-8", errors="replace").strip()


def _assert_git_repo_root(repo_dir: Path, op_kill: KillSwitch) -> None:
    """Verify ``repo_dir`` is itself the root of a git repository (never silently walking to a parent)."""
    canonical = repo_dir.resolve(strict=True)
    is_bare = _git_run_bounded(
        canonical, ["rev-parse", "--is-bare-repository"], op_kill, label="git_root",
    )
    if is_bare == "true":
        git_dir_str = _git_run_bounded(
            canonical, ["rev-parse", "--absolute-git-dir"], op_kill, label="git_root",
        )
        if Path(git_dir_str).resolve() != canonical:
            raise ValueError(f"--repo must be the root of a git repository: {repo_dir}")
        return
    top_str = _git_run_bounded(
        canonical, ["rev-parse", "--show-toplevel"], op_kill, label="git_root",
    )
    if Path(top_str).resolve() != canonical:
        raise ValueError(f"--repo must be the root of a git repository: {repo_dir}")


def _external_temp_root(*forbidden_roots: Path | None) -> str:
    """Choose a temporary directory strictly outside ``forbidden_roots``; fail closed if none is writable."""
    blocked = [p.resolve() for p in forbidden_roots if p is not None]
    candidates: list[Path] = []
    try:
        candidates.append(Path(tempfile.gettempdir()))
    except OSError:
        pass
    candidates.extend((Path("/tmp"), Path("/var/tmp")))
    for cand in candidates:
        try:
            resolved = cand.resolve(strict=True)
            if not resolved.is_dir() or not os.access(resolved, os.W_OK | os.X_OK):
                continue
        except OSError:
            continue
        if any(resolved == b or resolved.is_relative_to(b) for b in blocked):
            continue
        return str(resolved)
    raise ValueError("No writable temporary directory available outside the repository or protected paths")


def _git_object_query(repo_dir: Path, flag: str, rev: str, git_file: str, op_kill: KillSwitch) -> str:
    """Run ``git cat-file -t`` or ``-s`` on ``<rev>:<file>`` and return its one-line answer."""
    op_kill.assert_alive("diff", "git_blob")
    with subprocess.Popen(
        ["git", "--no-replace-objects", "-C", str(repo_dir), "cat-file", flag, f"{rev}:{git_file}"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_git_clean_env(ceiling_dir=repo_dir.parent),
        start_new_session=True,
    ) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=_GIT_QUERY_TIMEOUT_SEC)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc)
            raise ValueError("git cat-file timed out") from None
        finally:
            _kill_process_group(proc)
        returncode = proc.returncode
    if returncode != 0:
        lines = stderr.decode("utf-8", errors="replace").strip().splitlines()
        reason = lines[0][:240] if lines else "no error output"
        raise ValueError(
            f"git cat-file failed for revision {rev!r} (exit {returncode}): {redact_secrets(reason)}"
        )
    return stdout.decode("utf-8", errors="replace").strip()


def _check_git_blob_bounds(repo_dir: Path, rev: str, git_file: str, op_kill: KillSwitch) -> None:
    """Ensure ``rev:git_file`` names a blob within ``_MAX_GIT_BLOB_BYTES`` before reading its content."""
    object_type = _git_object_query(repo_dir, "-t", rev, git_file, op_kill)
    if object_type != "blob":
        raise ValueError(f"--git path must name a file (blob) at revision {rev!r}, not a {object_type[:16]!r}")
    size_text = _git_object_query(repo_dir, "-s", rev, git_file, op_kill)
    if not size_text.isdecimal():
        raise ValueError(f"git cat-file returned no usable size for revision {rev!r}")
    if int(size_text) > _MAX_GIT_BLOB_BYTES:
        raise ValueError(f"git blob exceeds {_MAX_GIT_BLOB_BYTES}-byte limit")


def _git_blob(repo_dir: Path, rev: str, git_file: str, op_kill: KillSwitch) -> bytes:
    """Return the bytes of one blob, checking its type and size before any content is read."""
    _check_git_blob_bounds(repo_dir, rev, git_file, op_kill)

    op_kill.assert_alive("diff", "git_blob")
    deadline = time.monotonic() + _GIT_STREAM_TIMEOUT_SEC
    chunks: list[bytes] = []
    size = 0
    with subprocess.Popen(
        ["git", "--no-replace-objects", "-C", str(repo_dir), "cat-file", "blob", f"{rev}:{git_file}"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        # An unread stderr pipe could fill and stall the child.
        stderr=subprocess.DEVNULL,
        env=_git_clean_env(ceiling_dir=repo_dir.parent),
        start_new_session=True,
    ) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while size <= _MAX_GIT_BLOB_BYTES:
                    op_kill.assert_alive("diff", "git_blob")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ValueError("git cat-file timed out")
                    # Waiting in short slices keeps the kill switch and the deadline live on a silent pipe.
                    if not selector.select(min(remaining, 0.2)):
                        continue
                    chunk = os.read(proc.stdout.fileno(), min(65536, _MAX_GIT_BLOB_BYTES + 1 - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
            if size > _MAX_GIT_BLOB_BYTES:
                raise ValueError(f"git blob exceeds {_MAX_GIT_BLOB_BYTES}-byte limit")
            try:
                returncode = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise ValueError("git cat-file timed out") from None
        finally:
            _kill_process_group(proc)
    if returncode != 0:
        raise ValueError(f"git cat-file failed for revision {rev!r} (exit {returncode})")
    return b"".join(chunks)


def _run_git_diff(args, op_kill: KillSwitch) -> dict:
    old_rev, new_rev = _validate_git_diff_request(args.git_range, args.git_file)
    repo_dir = assert_non_symlink_dir(args.repo if args.repo is not None else Path.cwd())
    if not repo_dir.is_dir():
        raise ValueError(f"--repo is not a directory: {repo_dir}")
    _assert_git_repo_root(repo_dir, op_kill)
    lessons_parent = None
    if args.lessons_file is not None:
        lexical = Path.cwd() / args.lessons_file
        targets = (lexical.resolve(), lexical.parent.resolve() / lexical.name)
        if any(target.is_relative_to(repo_dir) for target in targets):
            raise ValueError("Lessons ledger must be outside the repository")
        lessons_parent = lexical.parent
    # Read both revisions ONCE via bounded, process-group-isolated _git_blob and analyze those exact checked bytes.
    before_bytes = _git_blob(repo_dir, old_rev, args.git_file, op_kill)
    after_bytes = _git_blob(repo_dir, new_rev, args.git_file, op_kill)
    check_not_binary(before_bytes, args.git_file)
    check_not_binary(after_bytes, args.git_file)
    name = Path(args.git_file).name
    run_id = re.sub(r"[^A-Za-z0-9._:@/-]", "_", f"{args.git_file}@{args.git_range}")[-128:]
    temp_base = _external_temp_root(repo_dir, lessons_parent)
    with tempfile.TemporaryDirectory(prefix="frontier-git-diff-", dir=temp_base) as tmp:
        stage = resolve_trusted_root(Path(tmp))
        before = stage / "v1" / name
        after = stage / "v2" / name
        atomic_write(before, before_bytes, exclusive=True)
        atomic_write(after, after_bytes, exclusive=True)
        report = run_claim_diff(
            before,
            after,
            strict=args.strict,
            killswitch=op_kill,
            lessons_path=args.lessons_file,
            record_lessons=args.record_lessons,
            run_id=run_id,
        )
    report.update({
        "before_name": name,
        "after_name": name,
        "git_range": args.git_range,
        "before_rev": old_rev,
        "after_rev": new_rev,
        "rel_file": args.git_file,
    })
    return report


def _render_claim_diff_html(report: dict) -> str:
    """Zero-JS, zero-CDN Silent-Walkback Matrix page. Every report value is HTML-escaped."""
    def esc(value) -> str:
        return html.escape(str(value), quote=True)

    rows = []
    for change in report.get("changes", []):
        v1_line = "added" if change.get("v1_line") is None else f"L{change['v1_line']}"
        v2_line = "removed" if change.get("v2_line") is None else f"L{change['v2_line']}"
        rows.append(
            "<tr>"
            f"<td><span class='tag'>{esc(change.get('category', ''))}</span><br>{esc(change.get('severity', ''))}</td>"
            f"<td><strong>{esc(v1_line)}</strong><br>{esc(change.get('v1_clause', ''))}</td>"
            f"<td><strong>{esc(v2_line)}</strong><br>{esc(change.get('v2_clause', ''))}</td>"
            f"<td>{esc(change.get('summary', ''))}</td>"
            "</tr>"
        )
    body = "".join(rows) or "<tr><td colspan='4'>No classified changes between these versions.</td></tr>"
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<title>Silent-Walkback Matrix</title><style>"
        "body{font-family:Georgia,serif;background:#FAF8F3;color:#1B1A17;margin:2rem auto;max-width:1180px;"
        "padding:0 1rem;line-height:1.5;}"
        "header{border-bottom:3px double #1B1A17;padding-bottom:.8rem;margin-bottom:1.2rem;}"
        "h1{margin:0;font-size:1.6rem;color:#8B1E1E;}"
        ".meta{font-family:monospace;font-size:.82rem;color:#555;margin-top:.3rem;overflow-wrap:anywhere;}"
        "table{width:100%;border-collapse:collapse;background:#FFF;}"
        "th,td{vertical-align:top;text-align:left;padding:.45rem .6rem;border:1px solid #D9D4C7;}"
        "th{border-bottom:2px solid #8B1E1E;}"
        ".tag{font-family:monospace;font-size:.76rem;font-weight:700;color:#8B1E1E;}"
        "</style></head><body>"
        "<header><h1>Silent-Walkback Matrix</h1>"
        f"<div class='meta'>{esc(report.get('before_name', ''))} &rarr; {esc(report.get('after_name', ''))} · "
        f"{len(report.get('changes', []))} change(s) · {esc(report.get('silent_issue_count', 0))} silent · "
        "Cost: $0.00</div>"
        f"<div class='meta'>Before SHA-256 {esc(report.get('before_sha256', ''))}</div>"
        f"<div class='meta'>After SHA-256 {esc(report.get('after_sha256', ''))}</div></header>"
        "<table><thead><tr><th>Category</th><th>Before</th><th>After</th><th>Finding</th></tr></thead>"
        f"<tbody>{body}</tbody></table></body></html>\n"
    )


def _diff(args) -> int:
    op_kill = KillSwitch(args.state_dir, Path.cwd())
    op_kill.assert_alive("diff", "start")
    if args.sarif_include_excerpts and args.sarif is None:
        raise CliUsageError("--sarif-include-excerpts requires --sarif <path>")
    if args.git_range is not None:
        if args.before is not None or args.after is not None:
            raise ValueError("--git cannot be combined with --before/--after")
        if not args.git_file:
            raise ValueError("--git requires a repository-relative file path")
    else:
        if args.git_file is not None or args.repo is not None:
            raise ValueError("A positional file and --repo require --git <old>..<new>")
        if args.before is None or args.after is None:
            raise ValueError("Provide both --before and --after, or --git <old>..<new> <file>")
    _require_lessons_file(args)
    _refuse_site_lock_outputs(args.html, args.sarif, logs=(args.lessons_file,))

    protected: list[Path] = []
    if args.html is not None or args.sarif is not None:
        if args.git_range is None:
            protected = [args.before, args.after]
        else:
            protected = [(args.repo or Path.cwd()) / args.git_file]
        if args.lessons_file is not None:
            ledger = args.lessons_file
            protected += [ledger, ledger.with_name(ledger.name + ".head"), ledger.with_name(ledger.name + ".lock")]

    seen_outputs: set[Path] = set()
    safe_html = None
    if args.html is not None:
        safe_html = _assert_safe_output_path(
            args.html,
            forbidden_inputs=tuple(protected),
            seen_outputs=seen_outputs,
        )
    safe_sarif = None
    if args.sarif is not None:
        safe_sarif = _assert_safe_output_path(
            args.sarif,
            forbidden_inputs=tuple(protected),
            seen_outputs=seen_outputs,
        )

    if args.git_range is not None:
        report = _run_git_diff(args, op_kill)
    else:
        _check_file_not_binary(args.before)
        _check_file_not_binary(args.after)
        report = run_claim_diff(
            args.before,
            args.after,
            strict=args.strict,
            killswitch=op_kill,
            lessons_path=args.lessons_file,
            record_lessons=args.record_lessons,
        )
    if safe_html is not None:
        op_kill.assert_alive("diff", "write html")
        render = getattr(claim_diff_mod, "render_claim_diff_html", None) or _render_claim_diff_html
        atomic_write(safe_html, render(report).encode("utf-8"))
        report["html_path"] = str(safe_html)
    if safe_sarif is not None:
        op_kill.assert_alive("diff", "write sarif")
        artifact_uri = report.get("rel_file") if args.git_range is not None else args.after
        sarif_doc = build_diff_sarif(
            report,
            artifact_uri=artifact_uri,
            include_excerpts=bool(args.sarif_include_excerpts),
        )
        write_sarif(safe_sarif, sarif_doc)
        report["sarif_path"] = str(safe_sarif)

    if args.json:
        _print_json(report)
    else:
        print(
            f"DIFF · {_safe_text(report['before_name'])} -> {_safe_text(report['after_name'])} · "
            f"{len(report['changes'])} change(s) ({report['silent_issue_count']} silent) · $0.00"
        )
        for ch in report["changes"]:
            v1_loc = f"L{ch['v1_line']}" if ch["v1_line"] is not None else "ADDED"
            v2_loc = f"L{ch['v2_line']}" if ch["v2_line"] is not None else "REMOVED"
            print(f"  [{ch['category']}] {v1_loc} -> {v2_loc}: {_safe_text(ch['summary'])}")
        if report.get("html_path"):
            print(f"  Walkback matrix HTML: {_safe_text(report['html_path'])}")
        if report.get("sarif_path"):
            print(f"  SARIF: {_safe_text(report['sarif_path'])}")
    return 0 if report["ok"] else 1


def _socratic(args) -> int:
    KillSwitch(args.state_dir if args.state_dir is not None else Path("state"), Path.cwd()).assert_alive(
        "socratic", "start"
    )
    if args.question is not None and not args.question.strip():
        raise ValueError("--question must not be empty")
    _refuse_site_lock_outputs(logs=(args.audit_out,))

    def _stream_turn(turn: dict) -> None:
        print(f"Q{turn['turn']}: {_safe_text(turn['question'])}", flush=True)
        print(f"A{turn['turn']}: {_safe_text(turn['answer'])}", flush=True)

    kwargs = {
        "state_dir": args.state_dir,
        "audit_out": args.audit_out,
        "max_turns": args.max_turns,
        "on_turn": None if args.json else _stream_turn,
    }
    supported = _supported_params(run_socratic_seminar)
    if "question" in supported and "list_challenges" in supported:
        kwargs["question"] = args.question
        kwargs["list_challenges"] = args.list_challenges
    elif args.list_challenges:
        kwargs.update(stdin_stream=io.StringIO(""), max_turns=1, on_turn=None)
    elif args.question is not None:
        one_line = " ".join(args.question.splitlines())
        kwargs.update(stdin_stream=io.StringIO(one_line + "\n"), max_turns=1)
    session = run_socratic_seminar(args.packet, **kwargs)

    if args.json:
        _print_json(session)
        return 0
    if args.list_challenges:
        for number, item in enumerate(session["challenges"], 1):
            cites = ", ".join(str(qid) for qid in item["cited_quote_ids"])
            print(f"{number}. [{_safe_text(item['lens'])}] {_safe_text(item['question'])}")
            print(f"   Objection: {_safe_text(item['strongest_objection'])}")
            print(f"   Falsifier: {_safe_text(item['falsifier'])}")
            print(f"   Cites: {_safe_text(cites)}")
    print(
        f"SOCRATIC SEMINAR · {len(session['challenges'])} challenges · "
        f"{len(session['turns'])} turns · audit: {_safe_text(session['audit_path'])}",
        flush=True,
    )
    return 0


def _packet_candidates(output_dir: Path) -> list[Path]:
    """A packet is a candidate if it has a receipt, so one that lost its draft.md is reported, not ignored."""
    out_root = resolve_trusted_root(Path(output_dir))
    if (out_root / "receipt.json").is_file():
        return [out_root]
    if not out_root.is_dir():
        return []
    return [child for child in sorted(out_root.iterdir()) if child.is_dir() and (child / "receipt.json").is_file()]


def _stage_verified_packets(
    output_dir: Path, stage_root: Path, op_kill: KillSwitch, sidecars: dict[Path, SidecarObservation | None],
) -> list[dict]:
    """Stage each COMPLETED packet that passes ``verify_packet`` and the draft arithmetic lint under
    ``stage_root``; return those refused.

    ``sidecars`` maps each packet seen at preflight to its ``draft.claims.lock`` digests. The staged copy must
    match them. A packet that preflight did not see is refused.
    """
    refused: list[dict] = []
    for packet_dir in dict.fromkeys((*sidecars, *_packet_candidates(output_dir))):
        op_kill.assert_alive("publish", "verify packet")
        run_id = packet_dir.name
        try:
            with read_file(packet_dir / "receipt.json") as handle:
                receipt = strict_json(handle.read(_MAX_RECEIPT_BYTES + 1))
            if not isinstance(receipt, dict):
                raise ValueError("Invalid packet receipt")
            run_id = str(receipt.get("run_id") or run_id)
            if receipt.get("status") != "COMPLETED":
                continue
            if packet_dir not in sidecars:
                raise ValueError("Packet appeared after preflight")
            verify_packet(packet_dir)
            # The staged copy is what ships, so it has to verify on its own and keep its claims lock.
            staged_dir = stage_packet(packet_dir, stage_root)
            assert_staged_sidecar(staged_dir, sidecars[packet_dir])
            verify_packet(staged_dir)
            # Verification does not check arithmetic, so the draft that would ship is linted here.
            with read_file(staged_dir / "draft.md") as handle:
                draft_bytes = handle.read(_MAX_STDIN_DRAFT_BYTES + 1)
            if len(draft_bytes) > _MAX_STDIN_DRAFT_BYTES:
                raise ValueError(f"Packet draft.md exceeds {_MAX_STDIN_DRAFT_BYTES}-byte limit")
            findings = lint_draft_arithmetic(draft_bytes.decode("utf-8"))
            if findings:
                raise ValueError(f"Packet draft.md failed arithmetic lint ({len(findings)} finding(s))")
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as exc:
            partial = stage_root / "output" / packet_dir.name
            if partial.exists():
                shutil.rmtree(partial)
            refused.append({
                "run_id": redact_secrets(run_id),
                "reason": redact_secrets(f"Packet failed verification: {exc}"),
            })
    return refused


def _load_publish_claims_lock(path: Path) -> dict:
    """Read and verify a claims lock. An unreadable or tampered one fails closed."""
    raw = Path(path)
    if ".." in raw.parts or raw.is_symlink():
        raise ValueError(f"Unsafe claims lock path: {path}")
    with read_file(resolve_trusted_root(raw)) as handle:
        data = handle.read(_MAX_CLAIMS_LOCK_BYTES + 1)
    if len(data) > _MAX_CLAIMS_LOCK_BYTES:
        raise ValueError(f"Claims lockfile exceeds {_MAX_CLAIMS_LOCK_BYTES}-byte limit")
    lock_data = strict_json(data)
    valid, errors = verify_claims_lock(lock_data)
    if not valid:
        raise ValueError(f"Invalid or tampered claims lockfile: {'; '.join(errors)}")
    return lock_data


def _bind_staged_packets(
    stage_root: Path, claims: dict | None,
) -> tuple[list[tuple[Path, str, set[str]]], list[dict]]:
    """Return ``(staged_dir, run_id, lock_seals)`` for each staged packet bound to a claims lock, plus refusals.

    A packet is bound to the ``--claims-lock`` whose sealed draft it carries, and to its own draft.claims.lock.
    A packet whose own lock cannot be verified is removed from the stage. Only the staged copies are read,
    because they are what ships: moving or editing a live packet cannot detach it from its lock.
    """
    bound: list[tuple[Path, str, set[str]]] = []
    refused: list[dict] = []
    for staged_dir in _packet_candidates(stage_root / "output"):
        # The staged receipt has already passed verify_packet.
        with read_file(staged_dir / "receipt.json") as handle:
            receipt = strict_json(handle.read(_MAX_RECEIPT_BYTES + 1))
        run_id = redact_secrets(str(receipt.get("run_id") or staged_dir.name))
        seals: set[str] = set()
        if claims is not None:
            with read_file(staged_dir / "draft.md") as handle:
                if hashlib.sha256(handle.read()).hexdigest() == claims["draft_sha256"]:
                    seals.add(claims["lock_seal_sha256"])
        try:
            # Staging refuses a symlinked or special sidecar, so a packet cannot reach here unbound by one.
            sidecar = staged_dir / _PACKET_LOCK_NAME
            if os.path.lexists(sidecar):
                seals.add(_load_publish_claims_lock(sidecar)["lock_seal_sha256"])
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            shutil.rmtree(staged_dir)
            refused.append({
                "run_id": run_id,
                "reason": redact_secrets(f"Packet {_PACKET_LOCK_NAME} failed verification: {exc}"),
            })
            continue
        if seals:
            bound.append((staged_dir, run_id, seals))
    return bound, refused


def _publish(args) -> int:
    _refuse_site_lock_outputs(args.site_dir)
    op_kill = KillSwitch(args.state_dir, Path.cwd())
    checkpoint = op_kill.checkpoint("publish", "start")
    # Read and verified once. The engine gets this dict, never the path, which could change after the check.
    verified_lock_data = _load_publish_claims_lock(args.claims_lock) if args.claims_lock is not None else None
    publish_kwargs = {
        "claims_lock": verified_lock_data,
        "claim_diff": args.claim_diff,
        "require_audit": True,
        "killswitch": op_kill,
        "workspace_root": Path.cwd().resolve(),
        "source_root": args.source_root,
    }
    # Per-lock locks taken below stay held until the site is written, so no halt can land in between.
    with (
        tempfile.TemporaryDirectory(prefix="frontier-publish-") as tmp,
        contextlib.ExitStack() as held_locks,
    ):
        # Each packet's claims lock is observed once, here, and the staged copy has to match it.
        sidecars = {
            packet_dir: observe_packet_sidecar(packet_dir) for packet_dir in _packet_candidates(args.output_dir)
        }
        # The engine only ever reads private copies of packets that passed verify_packet here. Every binding and
        # warrant check below reads those copies.
        stage_root = resolve_trusted_root(Path(tmp))
        publish_root = stage_root / "output"
        pre_skipped = _stage_verified_packets(args.output_dir, stage_root, op_kill, sidecars)
        bound, unverifiable = _bind_staged_packets(stage_root, verified_lock_data)
        pre_skipped += unverifiable
        seals = {seal for _, _, packet_seals in bound for seal in packet_seals}
        if verified_lock_data is not None:
            seals.add(verified_lock_data["lock_seal_sha256"])
        state_root = resolve_trusted_root(args.state_dir)
        if seals:
            # A fixed order keeps two publishers that need the same locks from deadlocking.
            for seal in sorted(seals):
                held_locks.enter_context(file_lock(state_root / "warrants" / f"{seal}.lock"))
            halted = {seal for seal in seals if lock_publication_halted(state_root, seal)}
            for staged_dir, run_id, packet_seals in bound:
                blocking = sorted(packet_seals & halted)
                if blocking:
                    shutil.rmtree(staged_dir)
                    pre_skipped.append({
                        "run_id": run_id,
                        "reason": "Blocked by active warrant or non-HELD reconcile state for claims lock "
                        f"{', '.join(blocking)}",
                    })
        # The site lock is taken inside, after every claims lock above, which is the order reconcile follows too.
        summary = _publish_with_killswitch(
            publish_root, args.site_dir, publish_kwargs, op_kill, checkpoint, render=publish_packets,
            site_lock_path=site_publish_lock_path(args.site_dir),
        )
    skipped = [*pre_skipped, *(summary.get("skipped_unverified") or [])]
    summary = {**summary, "skipped_unverified": skipped}
    if args.json:
        _print_json(summary)
    else:
        print(f"Published {summary['articles_published']} article(s) to {_safe_text(summary['index_path'])}")
    if args.strict_publish and skipped:
        print(f"frontier: --strict-publish: {len(skipped)} packet(s) skipped as unverified or halted", file=sys.stderr)
        return 1
    return 0


def _reconcile(args) -> int:
    _require_lessons_file(args)
    if (args.site_dir is None) != (args.output_dir is None):
        raise ValueError("--site-dir and --output-dir must be passed together")
    report = run_reconcile(
        args.lock,
        args.feed_dir,
        memory_dir=args.memory_dir,
        challenge_dir=args.challenge_dir,
        falsifier_spec_path=args.falsifier_spec,
        evidence_json_path=args.evidence_json,
        docket_commitment_path=args.docket_commitment,
        expect_seal=args.expect_seal,
        as_of_utc=args.as_of_utc,
        now_utc=args.now_utc,
        warrant_path=args.warrant_out,
        out_path=args.out,
        correction_html_path=args.correction_html,
        superseding_draft_path=args.superseding_draft,
        lessons_path=args.lessons_file,
        record_lessons=args.record_lessons,
        site_dir=args.site_dir,
        output_dir=args.output_dir,
        audit_out=args.audit_out,
        state_dir=args.state_dir,
        run_id=args.run_id,
    )
    if args.json:
        _print_json(report)
    else:
        print(
            f"RECONCILE · {report['disposition']} · exit {report['exit_code']} · "
            f"then-vs-now {report['then_vs_now']} · seal {report['lock_seal_sha256'][:12]} · $0.00"
        )
        for reason in report["reasons"]:
            print(f"  Reason: {_safe_text(reason)}")
        for row in report["claim_dispositions"]:
            if row["disposition"] != "HELD":
                print(
                    f"  [{row['disposition']}] {row['claim_id']} ({row['recheck_status']}): "
                    f"{_safe_text(row['detail'])}"
                )
        if report["warrant_lifted"]:
            print("  Evidence Warrant: LIFTED")
        elif report["warrant"] and report["warrant_path"]:
            print(f"  Evidence Warrant: {_safe_text(report['warrant_path'])}")
        print(f"Audit: {_safe_text(report['audit_path'])}")
    return report["exit_code"]


def _recall(args) -> int:
    def emit(manifest: dict) -> None:
        if args.json:
            _print_json(manifest, flush=True)
            return
        summary = manifest["summary"]
        print(
            f"RECALL · exit {manifest['exit_code']} · {summary['halt_count']} HALT · "
            f"{summary['hold_count']} HOLD · {summary['ship_count']} SHIP · "
            f"{summary['unpinned_files']} unpinned · $0.00",
            flush=True,
        )
        for item in manifest["files"]:
            reasons = ", ".join(dict.fromkeys(pin["reason"] for pin in item["pins"] if pin["status"] == item["status"]))
            print(f"  [{item['status']}] {_safe_text(item['rel_path'])}: {_safe_text(reasons)}", flush=True)
        print(f"Manifest SHA-256: {manifest['manifest_sha256']} ({manifest['integrity_mode']}, unsigned)", flush=True)
        print(f"Audit: {_safe_text(manifest['audit_path'])}", flush=True)

    # The result is printed under the per-lock lock, so a newer decision cannot land before it is out.
    manifest = run_recall(
        args.reconcile,
        args.lock,
        args.scan_dir,
        manifest_path=args.manifest,
        expect_seal=args.expect_seal,
        state_dir=args.state_dir,
        audit_out=args.audit_out,
        run_id=args.run_id,
        on_committed=emit,
    )
    return manifest["exit_code"]


def _release_variant(args) -> int:
    def emit(result: dict) -> None:
        if args.json:
            _print_json(result, flush=True)
            return
        selected = result["selected"]
        if selected is None:
            print(f"RELEASE VARIANT · none eligible · exit {result['exit_code']} · $0.00", flush=True)
        else:
            print(
                f"RELEASE VARIANT · {_safe_text(selected['variant_id'])} · "
                f"{_safe_text(selected['artifact_path'])} · exit {result['exit_code']} · $0.00",
                flush=True,
            )
        for row in result["evaluations"]:
            blocked = ", ".join(f"{item['claim_id']} {item['reason']}" for item in row["blocking_claims"])
            state = "eligible" if row["eligible"] else f"blocked: {blocked}"
            print(f"  {_safe_text(row['variant_id'])}: {_safe_text(state)}", flush=True)
        print(f"Audit: {_safe_text(result['audit_path'])}", flush=True)

    result = run_release_variant(
        args.plan,
        args.decision,
        args.lock,
        expect_seal=args.expect_seal,
        state_dir=args.state_dir,
        audit_out=args.audit_out,
        run_id=args.run_id,
        on_committed=emit,
    )
    return result["exit_code"]


def _lessons(args) -> int:
    KillSwitch(args.state_dir, Path.cwd()).assert_alive("lessons", args.lessons_command)
    path = args.lessons_file if args.lessons_file is not None else DEFAULT_LESSONS_PATH
    if args.lessons_command == "status":
        active = load_active_lessons(path)
        if args.json:
            _print_json({"lessons_path": str(path), "active_count": len(active), "active_lessons": active})
        else:
            print(f"LESSONS · {len(active)} active defect class(es) · {_safe_text(path)}")
            for defect_class in sorted(active):
                row = active[defect_class]
                level = "HARD_BLOCK" if row["hard_block"] else "WARN"
                print(f"  [{level}] {defect_class} · hits={row['hit_count']} · {_safe_text(row['counter_rule'])}")
        return 0
    if args.lessons_command == "verify":
        if args.min_count is not None and args.min_count < 0:
            raise ValueError("--min-count must be non-negative")
        ok, errors, entries = verify_lessons_chain(
            path, expected_head_hash=args.expected_head, expected_min_count=args.min_count
        )
        head = entries[-1].get("entry_hash", "") if entries else GENESIS
        if args.json:
            _print_json({"ok": ok, "lessons_path": str(path), "entries": len(entries),
                         "head_hash": head, "errors": errors})
        else:
            print(f"LESSONS {'VERIFIED' if ok else 'FAILED'} · {len(entries)} entries · {_safe_text(head)}")
            for reason in errors:
                print(_safe_text(reason), file=sys.stderr)
        return 0 if ok else 1
    _refuse_site_lock_outputs(logs=(path,))
    entry = retire_lesson(path, defect_class=args.defect_class, reason=args.reason)
    if args.json:
        _print_json(entry)
    else:
        print(f"LESSONS · retired {entry['defect_class']} · entry {entry['entry_hash'][:12]}")
    return 0


def main(argv=None) -> int:
    preflight_error = _runtime_preflight_error()
    if preflight_error is not None:
        sys.stderr.write(preflight_error + "\n")
        return EXIT_CLI_USAGE
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    lazy = _extract_lazy_invocation(raw_argv)
    if lazy is not None:
        lazy_cmd, lazy_argv, lazy_offline = lazy
        try:
            if (lazy_offline or is_offline_env_enabled()) and not any(
                tok in {"-h", "--help"} for tok in lazy_argv
            ):
                install_offline_audit_hook(allow_loopback=(lazy_cmd in _OFFLINE_LOOPBACK_SUBCOMMANDS))
            return _dispatch_lazy_subcommand(lazy_cmd, lazy_argv)
        except KeyboardInterrupt:
            return 130
        except KillSwitchTripped as error:
            print(f"frontier: {_safe_text(error)}", file=sys.stderr)
            return 130
        except BudgetExceededError as error:
            print(f"frontier: {_safe_text(error)}", file=sys.stderr)
            return 42
        except OfflineNetworkBlockedError as error:
            print(
                f"frontier: {_safe_text(error)} "
                "(remove --offline / unset FRONTIER_OFFLINE to permit network access)",
                file=sys.stderr,
            )
            return EXIT_CLI_USAGE
        except (BinaryDocumentError, CliUsageError) as error:
            print(f"frontier: {_safe_text(error)}", file=sys.stderr)
            return EXIT_CLI_USAGE
        except (OSError, RuntimeError, ValueError, RecursionError) as error:
            print(f"frontier: {_safe_text(error)}", file=sys.stderr)
            return 1
        except Exception as error:
            print(
                f"frontier: internal error ({type(error).__name__}): {_safe_text(error)}",
                file=sys.stderr,
            )
            return EXIT_INTERNAL_ERROR
    try:
        args = _parser().parse_args(raw_argv)
    except SystemExit as error:
        if error.code is None:
            return 0
        return int(error.code) if isinstance(error.code, int) else 1
    try:
        if bool(getattr(args, "offline", False)) or is_offline_env_enabled():
            install_offline_audit_hook(allow_loopback=(args.command in _OFFLINE_LOOPBACK_SUBCOMMANDS))
        if args.command in {"run", "ask"}:
            return _run(args)
        if args.command == "gather":
            return _gather(args)
        if args.command == "desk-run":
            return _desk_run(args)
        if args.command == "check-falsifiers":
            watchdog_argv, _ = _strip_flag_from_argv(raw_argv, "--offline", _WATCHDOG_VALUE_FLAGS)
            return _watchdog_main(watchdog_argv)
        if args.command == "dissent":
            return _dissent(args)
        if args.command == "verify-dissent":
            receipt = verify_dissent_packet(
                args.dissent_dir.absolute(),
                audit_path=args.audit_trace.absolute() if args.audit_trace is not None else None,
            )
            if args.json:
                _print_json({"verified": True, "dissent_dir": str(args.dissent_dir.absolute()), "dissent_id": receipt["dissent_id"]})
            else:
                print(f"VERIFIED · dissent packet {receipt['dissent_id']} and sealed audit chain")
            return 0
        if args.command == "trap-run":
            return _trap_run(args)
        if args.command == "eval":
            report = run_eval_suite(args.evalset, args.config)
            if args.json:
                _print_json(report)
            else:
                print(
                    f"EVAL {'PASS' if report['ok'] else 'FAIL'} · {report['passed']}/{report['total']} · "
                    f"${report['total_cost_usd']:.4f}"
                )
            return 0 if report["ok"] else 1
        if args.command == "socratic":
            return _socratic(args)
        if args.command == "reconcile":
            return _reconcile(args)
        if args.command == "recall":
            return _recall(args)
        if args.command == "release-variant":
            return _release_variant(args)
        if args.command == "lessons":
            return _lessons(args)
        if args.command == "gauntlet":
            report = run_gauntlet()
            if args.json:
                _print_json(report)
            else:
                passed = sum(1 for s in report["steps"].values() if s["ok"])
                print(
                    f"GAUNTLET {'PASS' if report['ok'] else 'FAIL'} · "
                    f"{passed}/{len(report['steps'])} pillars · "
                    f"{report['elapsed_sec']:.2f}s · ${report['total_cost_usd']:.4f}"
                )
            return 0 if report["ok"] else 1
        if args.command == "memory-status":
            mem_target = (
                args.memory_dir
                if args.memory_dir is not None
                else (args.state_dir / "memory")
            )
            report = EditorialMemory(assert_non_symlink_dir(mem_target)).status()
            if args.json:
                _print_json(report)
            else:
                shifts = report["shifts"]
                print(
                    f"MEMORY VERIFIED · {report['positions_count']} position(s) · "
                    f"{report['revisions_count']} shift(s) "
                    f"(held={shifts['held']}, refined={shifts['refined']}, reversed={shifts['reversed']}) · "
                    f"mind-map {report['mind_map_nodes']} nodes / {report['mind_map_edges']} edges"
                )
            return 0
        if args.command == "verify-audit":
            result = (verify_audit_log(args.trace) if args.trace.is_file() else
                      AuditVerificationResult(False, 0, GENESIS, ["Audit trace does not exist"]))
            if args.json:
                _print_json(result._asdict())
            else:
                print(f"{'VERIFIED' if result.ok else 'FAILED'} · {result.entries} entries · {result.head_hash}")
                for reason in result.errors:
                    print(_safe_text(reason), file=sys.stderr)
            return 0 if result.ok else 1

        if args.command == "verify-packet":
            verify_packet(
                args.output_run_dir.absolute(),
                audit_path=args.audit_trace.absolute() if args.audit_trace is not None else None,
            )
            freshness = None
            if args.check_freshness:
                freshness = check_packet_freshness(
                    args.output_run_dir.absolute(),
                    stale_days=args.stale_days,
                    as_of_utc=args.as_of_utc,
                    workspace_root=Path.cwd().resolve(),
                    source_root=args.source_root,
                )
            if args.json:
                payload = {"verified": True, "output_run_dir": str(args.output_run_dir.absolute())}
                if freshness is not None:
                    payload["freshness"] = freshness
                _print_json(payload)
            else:
                print("VERIFIED · packet artifacts and audit chain")
                if freshness is not None:
                    s = freshness["summary"]
                    print(
                        f"FRESHNESS (as of {freshness['as_of_utc']}, stale>{freshness['stale_days']}d) · "
                        f"{s['current']} Current · {s['stale']} Stale · {s['missing']} Missing"
                    )
            return 0
        if args.command == "budget":
            ledger = BudgetController(args.state_dir, "operator", 0, 0, 0, 0, ModelPricing(0, 0, 0, 0))
            count = ledger.settle_orphaned(_safe_text(args.reason))
            print(f"Settled {count} orphaned paid reservation(s)")
            return 0
        if args.command == "publish":
            return _publish(args)
        if args.command in ("redline", "spike"):
            return _redline(args)
        if args.command == "diff":
            return _diff(args)

        if args.command == "doctor":
            report = run_doctor()
            if args.json:
                _print_json(report)
            else:
                print(f"Python {report['python']['version']} ({'OK' if report['python']['ok'] else 'FAIL'})")
                for name, info in report["local_backends"].items():
                    print(f"  {name}: {'reachable' if info['reachable'] else 'offline'} ({info['url']})")
                print(f"Replay fixture: {'OK' if report['replay_fixture']['ok'] else 'MISSING'}")
                creds = report["credentials"]
                print(f"Gemini key: {'present' if creds['gemini_api_key_present'] else 'not set'} · "
                      f"Keenable key: {'present' if creds['keenable_api_key_present'] else 'not set'} · "
                      f"Tavily key: {'present' if creds['tavily_api_key_present'] else 'not set'}")
            return 0 if report["ok"] else 1

        kill = KillSwitch(args.state_dir, Path.cwd())
        if args.command == "kill":
            kill.trip(_safe_text(args.reason), "cli")
            print(f"KILL_SWITCH tripped · {_safe_text(kill.reason)}")
        elif args.command == "resume":
            kill.clear()
            print("KILL_SWITCH cleared")
        else:
            monitor = LiveMonitor.observe(args.state_dir, kill)
            if args.command == "monitor":
                if not 0 <= args.port <= 65535:
                    raise ValueError("Port must be between 0 and 65535")
                with MonitorServer(monitor, args.port) as server:
                    if server.fallback_used:
                        print(
                            f"frontier: port {server.requested_port} in use; bound monitor to {server.url}",
                            file=sys.stderr,
                        )
                    print(server.url, flush=True)
                    try:
                        threading.Event().wait()
                    except KeyboardInterrupt:
                        pass
            else:
                state = monitor.snapshot()
                if args.json:
                    _print_json(state)
                else:
                    print(f"{_safe_text(state['status'])} · {_safe_text(state['run_id'] or 'no run')} · "
                          f"{_safe_text(state['stage'] or 'idle')} {state['stage_index']}/{state['total_stages']}")
                    print(f"Spend ${state['cost_usd']:.4f} run · ${state['total_cost_usd']:.4f} total · "
                          f"{state['guardrail_blocks']} guardrail blocks · "
                          f"{state['sources_quarantined']} sources quarantined")
                    print("KILL_SWITCH " + (f"TRIPPED · {_safe_text(state['kill_reason'])}"
                                            if state["kill_switch_tripped"] else "clear"))
        return 0
    except KeyboardInterrupt:
        return 130
    except KillSwitchTripped as error:
        print(f"frontier: {_safe_text(error)}", file=sys.stderr)
        return 130
    except BudgetExceededError as error:
        print(f"frontier: {_safe_text(error)}", file=sys.stderr)
        return 42
    except OfflineNetworkBlockedError as error:
        print(
            f"frontier: {_safe_text(error)} "
            "(remove --offline / unset FRONTIER_OFFLINE to permit network access)",
            file=sys.stderr,
        )
        return EXIT_CLI_USAGE
    except (BinaryDocumentError, CliUsageError) as error:
        print(f"frontier: {_safe_text(error)}", file=sys.stderr)
        return EXIT_CLI_USAGE
    except (OSError, RuntimeError, ValueError, RecursionError) as error:
        print(f"frontier: {_safe_text(error)}", file=sys.stderr)
        return 1
    except Exception as error:
        print(
            f"frontier: internal error ({type(error).__name__}): {_safe_text(error)}",
            file=sys.stderr,
        )
        return EXIT_INTERNAL_ERROR
