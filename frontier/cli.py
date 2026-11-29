"""Local operator commands for editorial runs, audit verification, and emergency stops."""

import argparse
import json
import os
import re
import sys
import threading
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

from frontier._files import assert_non_symlink_dir, resolve_trusted_root
from frontier.claim_diff import run_claim_diff
from frontier.config import BACKENDS, BEATS, MODES, SEARCH_BACKENDS, FrontierConfig
from frontier.desk import FrontierDeskRunner
from frontier.dissent import DISSENT_VOICES, run_dissent, verify_dissent_packet
from frontier.doctor import run_doctor
from frontier.eval_runner import run_eval_suite
from frontier.freshness import check_packet_freshness
from frontier.gauntlet import run_gauntlet
from frontier.memory import EditorialMemory
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.publish import publish_packets
from frontier.redline import run_recheck, run_redline
from frontier.research.airlock import UserQuery
from frontier.research.gather import GATHER_BACKENDS, gather_corpus, normalize_gather_backend
from frontier.socratic import run_socratic_seminar
from frontier.safety.audit import AuditTrail, AuditVerificationResult, GENESIS, redact_secrets, verify_audit_log
from frontier.safety.budget import BudgetController, BudgetExceededError, ModelPricing, default_pricing_for_model
from frontier.safety.guardrails import FirewallBlocked
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped
from frontier.safety.monitor import LiveMonitor, MonitorServer
from frontier.trap_runner import run_trap_pack, run_trap_suite
from frontier.watchdog import main as _watchdog_main, register_watchdog_subparser


def _parser():
    parser = argparse.ArgumentParser(prog="frontier", description="The Frontier private editorial writer")
    subcommands = parser.add_subparsers(dest="command", required=True)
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
    redline.add_argument("--strict", action="store_true", help="Exit 1 when any Tier 1/2 finding is detected")
    redline.add_argument("--json", action="store_true")

    diff_cmd = subcommands.add_parser(
        "diff",
        help="Silent-Walkback & Numeric Shift Hunter comparing two document versions ($0.00)",
    )
    diff_cmd.add_argument("--before", required=True, type=Path, help="Earlier document version (v1)")
    diff_cmd.add_argument("--after", required=True, type=Path, help="Later document version (v2)")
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
    return parser


def _print_json(value):
    print(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str))


def _safe_text(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", redact_secrets(str(value)))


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


def _run(args):
    cwd = resolve_trusted_root(Path.cwd())
    root, state_dir, output_dir, traces_dir = _resolve_workspace(
        cwd, args.state_dir, args.output_dir, args.traces_dir, (args.record_file,),
    )
    env_file = resolve_trusted_root(args.env_file) if args.env_file is not None else None
    # Environment files are explicitly opted in and scoped to the invocation directory.
    if env_file is not None and not env_file.is_relative_to(root) and not env_file.is_relative_to(cwd):
        raise ValueError("The environment file must be within the configured workspace")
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
        raise ValueError("Use --replay-file with --backend replay")
    if args.record_file is not None and config.backend != "gemini-api":
        raise ValueError("--record-file requires --backend gemini-api")
    corpus_target = (
        args.corpus
        if args.corpus is not None
        else (Path("examples/corpus") if config.search_backend == "local" else None)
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


def main(argv=None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as error:
        return int(error.code)
    try:
        if args.command in {"run", "ask"}:
            return _run(args)
        if args.command == "gather":
            return _gather(args)
        if args.command == "desk-run":
            return _desk_run(args)
        if args.command == "check-falsifiers":
            return _watchdog_main(list(argv) if argv is not None else sys.argv[1:])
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
            def _stream_turn(turn: dict) -> None:
                print(f"Q{turn['turn']}: {_safe_text(turn['question'])}", flush=True)
                print(f"A{turn['turn']}: {_safe_text(turn['answer'])}", flush=True)

            session = run_socratic_seminar(
                args.packet,
                state_dir=args.state_dir,
                audit_out=args.audit_out,
                max_turns=args.max_turns,
                on_turn=None if args.json else _stream_turn,
            )
            if args.json:
                _print_json(session)
            else:
                print(
                    f"SOCRATIC SEMINAR · {len(session['challenges'])} challenges · "
                    f"{len(session['turns'])} turns · audit: {_safe_text(session['audit_path'])}",
                    flush=True,
                )
            return 0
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
            summary = publish_packets(
                args.output_dir,
                args.site_dir,
                workspace_root=Path.cwd().resolve(),
                source_root=args.source_root,
            )
            if args.json:
                _print_json(summary)
            else:
                print(f"Published {summary['articles_published']} article(s) to {_safe_text(summary['index_path'])}")
            return 0
        if args.command in ("redline", "spike"):
            op_kill = KillSwitch(args.state_dir, Path.cwd())
            if args.recheck is not None:
                if args.lock is None:
                    raise ValueError("--recheck requires --lock <path.claims.lock>")
                conflicts = []
                if args.draft is not None:
                    conflicts.append("draft")
                if args.receipts is not None:
                    conflicts.append("--receipts")
                if args.html is not None:
                    conflicts.append("--html")
                if args.strict:
                    conflicts.append("--strict")
                if args.line is not None:
                    conflicts.append("--line")
                if args.ignore_line:
                    conflicts.append("--ignore-line")
                if conflicts:
                    raise ValueError(f"--recheck cannot be combined with: {', '.join(conflicts)}")
                report = run_recheck(
                    args.lock,
                    args.recheck,
                    correction_html_path=args.correction_html,
                    expect_seal=args.expect_seal,
                    killswitch=op_kill,
                )
                if args.json:
                    _print_json(report)
                else:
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
                return 1 if report["stale"] else 0

            if args.correction_html is not None:
                raise ValueError("--correction-html requires --recheck <dir> --lock <file>")
            if args.expect_seal:
                raise ValueError("--expect-seal requires --recheck <dir> --lock <file>")
            if args.draft is None:
                raise ValueError("Provide a draft file path (or use --recheck <dir> --lock <file>)")
            report = run_redline(
                args.draft,
                receipts_dir=args.receipts,
                lock_path=args.lock,
                html_path=args.html,
                focus_line=args.line,
                ignore_lines=tuple(args.ignore_line or ()),
                strict=args.strict,
                killswitch=op_kill,
            )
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
            return 0 if report["ok"] else 1

        if args.command == "diff":
            op_kill = KillSwitch(args.state_dir, Path.cwd())
            report = run_claim_diff(args.before, args.after, strict=args.strict, killswitch=op_kill)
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
            return 0 if report["ok"] else 1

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
    except (OSError, RuntimeError, ValueError, RecursionError, ArithmeticError, KeyError, TypeError) as error:
        print(f"frontier: {_safe_text(error)}", file=sys.stderr)
        return 1
