"""Local operator commands for editorial runs, audit verification, and emergency stops."""

import argparse
import json
import os
import re
import sys
import threading
from dataclasses import asdict
from pathlib import Path

from frontier._files import resolve_trusted_root
from frontier.config import BACKENDS, SEARCH_BACKENDS, FrontierConfig
from frontier.doctor import run_doctor
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.publish import publish_packets
from frontier.safety.audit import AuditVerificationResult, GENESIS, redact_secrets, verify_audit_log
from frontier.safety.budget import BudgetController, ModelPricing
from frontier.safety.killswitch import KillSwitch
from frontier.safety.monitor import LiveMonitor, MonitorServer
from frontier.trap_runner import run_trap_suite


def _parser():
    parser = argparse.ArgumentParser(prog="frontier", description="The Frontier private editorial writer")
    subcommands = parser.add_subparsers(dest="command", required=True)
    run = subcommands.add_parser("run", help="Prepare a private editorial review packet")
    run.add_argument("--corpus", type=Path, default=Path("examples/corpus"))
    run.add_argument("--backend", choices=BACKENDS)
    run.add_argument("--model")
    run.add_argument("--api-base", help="OpenAI-compatible / Ollama chat completions URL")
    run.add_argument("--search-backend", choices=SEARCH_BACKENDS)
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
    run.add_argument("--env-file", type=Path, help="Explicit local configuration file")
    for name in ("state", "output", "traces"):
        run.add_argument(f"--{name}-dir", type=Path)
    run.add_argument("--run-id")
    run.add_argument("--json", action="store_true")

    trap = subcommands.add_parser("trap-run", help="Run isolated corpus cases and export verified traces")
    trap.add_argument("--input-dir", required=True, type=Path)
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
    budget = subcommands.add_parser("budget", help="Manage the local paid spend ledger")
    budget_subcommands = budget.add_subparsers(dest="budget_command", required=True)
    settle = budget_subcommands.add_parser("settle", help="Charge the reserved amount for orphaned requests")
    settle.add_argument("--state-dir", type=Path, default=Path("state"))
    settle.add_argument("--reason", default="Operator recovered orphaned reservation")

    pub = subcommands.add_parser("publish", help="Render completed packets to a static offline HTML broadsheet")
    pub.add_argument("--output-dir", type=Path, default=Path("output"))
    pub.add_argument("--site-dir", type=Path, default=Path("site"))
    pub.add_argument("--json", action="store_true")

    doc = subcommands.add_parser("doctor", help="Check local Python, OSS backends, replay fixture, and key presence")
    doc.add_argument("--json", action="store_true")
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
        reviewer_name=args.reviewer_name,
        state_dir=state_dir, output_dir=output_dir, traces_dir=traces_dir,
    )
    if config.enable_search_grounding:
        print(
            "frontier: warning: --enable-search-grounding is suppressed on untrusted corpus prompts",
            file=sys.stderr,
        )
    if (config.backend == "replay") != (args.replay_file is not None):
        raise ValueError("Use --replay-file with --backend replay")
    if args.record_file is not None and config.backend != "gemini-api":
        raise ValueError("--record-file requires --backend gemini-api")
    killswitch = KillSwitch(config.state_dir, cwd)
    outcome = FrontierPipeline(config, killswitch=killswitch).run(
        args.corpus, run_id=args.run_id,
        replay_file=resolve_trusted_root(args.replay_file) if args.replay_file is not None else None,
        record_file=resolve_trusted_root(args.record_file) if args.record_file is not None else None,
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


def main(argv=None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as error:
        return int(error.code)
    try:
        if args.command == "run":
            return _run(args)
        if args.command == "trap-run":
            return _trap_run(args)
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
            print("VERIFIED · packet artifacts and audit chain")
            return 0
        if args.command == "budget":
            ledger = BudgetController(args.state_dir, "operator", 0, 0, 0, 0, ModelPricing(0, 0, 0, 0))
            count = ledger.settle_orphaned(_safe_text(args.reason))
            print(f"Settled {count} orphaned paid reservation(s)")
            return 0
        if args.command == "publish":
            summary = publish_packets(args.output_dir, args.site_dir)
            if args.json:
                _print_json(summary)
            else:
                print(f"Published {summary['articles_published']} article(s) to {_safe_text(summary['index_path'])}")
            return 0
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
                      f"Keenable key: {'present' if creds['keenable_api_key_present'] else 'not set'}")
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
    except (OSError, RuntimeError, ValueError, RecursionError) as error:
        print(f"frontier: {_safe_text(error)}", file=sys.stderr)
        return 1
