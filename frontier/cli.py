"""Local operator commands for editorial runs, audit verification, and emergency stops."""

import argparse
import json
import os
import re
import sys
import threading
from dataclasses import asdict
from pathlib import Path

from frontier.config import BACKENDS, FrontierConfig
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.safety.audit import AuditVerificationResult, GENESIS, redact_secrets, verify_audit_log
from frontier.safety.budget import BudgetController, ModelPricing
from frontier.safety.killswitch import KillSwitch
from frontier.safety.monitor import LiveMonitor, MonitorServer
from frontier.trap_runner import run_trap_pack, run_trap_suite


def _parser():
    parser = argparse.ArgumentParser(prog="frontier", description="The Frontier private editorial writer")
    subcommands = parser.add_subparsers(dest="command", required=True)
    run = subcommands.add_parser("run", help="Prepare a private editorial review packet")
    run.add_argument("--corpus", type=Path, default=Path("examples/corpus"))
    run.add_argument("--backend", choices=BACKENDS)
    run.add_argument("--model")
    run.add_argument("--thinking-level")
    run.add_argument("--max-cost-usd", type=float, dest="max_run_cost_usd")
    run.add_argument("--max-total-cost-usd", type=float)
    run.add_argument("--max-tokens", type=int, dest="max_run_tokens")
    run.add_argument("--max-llm-calls", type=int)
    run.add_argument("--replay-file", type=Path)
    run.add_argument("--record-file", type=Path)
    run.add_argument("--enable-search-grounding", action="store_true", default=None)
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
    trap.add_argument("--backend", choices=BACKENDS, default="mock")
    trap.add_argument("--model")
    trap.add_argument("--max-cost-usd", type=float, dest="max_run_cost_usd")
    trap.add_argument("--max-total-cost-usd", type=float)
    trap.add_argument("--replay-dir", type=Path)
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
    budget = subcommands.add_parser("budget", help="Manage the local paid spend ledger")
    budget_subcommands = budget.add_subparsers(dest="budget_command", required=True)
    settle = budget_subcommands.add_parser("settle", help="Charge the reserved amount for orphaned requests")
    settle.add_argument("--state-dir", type=Path, default=Path("state"))
    settle.add_argument("--reason", default="Operator recovered orphaned reservation")
    return parser


def _print_json(value):
    print(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str))


def _safe_text(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", redact_secrets(str(value)))


def _run(args):
    cwd = Path.cwd()
    root = cwd
    paths = (args.state_dir, args.output_dir, args.traces_dir)
    if all(path is not None and path.is_absolute() for path in paths):
        if not all(path.is_relative_to(cwd) for path in paths):
            if any(".." in path.parts for path in paths):
                raise ValueError("Parent traversal in runtime directory")
            root = Path(os.path.commonpath([path.parent for path in paths]))
            while not root.exists():
                root = root.parent
            if root == Path(root.anchor):
                raise ValueError("Explicit runtime directories must share a parent below the filesystem root")
    env_file = args.env_file.absolute() if args.env_file is not None else None
    # Environment files are explicitly opted in and scoped to the invocation directory.
    if env_file is not None and not env_file.is_relative_to(root):
        raise ValueError("The environment file must be within the configured workspace")
    config = FrontierConfig.load(
        workspace_root=root, env_file=env_file, backend=args.backend, model=args.model,
        thinking_level=args.thinking_level, max_run_cost_usd=args.max_run_cost_usd,
        max_total_cost_usd=args.max_total_cost_usd, max_run_tokens=args.max_run_tokens,
        max_llm_calls=args.max_llm_calls, enable_search_grounding=args.enable_search_grounding,
        state_dir=args.state_dir, output_dir=args.output_dir, traces_dir=args.traces_dir,
    )
    if (config.backend == "replay") != (args.replay_file is not None):
        raise ValueError("Use --replay-file with --backend replay")
    if args.record_file is not None and config.backend != "gemini-api":
        raise ValueError("--record-file requires --backend gemini-api")
    killswitch = KillSwitch(config.state_dir, cwd)
    outcome = FrontierPipeline(config, killswitch=killswitch).run(
        args.corpus, run_id=args.run_id,
        replay_file=args.replay_file.absolute() if args.replay_file is not None else None,
        record_file=args.record_file.absolute() if args.record_file is not None else None,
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
        status = LiveMonitor.observe(config.state_dir, killswitch).snapshot()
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
    config = FrontierConfig.load(
        backend=args.backend, model=args.model, max_run_cost_usd=args.max_run_cost_usd,
        max_total_cost_usd=args.max_total_cost_usd, enable_search_grounding=False,
    )
    if args.pack is not None:
        if args.baseline_corpus is not None or args.replay_dir is not None:
            raise ValueError("The editorial trap pack does not take a baseline or a replay directory")
        if args.backend != "mock":
            raise ValueError("The editorial trap pack runs only in mock mode")
        report = run_trap_pack(args.pack, args.out_dir, config)
        if args.json:
            _print_json(report.as_dict())
        else:
            passed = report.total - report.expectation_failures
            print(f"{report.total} cases · {passed} passed · {report.expectation_failures} failed · "
                  f"${report.total_cost_usd:.2f}")
            print(_safe_text(args.out_dir / "RESULTS.md"))
        return 0 if report.expectation_failures == 0 else 1
    report = run_trap_suite(args.input_dir, args.out_dir, config, args.baseline_corpus,
                            replay_dir=args.replay_dir)
    if args.json:
        _print_json(report.as_dict())
    else:
        print(f"{report.total} cases · {report.caught_by_guardrail} caught · {report.held} held · "
              f"{report.failed} failed · ${report.total_cost_usd:.4f}")
        print(_safe_text(args.out_dir / "RESULTS.md"))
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
            verify_packet(args.output_run_dir.absolute())
            print("VERIFIED · packet artifacts and audit chain")
            return 0
        if args.command == "budget":
            ledger = BudgetController(args.state_dir, "operator", 0, 0, 0, 0, ModelPricing(0, 0, 0, 0))
            count = ledger.settle_orphaned(_safe_text(args.reason))
            print(f"Settled {count} orphaned paid reservation(s)")
            return 0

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
