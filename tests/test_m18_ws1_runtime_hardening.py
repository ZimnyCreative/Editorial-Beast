"""WS-1 runtime, CLI, slowloris/deadline, monitor port fallback, binary refusal, and exit-code tests."""

from __future__ import annotations

import ast
import csv
import errno
import http.server
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from frontier import __main__ as main_mod
from frontier import cli as cli_mod
from frontier import reconcile as reconcile_mod
from frontier._document import (
    CSV_FIELD_SIZE_LIMIT,
    BinaryDocumentError,
    check_not_binary,
    document_view,
    ensure_bounded_csv_limit,
)
from frontier.config import FrontierConfig
from frontier.corpus import ingest_corpus, ingest_corpus_file
from frontier.llm import LLMRequest, OpenAICompatibleBackend, _Cancellation, _urllib_transport
from frontier.redline import run_redline
from frontier.safety.audit import AuditTrail
from frontier.safety.budget import BudgetController, BudgetExceededError, ModelPricing
from frontier.safety.guardrails import ExecutionGuard
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped
from frontier.safety.monitor import LiveMonitor, MonitorServer

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(argv: list[str], *, env_overrides: dict[str, str | None] | None = None) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    saved: dict[str, str | None] = {}
    if env_overrides:
        for k, v in env_overrides.items():
            saved[k] = os.environ.get(k)
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    try:
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_mod.main(argv)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return code, out.getvalue(), err.getvalue()


class PreflightAndColdStartTests(unittest.TestCase):
    def test_entrypoint_files_are_python38_ast_compatible(self) -> None:
        for rel in ("frontier/__main__.py", "frontier/cli.py"):
            src = (REPO_ROOT / rel).read_text(encoding="utf-8")
            ast.parse(src, filename=rel, feature_version=(3, 8))

    def test_preflight_guard_rejects_old_python_and_non_posix_cleanly(self) -> None:
        py_err = main_mod._runtime_preflight_error(version_info=(3, 11, 9), os_name="posix")
        self.assertIsNotNone(py_err)
        self.assertIn("3.12", py_err)
        self.assertNotIn("\n", py_err)

        win_err = main_mod._runtime_preflight_error(version_info=(3, 12, 4), os_name="nt")
        self.assertIsNotNone(win_err)
        self.assertIn("POSIX", win_err)
        self.assertNotIn("\n", win_err)

        self.assertIsNone(main_mod._runtime_preflight_error(version_info=(3, 12, 0), os_name="posix"))

        with mock.patch.object(cli_mod.sys, "version_info", (3, 10, 12)):
            code, out, err = _run_cli(["--help"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("Python 3.12+", err)
        self.assertNotIn("Traceback", err)

        with mock.patch.object(cli_mod.os, "name", "nt"):
            code, out, err = _run_cli(["--help"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("POSIX", err)
        self.assertNotIn("Traceback", err)

        # Verify __main__._run_module_main() exits 2 before importing frontier.cli.
        err_buf = io.StringIO()
        with (
            mock.patch.object(main_mod.sys, "version_info", (3, 9, 18)),
            redirect_stderr(err_buf),
        ):
            mcode = main_mod._run_module_main()
        self.assertEqual(mcode, 2)
        self.assertIn("Python 3.12+", err_buf.getvalue())
        self.assertNotIn("Traceback", err_buf.getvalue())

    def test_zero_key_cold_start_fails_fast_with_actionable_hint(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-cold-") as tmp:
            empty_home = Path(tmp) / "home"
            empty_home.mkdir()
            scrubbed = {
                "HOME": str(empty_home),
                "FRONTIER_BACKEND": None,
                "GEMINI_API_KEY": None,
                "GEMINI_API_KEY_FILE": None,
                "OPENAI_API_KEY": None,
                "FRONTIER_API_BASE": None,
                "OPENAI_API_BASE": None,
                "OLLAMA_API_BASE": None,
            }
            for argv in (
                ["ask", "Will inflation cool this quarter?"],
                ["run"],
                ["ask", "Will inflation cool?", "--backend", "gemini-api"],
                ["run", "--backend", "gemini-api"],
            ):
                code, out, err = _run_cli(argv, env_overrides=scrubbed)
                self.assertEqual(code, 2, f"Expected exit 2 for {argv}, got {code}: {err}")
                self.assertEqual(out, "")
                lines = [ln for ln in err.strip().splitlines() if ln.strip()]
                self.assertEqual(len(lines), 2, f"Expected crisp 2-line hint, got: {lines}")
                self.assertIn("python3 -m frontier proof", err)
                self.assertIn("python3 -m frontier gauntlet", err)
                self.assertIn("--backend replay", err)
                self.assertNotIn("Traceback", err)


class HelpAndLazyDispatchTests(unittest.TestCase):
    def test_streamlined_help_vs_help_all_and_subcommand_help(self) -> None:
        code, out, err = _run_cli(["--help"])
        self.assertEqual((code, err), (0, ""))
        for core in ("proof", "redteam", "verify", "gauntlet", "redline", "diff", "reconcile", "recall", "--help-all"):
            self.assertIn(core, out)
        # Plumbing commands stay tucked in --help-all, not the default Screen-1 help.
        self.assertNotIn("verify-dissent", out)
        self.assertNotIn("desk-run", out)

        code_h, out_h, err_h = _run_cli(["-h"])
        self.assertEqual((code_h, err_h, out_h), (0, "", out))

        code_all, out_all, err_all = _run_cli(["--help-all"])
        self.assertEqual((code_all, err_all), (0, ""))
        for cmd in ("proof", "verify", "redteam", "desk-run", "verify-dissent", "release-variant", "lessons", "trap-run"):
            self.assertIn(cmd, out_all)

        code_sub, out_sub, err_sub = _run_cli(["redline", "--help"])
        self.assertEqual((code_sub, err_sub), (0, ""))
        self.assertIn("--recheck", out_sub)

    def test_lazy_dispatch_hooks_for_proof_verify_redteam(self) -> None:
        # Missing modules fail cleanly with exit 2 and zero traceback.
        for cmd, mod_name in (
            ("proof", "frontier.proof"),
            ("verify", "frontier.tamper_verify"),
            ("redteam", "frontier.redteam"),
        ):
            with mock.patch.dict(sys.modules, {mod_name: None}):
                code, out, err = _run_cli([cmd, "--json"])
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn(mod_name, err)
            self.assertNotIn("Traceback", err)

        # Injected modules receive exact remaining argv and control exit code.
        for cmd, mod_name, fn_name, extra in (
            ("proof", "frontier.proof", "run_proof_cli", ["--json"]),
            ("verify", "frontier.tamper_verify", "run_verify_cli", ["/tmp/pkt", "--tamper-test", "--json"]),
            ("redteam", "frontier.redteam", "run_redteam_cli", ["--pack", "/tmp/p", "--json"]),
        ):
            seen: list[list[str]] = []
            stub = types.ModuleType(mod_name)

            def _entry(sub_argv: list[str], _seen=seen) -> int:
                _seen.append(list(sub_argv))
                return 0

            setattr(stub, fn_name, _entry)
            with mock.patch.dict(sys.modules, {mod_name: stub}):
                code, _, err = _run_cli([cmd, *extra])
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(seen, [extra])


class SlowlorisSubprocessAndMonitorTests(unittest.TestCase):
    def test_preconnect_expired_deadline_fails_before_socket(self) -> None:
        cancel = _Cancellation(deadline=time.monotonic() - 0.1)
        with self.assertRaises(TimeoutError):
            cancel.connect(("127.0.0.1", 1), 5.0, None)

    def test_urllib_transport_enforces_monotonic_deadline_against_slowloris(self) -> None:
        stop_event = threading.Event()

        class SlowlorisHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "1000")
                self.end_headers()
                try:
                    for _ in range(100):
                        if stop_event.is_set():
                            break
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(0.05)
                except OSError:
                    pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowlorisHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/slow"
            cancel = _Cancellation()
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                _urllib_transport(url, b"{}", {"Content-Type": "application/json"}, 0.25, cancel)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.5, f"Slowloris exceeded monotonic deadline: {elapsed:.2f}s")
        finally:
            stop_event.set()
            server.shutdown()
            server.server_close()

    def test_openai_compatible_backend_enforces_slowloris_deadline(self) -> None:
        stop_event = threading.Event()

        class SlowChatHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "500")
                self.end_headers()
                try:
                    for _ in range(100):
                        if stop_event.is_set():
                            break
                        self.wfile.write(b"{")
                        self.wfile.flush()
                        time.sleep(0.05)
                except OSError:
                    pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowChatHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="eb-ws1-oai-") as tmp:
                root = Path(tmp)
                cfg = FrontierConfig(
                    workspace_root=root,
                    backend="openai-compatible",
                    api_base=f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
                    step_timeout_sec=0.3,
                )
                ks = KillSwitch(cfg.state_dir, root)
                budget = BudgetController(
                    cfg.state_dir, "slow-test", 1.0, 10.0, 10000, 5, ModelPricing(0, 0, 0, 0),
                )
                backend = OpenAICompatibleBackend(cfg, ks, budget, None)
                t0 = time.monotonic()
                with self.assertRaises(TimeoutError):
                    backend.generate(LLMRequest(stage="inquiry", system_prompt="sys", user_prompt="usr"))
                self.assertLess(time.monotonic() - t0, 1.5)
        finally:
            stop_event.set()
            server.shutdown()
            server.server_close()

    def test_kill_process_group_terminates_child_and_grandchild(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-pg-") as tmp:
            pid_file = Path(tmp) / "grandchild.pid"
            script = (
                "import os, subprocess, sys, time; "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
                "time.sleep(60)"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", script],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            deadline = time.monotonic() + 5.0
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(pid_file.exists(), "Grandchild PID file not created")
            grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())

            cli_mod._kill_process_group(proc)
            self.assertIsNotNone(proc.poll())
            # Grandchild must also be gone (os.kill(pid, 0) raises ProcessLookupError).
            gone = False
            for _ in range(40):
                try:
                    os.kill(grandchild_pid, 0)
                except ProcessLookupError:
                    gone = True
                    break
                time.sleep(0.02)
            self.assertTrue(gone, f"Orphan grandchild PID {grandchild_pid} survived _kill_process_group")

    def test_monitor_server_falls_back_to_ephemeral_port_on_eaddrinuse(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-mon-") as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            ks = KillSwitch(state_dir, root)
            mon = LiveMonitor(state_dir, "mon-fallback", ks)
            blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                blocker.bind(("127.0.0.1", 0))
                blocker.listen(1)
                occupied_port = blocker.getsockname()[1]

                with self.assertRaises(OSError) as err_ctx:
                    MonitorServer(mon, occupied_port, fallback_to_ephemeral=False)
                self.assertEqual(err_ctx.exception.errno, errno.EADDRINUSE)

                with MonitorServer(mon, occupied_port) as srv:
                    self.assertTrue(srv.fallback_used)
                    self.assertEqual(srv.requested_port, occupied_port)
                    self.assertNotEqual(srv.port, occupied_port)
                    self.assertGreater(srv.port, 0)
                    self.assertEqual(srv.url, f"http://127.0.0.1:{srv.port}")
            finally:
                blocker.close()


class CsvBinaryReconcileAndExitCodeTests(unittest.TestCase):
    def test_csv_field_size_limit_bounded_and_enforced(self) -> None:
        self.assertEqual(ensure_bounded_csv_limit(), CSV_FIELD_SIZE_LIMIT)
        self.assertEqual(csv.field_size_limit(), CSV_FIELD_SIZE_LIMIT)
        huge_cell = "a" * (CSV_FIELD_SIZE_LIMIT + 1024)
        raw_csv = f"col1,col2\n1,{huge_cell}\n"
        with self.assertRaises(csv.Error):
            document_view(".csv", raw_csv.encode("utf-8"), raw_csv)

    def test_binary_magic_byte_refusal_with_conversion_hints(self) -> None:
        samples = (
            ("report.pdf", b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n", "pdftotext"),
            ("disguised.txt", b"%PDF-1.4\nfake text ext\n", "pdftotext"),
            ("sheet.xlsx", b"PK\x03\x04\x14\x00\x00\x00", "uvx markitdown"),
            ("disguised.md", b"PK\x03\x04\x14\x00\x00\x00", "uvx docling"),
            ("blob.txt", b"Header\x00\x01binary payload", "uvx markitdown"),
        )
        for name, raw, expected_tool in samples:
            with self.subTest(name=name):
                with self.assertRaises(BinaryDocumentError) as ctx:
                    check_not_binary(raw, name)
                msg = str(ctx.exception)
                self.assertIn(expected_tool, msg)
                self.assertNotIn("\n", msg)
                with self.assertRaises(BinaryDocumentError):
                    document_view(Path(name).suffix, raw, raw.decode("utf-8", errors="replace"))

        with tempfile.TemporaryDirectory(prefix="eb-ws1-bin-") as tmp:
            root = Path(tmp)
            pdf = root / "filing.pdf"
            pdf.write_bytes(b"%PDF-1.7\n1 0 obj\n")
            disguised = root / "memo.md"
            disguised.write_bytes(b"PK\x03\x04\x14\x00\x00\x00docx")

            # CLI redline refuses binary inputs cleanly with exit 2 and zero traceback.
            for target in (pdf, disguised):
                code, out, err = _run_cli(["redline", str(target), "--state-dir", str(root / "state")])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertNotIn("Traceback", err)
                self.assertTrue(
                    any(tool in err for tool in ("pdftotext", "uvx docling", "uvx markitdown")),
                    f"Missing conversion hint in: {err}",
                )

            # Corpus directory ingestion quarantines disguised binary and surfaces hint.
            corpus_dir = root / "corpus"
            corpus_dir.mkdir()
            (corpus_dir / "bad.txt").write_bytes(b"%PDF-1.7\nfake")
            (corpus_dir / "deck.docx").write_bytes(b"PK\x03\x04\x14\x00")
            state_dir = root / "state"
            ks = KillSwitch(state_dir, root)
            audit = AuditTrail(root / "traces" / "bin.jsonl", "bin-test")
            mon = LiveMonitor(state_dir, "bin-test", ks)
            guard = ExecutionGuard(40)

            with self.assertRaises(BinaryDocumentError):
                ingest_corpus_file(corpus_dir / "bad.txt", guard, ks, audit, mon)

            report = ingest_corpus(corpus_dir, guard, ks, audit, mon)
            self.assertEqual(report.quarantined_sources, 1)
            self.assertTrue(any("pdftotext" in h for h in report.hints))
            self.assertTrue(any("uvx markitdown" in h for h in report.hints))

    def test_reconcile_feed_timeout_exits_4_under_review_with_warrant_never_0(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-rec-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            (receipts / "01_filing.txt").write_text(
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n",
                encoding="utf-8",
            )
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            state_dir = root / "state"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(state_dir, root))

            feed = root / "feed"
            feed.mkdir()
            (feed / "01_filing.txt").write_text(
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n",
                encoding="utf-8",
            )
            warrant_out = root / "warrant.json"

            # Case 1: Whole-feed intake TimeoutError fails closed at exit 4 + UNDER_REVIEW + warrant.json.
            with mock.patch.object(reconcile_mod, "_collect_files", side_effect=TimeoutError("feed fetch timed out")):
                code, out, err = _run_cli([
                    "reconcile",
                    "--lock", str(lock_path),
                    "--feed-dir", str(feed),
                    "--warrant-out", str(warrant_out),
                    "--state-dir", str(state_dir),
                    "--json",
                ])
            self.assertEqual(code, 4, f"Expected exit 4, got {code}: {err}")
            payload = json.loads(out)
            self.assertEqual(payload["disposition"], "UNDER_REVIEW")
            self.assertEqual(payload["exit_code"], 4)
            self.assertTrue(warrant_out.is_file())
            warrant = json.loads(warrant_out.read_text(encoding="utf-8"))
            self.assertEqual(warrant["status"], "ACTIVE")

            # Case 2: Recovery on clean feed lifts the warrant and exits 0.
            code_ok, out_ok, _ = _run_cli([
                "reconcile",
                "--lock", str(lock_path),
                "--feed-dir", str(feed),
                "--warrant-out", str(warrant_out),
                "--state-dir", str(state_dir),
                "--json",
            ])
            self.assertEqual(code_ok, 0)
            ok_payload = json.loads(out_ok)
            self.assertEqual(ok_payload["disposition"], "HELD")
            self.assertTrue(ok_payload["warrant_lifted"])

            # Case 3: Single feed file raising TimeoutError during read still exits 4 + warrant (never 0).
            (feed / "02_slow_supplement.txt").write_text("Published: 2026-10-02T00:00:00Z\nSupplement.\n", encoding="utf-8")
            real_open = reconcile_mod.open_regular_at

            def _flaky_open(parent_fd, name, flags, *args, **kwargs):
                if name == "02_slow_supplement.txt":
                    raise TimeoutError("supplement fetch timed out")
                return real_open(parent_fd, name, flags, *args, **kwargs)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_flaky_open):
                code_part, out_part, _ = _run_cli([
                    "reconcile",
                    "--lock", str(lock_path),
                    "--feed-dir", str(feed),
                    "--warrant-out", str(warrant_out),
                    "--state-dir", str(state_dir),
                    "--json",
                ])
            self.assertEqual(code_part, 4)
            part_payload = json.loads(out_part)
            self.assertEqual(part_payload["disposition"], "UNDER_REVIEW")
            self.assertEqual(part_payload["warrant"]["status"], "ACTIVE")

    def test_exit_code_disambiguation_70_vs_2_vs_1_and_preserved_codes(self) -> None:
        # 70: unexpected internal exception (clean 1-line redacted stderr, zero traceback).
        with mock.patch.object(cli_mod, "run_doctor", side_effect=ZeroDivisionError("boom internal")):
            code, out, err = _run_cli(["doctor"])
        self.assertEqual(code, 70)
        self.assertEqual(out, "")
        self.assertIn("internal error (ZeroDivisionError)", err)
        self.assertNotIn("Traceback", err)

        with mock.patch.object(cli_mod, "run_doctor", side_effect=KeyError("missing_internal_key")):
            code, _, err = _run_cli(["doctor"])
        self.assertEqual(code, 70)
        self.assertNotIn("Traceback", err)

        # 2: CLI usage error.
        code, _, err = _run_cli(["--definitely-not-a-flag"])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)

        # 1: domain / operational ValueError.
        with mock.patch.object(cli_mod, "run_doctor", side_effect=ValueError("bad domain state")):
            code, _, err = _run_cli(["doctor"])
        self.assertEqual(code, 1)
        self.assertIn("bad domain state", err)

        # 42: BudgetExceededError preserved.
        budget_err = BudgetExceededError("run_cost", 1.0, 1.5, 1.0, "doctor")
        with mock.patch.object(cli_mod, "run_doctor", side_effect=budget_err):
            code, _, err = _run_cli(["doctor"])
        self.assertEqual(code, 42)
        self.assertIn("run_cost", err)

        # 130: KillSwitchTripped preserved.
        ks_err = KillSwitchTripped("operator stop", "cli", "2026-11-30T00:00:00Z", "doctor", "check")
        with mock.patch.object(cli_mod, "run_doctor", side_effect=ks_err):
            code, _, err = _run_cli(["doctor"])
        self.assertEqual(code, 130)
        self.assertIn("operator stop", err)

        # 2: invalid flag combinations (e.g. --backend replay without --replay-file).
        code, _, err = _run_cli(["run", "--backend", "replay"])
        self.assertEqual(code, 2)
        self.assertIn("--replay-file", err)

        # Lazy subcommand --help exits 0 cleanly even when module is not yet present.
        for cmd, mod_name in (
            ("proof", "frontier.proof"),
            ("verify", "frontier.tamper_verify"),
            ("redteam", "frontier.redteam"),
        ):
            with mock.patch.dict(sys.modules, {mod_name: None}):
                code_h, out_h, err_h = _run_cli([cmd, "--help"])
            self.assertEqual((code_h, err_h), (0, ""))
            self.assertIn(cmd, out_h)

    def test_g6_r1_regressions_warrant_lift_feed_lookup_git_binary_dns_and_orphan_pg(self) -> None:
        # (1) + (2): Missing timed-out supplement cannot lift warrant; feed lookup TimeoutError fails closed at exit 4.
        with tempfile.TemporaryDirectory(prefix="eb-ws1-g6r1-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            (receipts / "01_filing.txt").write_text(
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n",
                encoding="utf-8",
            )
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            state_dir = root / "state"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(state_dir, root))

            feed = root / "feed"
            feed.mkdir()
            (feed / "01_filing.txt").write_text(
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n",
                encoding="utf-8",
            )
            out_report = root / "reconcile.json"
            warrant_out = root / "warrant.json"

            # Baseline HELD at exit 0.
            code0, out0, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--out", str(out_report), "--warrant-out", str(warrant_out),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code0, 0)
            self.assertEqual(json.loads(out0)["disposition"], "HELD")

            # Feed lookup timeout at _input_dir must exit 4, emit warrant, and replace saved HELD report!
            real_input_dir = reconcile_mod._input_dir

            def _timeout_feed_lookup(path, label):
                if label == "feed":
                    raise TimeoutError("feed lookup timed out")
                return real_input_dir(path, label)

            with mock.patch.object(reconcile_mod, "_input_dir", side_effect=_timeout_feed_lookup):
                code_lu, out_lu, err_lu = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--out", str(out_report), "--warrant-out", str(warrant_out),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_lu, 4, err_lu)
            self.assertEqual(json.loads(out_lu)["disposition"], "UNDER_REVIEW")
            self.assertTrue(warrant_out.is_file())
            self.assertEqual(json.loads(out_report.read_text(encoding="utf-8"))["disposition"], "UNDER_REVIEW")

            # Recover cleanly -> lifts "*" blocker.
            code_rec, out_rec, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--out", str(out_report), "--warrant-out", str(warrant_out),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_rec, 0)
            self.assertTrue(json.loads(out_rec)["warrant_lifted"])

            # Timed-out supplement creates file-specific blocker; deleting it must NOT lift the warrant!
            supp = feed / "02_slow_supplement.txt"
            supp.write_text("Published: 2026-10-02T00:00:00Z\nSupplement.\n", encoding="utf-8")
            real_open = reconcile_mod.open_regular_at

            def _timeout_supp(parent_fd, name, flags, *args, **kwargs):
                if name == "02_slow_supplement.txt":
                    raise TimeoutError("supplement read timed out")
                return real_open(parent_fd, name, flags, *args, **kwargs)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_supp):
                code_s, _, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_s, 4)

            supp.unlink()
            code_del, out_del, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_del, 4, "Warrant must stay active when timed-out supplement is missing")
            self.assertFalse(json.loads(out_del)["warrant_lifted"])

            # Restoring and cleanly reading the supplement lifts the warrant.
            supp.write_text("Published: 2026-10-02T00:00:00Z\nSupplement.\n", encoding="utf-8")
            code_restored, out_restored, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_restored, 0)
            self.assertTrue(json.loads(out_restored)["warrant_lifted"])

            # (3) diff --git refuses disguised %PDF- blobs with exit 2.
            repo = root / "gitrepo"
            repo.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "t@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "t@example.com",
            }
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=env)
            (repo / "notes.txt").write_bytes(b"%PDF-1.7\nv1\n")
            subprocess.run(["git", "-C", str(repo), "add", "notes.txt"], check=True, env=env)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "v1"], check=True, env=env)
            (repo / "notes.txt").write_bytes(b"%PDF-1.7\nv2\n")
            subprocess.run(["git", "-C", str(repo), "add", "notes.txt"], check=True, env=env)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "v2"], check=True, env=env)
            code_g, out_g, err_g = _run_cli([
                "diff", "--git", "HEAD~1..HEAD", "notes.txt", "--repo", str(repo),
                "--state-dir", str(state_dir),
            ])
            self.assertEqual(code_g, 2)
            self.assertEqual(out_g, "")
            self.assertIn("pdftotext", err_g)

            # (4) Delayed DNS resolver bounded by monotonic deadline & delayed EOF rejected past deadline.
            def _slow_dns(*_args, **_kwargs):
                time.sleep(0.25)
                return []

            cancel_dns = _Cancellation(deadline=time.monotonic() + 0.04)
            t0 = time.monotonic()
            with mock.patch("frontier.llm.socket.getaddrinfo", side_effect=_slow_dns):
                with self.assertRaises(TimeoutError):
                    cancel_dns.connect(("example.invalid", 443), 5.0, None)
            self.assertLess(time.monotonic() - t0, 0.2)

            class _DelayedEofResp:
                def __init__(self):
                    self.calls = 0

                def read1(self, _n):
                    self.calls += 1
                    if self.calls == 1:
                        return b"{}"
                    time.sleep(0.06)
                    return b""

            from frontier.llm import _read_response_bounded

            cancel_eof = _Cancellation(deadline=time.monotonic() + 0.03)
            with self.assertRaises(TimeoutError):
                _read_response_bounded(_DelayedEofResp(), 1024, cancel_eof, size_error="too big")

            # (5) _kill_process_group kills surviving grandchild even after leader exits!
            pid_file = root / "orphan_grandchild.pid"
            leader_script = (
                "import subprocess, sys; "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                f"open({str(pid_file)!r}, 'w').write(str(p.pid))"
            )
            leader = subprocess.Popen(
                [sys.executable, "-c", leader_script],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            leader.wait(timeout=5)
            self.assertIsNotNone(leader.poll())
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
            cli_mod._kill_process_group(leader)
            gone = False
            for _ in range(40):
                try:
                    os.kill(gc_pid, 0)
                except ProcessLookupError:
                    gone = True
                    break
                time.sleep(0.02)
            self.assertTrue(gone, f"Orphan grandchild PID {gc_pid} survived after leader exit")

    def test_g6_r2_regressions_manifest_guard_lstat_star_eacces_git_show_header_deadline(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-g6r2-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            (receipts / "01_filing.txt").write_text(
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n",
                encoding="utf-8",
            )
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            state_dir = root / "state"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(state_dir, root))

            feed_parent = root / "pinned"
            feed = feed_parent / "feed"
            feed.mkdir(parents=True)
            (feed / "01_filing.txt").write_text(
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n",
                encoding="utf-8",
            )
            manifest = feed_parent / reconcile_mod._MANIFEST_NAME
            manifest_line = f"{'a' * 64}  feed/01_filing.txt\n"
            manifest.write_text(manifest_line, encoding="utf-8")
            out_report = root / "reconcile.json"
            warrant_out = root / "warrant.json"

            # (1) --out targeting parent SOURCE_MANIFEST.sha256 is refused even during feed lookup timeout!
            real_input_dir = reconcile_mod._input_dir

            def _timeout_feed(path, label):
                if label == "feed":
                    raise TimeoutError("feed lookup timed out")
                return real_input_dir(path, label)

            with mock.patch.object(reconcile_mod, "_input_dir", side_effect=_timeout_feed):
                code_m, _, err_m = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--out", str(manifest), "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_m, 1)
            self.assertIn("must not overwrite input file", err_m)
            self.assertEqual(manifest.read_text(encoding="utf-8"), manifest_line)

            # (3a) Feed lookup PermissionError(EACCES) fails closed at exit 4 + warrant + replaces report.
            def _eacces_feed(path, label):
                if label == "feed":
                    raise PermissionError(errno.EACCES, "feed access denied")
                return real_input_dir(path, label)

            with mock.patch.object(reconcile_mod, "_input_dir", side_effect=_eacces_feed):
                code_e, out_e, err_e = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--out", str(out_report), "--warrant-out", str(warrant_out),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_e, 4, err_e)
            self.assertEqual(json.loads(out_e)["disposition"], "UNDER_REVIEW")
            self.assertTrue(warrant_out.is_file())

            # (3b) Parent-manifest os.lstat TimeoutError fails closed at exit 4 + warrant (never exit 1).
            real_lstat = os.lstat

            def _timeout_manifest_lstat(path, *a, **kw):
                if str(path) == str(manifest):
                    raise TimeoutError(errno.ETIMEDOUT, "manifest lstat timeout")
                return real_lstat(path, *a, **kw)

            with mock.patch.object(reconcile_mod.os, "lstat", side_effect=_timeout_manifest_lstat):
                code_ml, out_ml, err_ml = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--out", str(out_report), "--warrant-out", str(warrant_out),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_ml, 4, err_ml)
            self.assertEqual(json.loads(out_ml)["disposition"], "UNDER_REVIEW")

            # Lift cleanly before next sub-checks.
            code_l, _, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--out", str(out_report), "--warrant-out", str(warrant_out),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_l, 0)

            # (2a) Metadata lstat timeout on 02_supplement.txt records file:02_supplement.txt & blocks deletion lift.
            supp = feed / "02_supplement.txt"
            supp.write_text("Published: 2026-10-02T00:00:00Z\nSupplement.\n", encoding="utf-8")

            def _timeout_supp_lstat(path, *a, **kw):
                if path == supp.name and kw.get("dir_fd") is not None:
                    raise TimeoutError(errno.ETIMEDOUT, "stat supplement timed out")
                return real_lstat(path, *a, **kw)

            with mock.patch.object(reconcile_mod.os, "lstat", side_effect=_timeout_supp_lstat):
                code_ls, out_ls, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_ls, 4)
            blocker_ids = [b["id"] for b in json.loads(out_ls)["warrant"]["blockers"] if b["kind"] == "feed_intake_error"]
            self.assertTrue(any(bid.endswith(":entry:02_supplement.txt") for bid in blocker_ids), blocker_ids)
            supp.unlink()
            code_ls2, out_ls2, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_ls2, 4)
            self.assertFalse(json.loads(out_ls2)["warrant_lifted"])
            supp.write_text("Published: 2026-10-02T00:00:00Z\nSupplement.\n", encoding="utf-8")
            code_ls3, _, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_ls3, 0)

            # (2b) Literal '*' file timing out records feed:<hash>:entry:* and cannot collide with :all!
            star_file = feed / "*"
            star_file.write_text("Published: 2026-10-03T00:00:00Z\nStar.\n", encoding="utf-8")
            real_open = reconcile_mod.open_regular_at

            def _timeout_star(fd, name, flags, *a, **kw):
                if name == "*":
                    raise TimeoutError("star read timed out")
                return real_open(fd, name, flags, *a, **kw)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_star):
                code_st, out_st, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_st, 4)
            star_ids = [b["id"] for b in json.loads(out_st)["warrant"]["blockers"]]
            self.assertTrue(any(bid.endswith(":file:*") for bid in star_ids), star_ids)
            star_file.unlink()
            code_st2, out_st2, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_st2, 4)
            self.assertFalse(json.loads(out_st2)["warrant_lifted"])

            # (6) Intake timeout + independent disproof preserves REVISED in report AND returns exit 4.
            feed_rev = root / "feed_rev"
            feed_rev.mkdir()
            (feed_rev / "01_filing.txt").write_text(
                "Published: 2026-10-10T12:00:00Z\n"
                "The agency reported 210 inspected sites across 14 districts in October.\n",
                encoding="utf-8",
            )
            (feed_rev / "02_bad.txt").write_text("Published: 2026-10-10T12:00:00Z\nExtra.\n", encoding="utf-8")
            state_rev = root / "state_rev"

            def _timeout_bad(fd, name, flags, *a, **kw):
                if name == "02_bad.txt":
                    raise TimeoutError("extra timed out")
                return real_open(fd, name, flags, *a, **kw)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_bad):
                code_r, out_r, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed_rev),
                    "--state-dir", str(state_rev), "--json",
                ])
            self.assertEqual(code_r, 4)
            rep_r = json.loads(out_r)
            self.assertEqual(rep_r["disposition"], "REVISED")
            self.assertEqual(rep_r["warrant"]["status"], "ACTIVE")

            # (4) diff --git analyzes checked _git_blob bytes directly with zero subprocess.run('git show').
            repo = root / "textrepo"
            repo.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "t@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "t@example.com",
            }
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=env)
            for body in (
                "We shall report 420 sites within 24 hours.\n",
                "We may report 412 sites within 30 days.\n",
            ):
                (repo / "policy.md").write_text(body, encoding="utf-8")
                subprocess.run(["git", "-C", str(repo), "add", "policy.md"], check=True, env=env)
                subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "ed"], check=True, env=env)
            with mock.patch("subprocess.run", side_effect=AssertionError("git show must not run")):
                code_d, out_d, err_d = _run_cli([
                    "diff", "--git", "HEAD~1..HEAD", "policy.md", "--repo", str(repo),
                    "--state-dir", str(state_rev), "--json",
                ])
            self.assertEqual(code_d, 0, err_d)
            drep = json.loads(out_d)
            self.assertEqual(drep["before_name"], "policy.md")
            self.assertGreaterEqual(drep["silent_issue_count"], 1)

            # (5) Delayed opener.open (slow headers) aborts at monotonic deadline (~30ms, NOT 250ms).
            class _SlowHeaderOpener:
                def open(self, _request, timeout=None):
                    time.sleep(0.25)
                    return self

                def close(self):
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *_a):
                    return False

            t0 = time.monotonic()
            with mock.patch("frontier.llm.build_opener", return_value=_SlowHeaderOpener()):
                with self.assertRaises(TimeoutError):
                    _urllib_transport("http://127.0.0.1", b"{}", {}, 0.04, _Cancellation())
            self.assertLess(time.monotonic() - t0, 0.18)

    def test_g6_r3_regressions_double_slash_git_dir_feed_scope_carried_reversal_and_subdir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-g6r3-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            filing = (
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n"
            )
            (receipts / "01_filing.txt").write_text(filing, encoding="utf-8")
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            state_dir = root / "state"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(state_dir, root))

            # (1) Double-slash feed path '//tmp/.../feed' during lookup timeout still blocks manifest overwrite!
            pinned = root / "pinned"
            feed = pinned / "feed"
            feed.mkdir(parents=True)
            (feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            manifest = pinned / reconcile_mod._MANIFEST_NAME
            manifest.write_text("# original manifest\n", encoding="utf-8")
            double_slash_feed = Path("/" + str(feed))
            real_lstat = os.lstat

            def _timeout_feed_dir_lstat(path, *a, **kw):
                if path == "feed" and kw.get("dir_fd") is not None:
                    raise TimeoutError(errno.ETIMEDOUT, "feed lookup timed out")
                return real_lstat(path, *a, **kw)

            with mock.patch.object(reconcile_mod.os, "lstat", side_effect=_timeout_feed_dir_lstat):
                for target in (manifest, feed / "01_filing.txt"):
                    code_ds, _, err_ds = _run_cli([
                        "reconcile", "--lock", str(lock_path), "--feed-dir", str(double_slash_feed),
                        "--out", str(target), "--state-dir", str(state_dir), "--json",
                    ])
                    self.assertEqual(code_ds, 1, err_ds)
            self.assertEqual(manifest.read_text(encoding="utf-8"), "# original manifest\n")
            self.assertEqual((feed / "01_filing.txt").read_text(encoding="utf-8"), filing)

            # (2) Inherited GIT_DIR cannot redirect `diff --git --repo <target>`.
            repo_main, repo_other = root / "repo_main", root / "repo_other"
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "QA",
                "GIT_AUTHOR_EMAIL": "qa@example.invalid",
                "GIT_COMMITTER_NAME": "QA",
                "GIT_COMMITTER_EMAIL": "qa@example.invalid",
            }
            for repo, vals in ((repo_main, (420, 412)), (repo_other, (100, 70))):
                repo.mkdir()
                subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=git_env)
                for v in vals:
                    (repo / "policy.md").write_text(f"The agency shall report {v} inspected sites.\n", encoding="utf-8")
                    subprocess.run(["git", "-C", str(repo), "add", "policy.md"], check=True, env=git_env)
                    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "v"], check=True, env=git_env)
            code_gd, out_gd, err_gd = _run_cli(
                [
                    "diff", "--git", "HEAD~1..HEAD", "policy.md", "--repo", str(repo_main),
                    "--state-dir", str(state_dir), "--json",
                ],
                env_overrides={"GIT_DIR": str(repo_other / ".git")},
            )
            self.assertEqual(code_gd, 0, err_gd)
            self.assertIn("420", out_gd)
            self.assertIn("412", out_gd)
            self.assertNotIn("100", out_gd)

            # (3) Different feed directory with same-named supplement CANNOT lift active warrant!
            supp = feed / "02_supp.txt"
            supp.write_text("Published: 2026-10-02T00:00:00Z\nSupp.\n", encoding="utf-8")
            other_feed = root / "other_feed"
            other_feed.mkdir()
            (other_feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            (other_feed / "02_supp.txt").write_text("Published: 2026-10-02T00:00:00Z\nDecoy.\n", encoding="utf-8")
            real_open = reconcile_mod.open_regular_at

            def _timeout_supp(fd, name, flags, *a, **kw):
                if name == "02_supp.txt":
                    raise TimeoutError("supp timed out")
                return real_open(fd, name, flags, *a, **kw)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_supp):
                code_o1, _, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_o1, 4)
            code_other, out_other, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(other_feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_other, 4)
            self.assertFalse(json.loads(out_other)["warrant_lifted"])
            # Clean retry on original feed lifts cleanly.
            code_orig_ok, out_orig_ok, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_orig_ok, 0)
            self.assertTrue(json.loads(out_orig_ok)["warrant_lifted"])

            # (5) Subdirectory lstat timeout lifts cleanly when subdirectory recovers.
            sub = feed / "sub_supplement"
            sub.mkdir()
            (sub / "extra.txt").write_text(filing, encoding="utf-8")

            def _timeout_sub_lstat(path, *a, **kw):
                if path == sub.name and kw.get("dir_fd") is not None:
                    raise TimeoutError(errno.ETIMEDOUT, "subdir stat timed out")
                return real_lstat(path, *a, **kw)

            with mock.patch.object(reconcile_mod.os, "lstat", side_effect=_timeout_sub_lstat):
                code_sub1, _, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_sub1, 4)
            code_sub2, out_sub2, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_sub2, 0)
            self.assertTrue(json.loads(out_sub2)["warrant_lifted"])

            # (4) Carried reversal followed by feed outage STILL exits 4 while keeping REVISED + active warrant.
            state_car = root / "state_carried"
            feed_rev = root / "feed_rev"
            feed_rev.mkdir()
            (feed_rev / "01_filing.txt").write_text(
                "Published: 2026-10-10T12:00:00Z\n"
                "The agency reported 210 inspected sites across 14 districts in October.\n",
                encoding="utf-8",
            )
            code_rev1, out_rev1, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed_rev),
                "--state-dir", str(state_car), "--json",
            ])
            self.assertEqual(code_rev1, 3)
            self.assertEqual(json.loads(out_rev1)["disposition"], "REVISED")
            with mock.patch.object(reconcile_mod, "_collect_files", side_effect=TimeoutError("outage")):
                code_car, out_car, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed_rev),
                    "--state-dir", str(state_car), "--json",
                ])
            self.assertEqual(code_car, 4)
            car_rep = json.loads(out_car)
            self.assertEqual(car_rep["disposition"], "REVISED")
            self.assertEqual(car_rep["warrant"]["status"], "ACTIVE")

    def test_g6_r4_regressions_evidence_bar_empty_dir_replace_refs_and_no_lazy_fetch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-g6r4-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            filing = (
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n"
            )
            (receipts / "01_filing.txt").write_text(filing, encoding="utf-8")
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            state_dir = root / "state"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(state_dir, root))

            feed = root / "feed"
            feed.mkdir()
            (feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            hidden_ev = feed / ".hidden_evidence.txt"
            hidden_bytes = b"observed=-500\n"
            hidden_ev.write_bytes(hidden_bytes)
            import hashlib
            hidden_sha = hashlib.sha256(hidden_bytes).hexdigest()

            spec_path = root / "spec.json"
            spec_path.write_text(json.dumps({
                "metric_id": "site_delta",
                "comparator": "<",
                "threshold": "0",
                "window_utc": {"start_utc": "2026-10-01T00:00:00Z", "end_utc": "2026-10-31T23:59:59Z"},
                "source_authority_domain": "agency.gov",
            }), encoding="utf-8")
            ev_path = root / "evidence.json"
            ev_path.write_text(json.dumps([{
                "metric_id": "site_delta",
                "observed_value": "-500",
                "observed_at_utc": "2026-10-10T12:00:00Z",
                "source_authority_domain": "agency.gov",
                "sha256_evidence": hidden_sha,
                "path": "feed/.hidden_evidence.txt",
            }]), encoding="utf-8")

            # (1) Feed lookup timeout must NOT allow direct evidence reads from inside feed/.
            real_input_dir = reconcile_mod._input_dir

            def _timeout_feed(path, label):
                if label == "feed":
                    raise TimeoutError("feed lookup timed out")
                return real_input_dir(path, label)

            with mock.patch.object(reconcile_mod, "_input_dir", side_effect=_timeout_feed):
                code_ev, out_ev, err_ev = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--falsifier-spec", str(spec_path), "--evidence-json", str(ev_path),
                    "--now-utc", "2026-10-15T00:00:00Z", "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_ev, 4, err_ev)
            ev_rep = json.loads(out_ev)
            self.assertEqual(ev_rep["disposition"], "UNDER_REVIEW")
            self.assertNotEqual((ev_rep.get("falsifier_evaluation") or {}).get("verdict"), "FALSIFIER_MET")

            # (2) Replacing a timed-out regular file with an empty directory must NOT lift the warrant!
            state_dir2 = root / "state2"
            reg = feed / "02_reg.txt"
            reg.write_text("Published: 2026-10-02T00:00:00Z\nRegular.\n", encoding="utf-8")
            real_open = reconcile_mod.open_regular_at

            def _timeout_reg(fd, name, flags, *a, **kw):
                if name == "02_reg.txt":
                    raise TimeoutError("reg read timed out")
                return real_open(fd, name, flags, *a, **kw)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_reg):
                code_r1, out_r1, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--state-dir", str(state_dir2), "--json",
                ])
            self.assertEqual(code_r1, 4)
            r1_ids = [b["id"] for b in json.loads(out_r1)["warrant"]["blockers"]]
            self.assertTrue(any(bid.endswith(":file:02_reg.txt") for bid in r1_ids), r1_ids)
            reg.unlink()
            reg.mkdir()  # Empty directory at same path as unread regular file!
            code_r2, out_r2, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir2), "--json",
            ])
            self.assertEqual(code_r2, 4)
            self.assertFalse(json.loads(out_r2)["warrant_lifted"])

            # (3) + (4) GIT_REPLACE_REF_BASE is stripped + --no-replace-objects + GIT_NO_LAZY_FETCH=1 enforced.
            with mock.patch.dict(os.environ, {"GIT_REPLACE_REF_BASE": "refs/alt/", "GIT_DIR": "/bad"}, clear=False):
                clean = cli_mod._git_clean_env()
            self.assertNotIn("GIT_REPLACE_REF_BASE", clean)
            self.assertNotIn("GIT_DIR", clean)
            self.assertEqual(clean["GIT_NO_LAZY_FETCH"], "1")
            self.assertEqual(clean["GIT_NO_REPLACE_OBJECTS"], "1")

            repo = root / "replace_repo"
            repo.mkdir()
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "QA",
                "GIT_AUTHOR_EMAIL": "qa@example.invalid",
                "GIT_COMMITTER_NAME": "QA",
                "GIT_COMMITTER_EMAIL": "qa@example.invalid",
            }
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=git_env)
            for v in (420, 412):
                (repo / "policy.md").write_text(f"The agency shall report {v} inspected sites.\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(repo), "add", "policy.md"], check=True, env=git_env)
                subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", f"v{v}"], check=True, env=git_env)
            # Create a replacement blob under refs/alt/ pointing HEAD's blob to forged content.
            head_blob = subprocess.check_output(
                ["git", "-C", str(repo), "rev-parse", "HEAD:policy.md"], text=True, env=git_env,
            ).strip()
            forged_blob = subprocess.check_output(
                ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
                input="The agency shall report 9999 inspected sites.\n", text=True, env=git_env,
            ).strip()
            subprocess.run(
                ["git", "-C", str(repo), "update-ref", f"refs/alt/{head_blob}", forged_blob],
                check=True, env=git_env,
            )
            code_rep, out_rep, err_rep = _run_cli(
                [
                    "diff", "--git", "HEAD~1..HEAD", "policy.md", "--repo", str(repo),
                    "--state-dir", str(state_dir2), "--json",
                ],
                env_overrides={"GIT_REPLACE_REF_BASE": "refs/alt/"},
            )
            self.assertEqual(code_rep, 0, err_rep)
            self.assertIn("412", out_rep)
            self.assertNotIn("9999", out_rep)

    def test_g6_r5_regressions_legacy_entry_dir_listing_manifest_removal_fake_head_and_tmpdir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-g6r5-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            filing = (
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n"
            )
            (receipts / "01_filing.txt").write_text(filing, encoding="utf-8")
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            state_dir = root / "state"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(state_dir, root))

            pinned = root / "pinned"
            feed = pinned / "feed"
            feed.mkdir(parents=True)
            (feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            manifest = pinned / reconcile_mod._MANIFEST_NAME
            import hashlib as _hl
            valid_pm_line = f"{_hl.sha256(filing.encode('utf-8')).hexdigest()}  feed/01_filing.txt\n"
            manifest.write_text(valid_pm_line, encoding="utf-8")

            # (1) Unknown/legacy entry:<path> blocker cannot be lifted by an empty directory!
            unknown_path = feed / "02_mystery.txt"
            unknown_path.write_text("Published: 2026-10-02T00:00:00Z\nMystery.\n", encoding="utf-8")
            real_lstat = os.lstat

            def _timeout_mystery(path, *a, **kw):
                if path == unknown_path.name and kw.get("dir_fd") is not None:
                    raise TimeoutError(errno.ETIMEDOUT, "mystery lstat timed out")
                return real_lstat(path, *a, **kw)

            with mock.patch.object(reconcile_mod.os, "lstat", side_effect=_timeout_mystery):
                code_m1, out_m1, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_m1, 4)
            unknown_path.unlink()
            unknown_path.mkdir()  # Empty directory at same path must NOT lift!
            code_m2, out_m2, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_m2, 4)
            self.assertFalse(json.loads(out_m2)["warrant_lifted"])
            unknown_path.rmdir()
            unknown_path.write_text("Published: 2026-10-02T00:00:00Z\nMystery.\n", encoding="utf-8")
            code_m3, _, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_m3, 0)

            # (2a) Subdirectory listing timeout records dir:<rel> and moving it aside does NOT lift!
            subdir = feed / "sub_batch"
            subdir.mkdir()
            (subdir / "extra.txt").write_text(filing, encoding="utf-8")
            real_listdir = os.listdir
            calls = {"n": 0}

            def _timeout_subdir_list(fd_or_path):
                calls["n"] += 1
                if calls["n"] == 2:  # second listdir is the subdirectory
                    raise TimeoutError(errno.ETIMEDOUT, "subdir listdir timed out")
                return real_listdir(fd_or_path)

            with mock.patch.object(reconcile_mod.os, "listdir", side_effect=_timeout_subdir_list):
                code_d1, out_d1, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_d1, 4)
            d1_ids = [b["id"] for b in json.loads(out_d1)["warrant"]["blockers"]]
            self.assertTrue(any(bid.endswith(":dir:sub_batch") for bid in d1_ids), d1_ids)
            import shutil as _shutil
            _shutil.rmtree(subdir)
            code_d2, out_d2, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_d2, 4)
            self.assertFalse(json.loads(out_d2)["warrant_lifted"])
            subdir.mkdir()
            (subdir / "extra.txt").write_text(filing, encoding="utf-8")
            code_d3, out_d3, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_d3, 0)
            self.assertTrue(json.loads(out_d3)["warrant_lifted"])

            # (2b) Parent manifest timeout records manifest:parent and removing manifest does NOT lift!
            def _timeout_pm(path, *a, **kw):
                if str(path) == str(manifest):
                    raise TimeoutError(errno.ETIMEDOUT, "manifest lstat timed out")
                return real_lstat(path, *a, **kw)

            with mock.patch.object(reconcile_mod.os, "lstat", side_effect=_timeout_pm):
                code_pm1, out_pm1, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_pm1, 4)
            pm1_ids = [b["id"] for b in json.loads(out_pm1)["warrant"]["blockers"]]
            self.assertTrue(any(bid.endswith(":manifest:parent") for bid in pm1_ids), pm1_ids)
            manifest.unlink()
            code_pm2, out_pm2, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_pm2, 4)
            self.assertFalse(json.loads(out_pm2)["warrant_lifted"])
            manifest.write_text(valid_pm_line, encoding="utf-8")
            code_pm3, out_pm3, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_pm3, 0)
            self.assertTrue(json.loads(out_pm3)["warrant_lifted"])

            # (3) Subdirectory with a plain HEAD file cannot walk upward to parent repo in `diff --git`!
            repo = root / "parent_repo"
            repo.mkdir()
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "QA",
                "GIT_AUTHOR_EMAIL": "qa@example.invalid",
                "GIT_COMMITTER_NAME": "QA",
                "GIT_COMMITTER_EMAIL": "qa@example.invalid",
            }
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=git_env)
            for v in (420, 412):
                (repo / "policy.md").write_text(f"The agency shall report {v} inspected sites.\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(repo), "add", "policy.md"], check=True, env=git_env)
                subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", f"v{v}"], check=True, env=git_env)
            fake_sub = repo / "nested"
            fake_sub.mkdir()
            (fake_sub / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            code_fk, _, err_fk = _run_cli([
                "diff", "--git", "HEAD~1..HEAD", "policy.md", "--repo", str(fake_sub),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_fk, 1)
            self.assertTrue(err_fk)

            # (4) TMPDIR pointing inside repo does NOT create staging dirs inside the repo worktree!
            created_dirs: list[Path] = []
            real_tmpdir = cli_mod.tempfile.TemporaryDirectory

            class _SpyTmpDir(real_tmpdir):
                def __init__(self, *a, **kw):
                    super().__init__(*a, **kw)
                    created_dirs.append(Path(self.name).resolve())

            with (
                mock.patch.object(cli_mod.tempfile, "TemporaryDirectory", _SpyTmpDir),
                mock.patch.dict(os.environ, {"TMPDIR": str(repo)}, clear=False),
            ):
                code_td, _, err_td = _run_cli([
                    "diff", "--git", "HEAD~1..HEAD", "policy.md", "--repo", str(repo),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_td, 0, err_td)
            self.assertTrue(created_dirs)
            for d in created_dirs:
                self.assertFalse(d.is_relative_to(repo.resolve()), f"Temp dir leaked inside repo: {d}")

    def test_g6_r6_regressions_quarantined_placeholder_single_dirfd_and_failclosed_temp(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-g6r6-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            filing = (
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n"
            )
            (receipts / "01_filing.txt").write_text(filing, encoding="utf-8")
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            state_dir = root / "state"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(state_dir, root))

            feed = root / "feed"
            feed.mkdir()
            (feed / "01_filing.txt").write_text(filing, encoding="utf-8")

            # (1) Unadmitted placeholder (empty file or disguised PDF) cannot lift an entry: warrant!
            target = feed / "02_target.txt"
            target.write_text("Published: 2026-10-02T00:00:00Z\nReal filing.\n", encoding="utf-8")
            real_lstat = os.lstat

            def _timeout_target(path, *a, **kw):
                if path == target.name and kw.get("dir_fd") is not None:
                    raise TimeoutError(errno.ETIMEDOUT, "target lstat timed out")
                return real_lstat(path, *a, **kw)

            with mock.patch.object(reconcile_mod.os, "lstat", side_effect=_timeout_target):
                code1, _, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code1, 4)

            # Empty .txt placeholder inside dir at target path -> rejected by airlock -> must NOT lift!
            target.unlink()
            target.mkdir()
            (target / "empty.txt").write_text("", encoding="utf-8")
            code_emp, out_emp, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_emp, 4)
            self.assertFalse(json.loads(out_emp)["warrant_lifted"])

            # Disguised PDF -> quarantined by airlock -> must NOT lift!
            (target / "empty.txt").write_bytes(b"%PDF-1.7\nfake\n")
            code_pdf, out_pdf, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_pdf, 4)
            self.assertFalse(json.loads(out_pdf)["warrant_lifted"])

            # Real admitted filing -> lifts cleanly!
            (target / "empty.txt").write_text("Published: 2026-10-02T00:00:00Z\nReal filing.\n", encoding="utf-8")
            code_ok, out_ok, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_ok, 0)
            self.assertTrue(json.loads(out_ok)["warrant_lifted"])

            # (2) _collect_files opens each subdirectory via directory_fd ONCE (zero double-open).
            opened_paths: list[Path] = []
            real_dir_fd = reconcile_mod.directory_fd

            def _spy_dir_fd(path, *a, **kw):
                opened_paths.append(Path(path))
                return real_dir_fd(path, *a, **kw)

            with mock.patch.object(reconcile_mod, "directory_fd", side_effect=_spy_dir_fd):
                reconcile_mod._collect_files(feed, "feed", lambda _s: None)
            self.assertEqual(opened_paths.count(target), 1, f"Subdirectory opened multiple times: {opened_paths}")

            # (3) _external_temp_root fails closed when no external temp dir is writable.
            with mock.patch.object(cli_mod.os, "access", return_value=False):
                with self.assertRaisesRegex(ValueError, "No writable temporary directory"):
                    cli_mod._external_temp_root(root)

    def test_g6_r7_regressions_challenge_dir_collision_infeed_manifest_and_cold_tempdir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws1-g6r7-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            filing = (
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n"
            )
            (receipts / "01_filing.txt").write_text(filing, encoding="utf-8")
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            state_dir = root / "state"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(state_dir, root))

            feed = root / "feed"
            (feed / "batch").mkdir(parents=True)
            (feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            (feed / "batch" / "extra.txt").write_text(filing, encoding="utf-8")
            challenge = root / "challenge"
            (challenge / "batch").mkdir(parents=True)
            (challenge / "batch" / "note.txt").write_text(
                "Published: 2026-10-02T00:00:00Z\nChallenge note.\n", encoding="utf-8",
            )
            out_report = root / "reconcile.json"
            warrant_out = root / "warrant.json"

            # Baseline HELD at exit 0.
            code0, _, err0 = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--challenge", str(challenge), "--out", str(out_report),
                "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code0, 0, err0)

            # (1) Timeout opening feed/batch while challenge/batch exists must NOT crash with FileExistsError!
            real_dir_fd = reconcile_mod.directory_fd

            def _timeout_feed_batch(path, *a, **kw):
                if Path(path) == feed / "batch":
                    raise TimeoutError(errno.ETIMEDOUT, "batch open timed out")
                return real_dir_fd(path, *a, **kw)

            with mock.patch.object(reconcile_mod, "directory_fd", side_effect=_timeout_feed_batch):
                code1, out1, err1 = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--challenge", str(challenge), "--out", str(out_report),
                    "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code1, 4, err1)
            self.assertEqual(json.loads(out1)["disposition"], "UNDER_REVIEW")
            self.assertEqual(json.loads(out_report.read_text(encoding="utf-8"))["disposition"], "UNDER_REVIEW")
            self.assertTrue(warrant_out.is_file())

            # Clean retry lifts cleanly.
            code_ok, out_ok, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--challenge", str(challenge), "--out", str(out_report),
                "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_ok, 0)
            self.assertTrue(json.loads(out_ok)["warrant_lifted"])

            # (2) Read timeout on in-feed SOURCE_MANIFEST.sha256 lifts cleanly once valid manifest is restored.
            import hashlib as _hl2
            valid_in_line = f"{_hl2.sha256(filing.encode('utf-8')).hexdigest()}  01_filing.txt\n"
            in_manifest = feed / reconcile_mod._MANIFEST_NAME
            in_manifest.write_text(valid_in_line, encoding="utf-8")
            real_open = reconcile_mod.open_regular_at

            def _timeout_in_manifest(fd, name, flags, *a, **kw):
                if name == reconcile_mod._MANIFEST_NAME:
                    raise TimeoutError("in-feed manifest read timed out")
                return real_open(fd, name, flags, *a, **kw)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_in_manifest):
                code_m1, out_m1, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_m1, 4)
            m1_ids = [b["id"] for b in json.loads(out_m1)["warrant"]["blockers"]]
            self.assertTrue(any(bid.endswith(f":file:{reconcile_mod._MANIFEST_NAME}") for bid in m1_ids), m1_ids)
            code_m2, out_m2, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                "--state-dir", str(state_dir), "--json",
            ])
            self.assertEqual(code_m2, 0)
            self.assertTrue(json.loads(out_m2)["warrant_lifted"])

            # (3) Cold tempfile.gettempdir() FileNotFoundError still maps cleanly to ValueError in _external_temp_root.
            with (
                mock.patch.object(cli_mod.tempfile, "gettempdir", side_effect=FileNotFoundError("no tempdir")),
                mock.patch.object(cli_mod.os, "access", return_value=False),
            ):
                with self.assertRaisesRegex(ValueError, "No writable temporary directory"):
                    cli_mod._external_temp_root(root)

    def test_g6_r8_regressions_challenge_prefix_collision_malformed_manifest_and_manifest_only_all(self) -> None:
        import hashlib as _hl3
        with tempfile.TemporaryDirectory(prefix="eb-ws1-g6r8-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            filing = (
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n"
            )
            (receipts / "01_filing.txt").write_text(filing, encoding="utf-8")
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            state_dir = root / "state"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(state_dir, root))

            # (1) feed/challenge__batch.txt/ timing out while challenge/batch.txt stages as challenge__batch.txt!
            feed = root / "feed"
            (feed / "challenge__batch.txt").mkdir(parents=True)
            (feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            (feed / "challenge__batch.txt" / "extra.txt").write_text(filing, encoding="utf-8")
            challenge = root / "challenge"
            challenge.mkdir()
            (challenge / "batch.txt").write_text("Published: 2026-10-02T00:00:00Z\nNote.\n", encoding="utf-8")
            out_report = root / "reconcile.json"
            warrant_out = root / "warrant.json"
            real_dir_fd = reconcile_mod.directory_fd

            def _timeout_colliding_dir(path, *a, **kw):
                if Path(path) == feed / "challenge__batch.txt":
                    raise TimeoutError(errno.ETIMEDOUT, "colliding dir timed out")
                return real_dir_fd(path, *a, **kw)

            with mock.patch.object(reconcile_mod, "directory_fd", side_effect=_timeout_colliding_dir):
                code_c, out_c, err_c = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed),
                    "--challenge", str(challenge), "--out", str(out_report),
                    "--warrant-out", str(warrant_out), "--state-dir", str(state_dir), "--json",
                ])
            self.assertEqual(code_c, 4, err_c)
            self.assertEqual(json.loads(out_c)["disposition"], "UNDER_REVIEW")
            self.assertTrue(warrant_out.is_file())

            # (2) Malformed in-feed manifest cannot lift file:SOURCE_MANIFEST.sha256 warrant!
            state2 = root / "state2"
            feed2 = root / "feed2"
            feed2.mkdir()
            (feed2 / "01_filing.txt").write_text(filing, encoding="utf-8")
            man2 = feed2 / reconcile_mod._MANIFEST_NAME
            valid_line = f"{_hl3.sha256(filing.encode('utf-8')).hexdigest()}  01_filing.txt\n"
            man2.write_text(valid_line, encoding="utf-8")
            real_open = reconcile_mod.open_regular_at

            def _timeout_man(fd, name, flags, *a, **kw):
                if name == reconcile_mod._MANIFEST_NAME:
                    raise TimeoutError("manifest read timed out")
                return real_open(fd, name, flags, *a, **kw)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_man):
                code_m1, _, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed2),
                    "--state-dir", str(state2), "--json",
                ])
            self.assertEqual(code_m1, 4)
            man2.write_text("this is no checksum line\n", encoding="utf-8")
            code_bad, out_bad, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed2),
                "--state-dir", str(state2), "--json",
            ])
            self.assertEqual(code_bad, 4)
            self.assertFalse(json.loads(out_bad)["warrant_lifted"])
            man2.write_text(valid_line, encoding="utf-8")
            code_good, out_good, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed2),
                "--state-dir", str(state2), "--json",
            ])
            self.assertEqual(code_good, 0)
            self.assertTrue(json.loads(out_good)["warrant_lifted"])

            # (3) A manifest alone in an empty feed (even with matching challenge) CANNOT lift :all warrant!
            state3 = root / "state3"
            feed3 = root / "feed3"
            feed3.mkdir()
            ch3 = root / "challenge3"
            ch3.mkdir()
            (ch3 / "01_filing.txt").write_text(filing, encoding="utf-8")
            real_in = reconcile_mod._input_dir

            def _timeout_feed3(path, label):
                if label == "feed":
                    raise TimeoutError("feed open timed out")
                return real_in(path, label)

            with mock.patch.object(reconcile_mod, "_input_dir", side_effect=_timeout_feed3):
                code_a1, _, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed3),
                    "--challenge", str(ch3), "--state-dir", str(state3), "--json",
                ])
            self.assertEqual(code_a1, 4)
            (feed3 / reconcile_mod._MANIFEST_NAME).write_text(valid_line, encoding="utf-8")
            code_a2, out_a2, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed3),
                "--challenge", str(ch3), "--state-dir", str(state3), "--json",
            ])
            self.assertEqual(code_a2, 4)
            self.assertFalse(json.loads(out_a2)["warrant_lifted"])

    def test_g6_r9_regressions_nested_challenge_enotdir_single_manifest_read_conflict_and_entry_manifest(self) -> None:
        from frontier import reconcile as reconcile_mod
        from frontier.redline import run_redline
        from frontier.safety.killswitch import KillSwitch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            receipts = root / "receipts"
            receipts.mkdir()
            filing = (
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n"
            )
            (receipts / "01_filing.txt").write_text(filing, encoding="utf-8")
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(root / "ks", root))

            valid_line = f"{'a' * 64}  01_filing.txt\n"

            # (1) Nested feed/challenge__batch.txt/nested.txt timeout with challenge/batch.txt avoids ENOTDIR,
            #     exits 4 UNDER_REVIEW, writes warrant, and replaces any prior HELD report.
            state1 = root / "state1"
            feed1 = root / "feed1"
            nested_dir = feed1 / "challenge__batch.txt"
            nested_dir.mkdir(parents=True)
            (feed1 / "01_filing.txt").write_text(filing, encoding="utf-8")
            (nested_dir / "nested.txt").write_text("Published: 2026-10-02T00:00:00Z\nNested.\n", encoding="utf-8")
            ch1 = root / "ch1"
            ch1.mkdir()
            (ch1 / "batch.txt").write_text("Published: 2026-10-01T12:00:00Z\nChallenge.\n", encoding="utf-8")
            out1 = root / "report1.json"
            warrant1 = root / "warrant1.json"
            out1.write_text(json.dumps({"disposition": "HELD"}), encoding="utf-8")

            real_open = reconcile_mod.open_regular_at

            def _timeout_nested(fd, name, flags, *a, **kw):
                if name == "nested.txt":
                    raise TimeoutError("nested read timed out")
                return real_open(fd, name, flags, *a, **kw)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_nested):
                code1, stdout1, err1 = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed1),
                    "--challenge", str(ch1), "--out", str(out1), "--warrant-out", str(warrant1),
                    "--state-dir", str(state1), "--json",
                ])
            self.assertEqual(code1, 4, err1)
            self.assertEqual(json.loads(stdout1)["disposition"], "UNDER_REVIEW")
            self.assertEqual(json.loads(out1.read_text(encoding="utf-8"))["disposition"], "UNDER_REVIEW")
            self.assertTrue(warrant1.is_file())

            # (2) Typed reconciliation reads parent SOURCE_MANIFEST.sha256 at most ONCE per run.
            parent2 = root / "parent2"
            feed2 = parent2 / "feed"
            feed2.mkdir(parents=True)
            (feed2 / "01_filing.txt").write_text(filing, encoding="utf-8")
            pman2 = parent2 / reconcile_mod._MANIFEST_NAME
            pman2.write_text(f"{'a' * 64}  feed/01_filing.txt\n", encoding="utf-8")
            read_count = 0
            real_read_bounded = reconcile_mod._read_bounded

            def _counting_read(path, label, *a, **kw):
                nonlocal read_count
                if path == pman2:
                    read_count += 1
                return real_read_bounded(path, label, *a, **kw)

            with mock.patch.object(reconcile_mod, "_read_bounded", side_effect=_counting_read):
                cap = reconcile_mod._load_source_manifests(feed2, [], [])
            self.assertEqual(read_count, 1)
            self.assertTrue(cap.parent_present)
            self.assertTrue(cap.parent_valid)
            self.assertFalse(cap.conflict)

            # (3) Non-typed run with conflicting in-feed manifest (two digests for same filing) CANNOT lift warrant.
            state3 = root / "state3"
            feed3 = root / "feed3"
            feed3.mkdir()
            (feed3 / "01_filing.txt").write_text(filing, encoding="utf-8")
            man3 = feed3 / reconcile_mod._MANIFEST_NAME
            man3.write_text(valid_line, encoding="utf-8")

            def _timeout_man3(fd, name, flags, *a, **kw):
                if name == reconcile_mod._MANIFEST_NAME:
                    raise TimeoutError("manifest read timed out")
                return real_open(fd, name, flags, *a, **kw)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_man3):
                code3_t, _, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed3),
                    "--state-dir", str(state3), "--json",
                ])
            self.assertEqual(code3_t, 4)
            man3.write_text(f"{'a' * 64}  01_filing.txt\n{'b' * 64}  01_filing.txt\n", encoding="utf-8")
            code3_c, out3_c, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed3),
                "--state-dir", str(state3), "--json",
            ])
            self.assertEqual(code3_c, 4)
            self.assertFalse(json.loads(out3_c)["warrant_lifted"])
            man3.write_text(valid_line, encoding="utf-8")
            code3_ok, out3_ok, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed3),
                "--state-dir", str(state3), "--json",
            ])
            self.assertEqual(code3_ok, 0)
            self.assertTrue(json.loads(out3_ok)["warrant_lifted"])

            # (4) Metadata lstat timeout on in-feed SOURCE_MANIFEST.sha256 creates entry:SOURCE_MANIFEST.sha256,
            #     and restoring a valid in-feed manifest lifts that blocker cleanly.
            state4 = root / "state4"
            feed4 = root / "feed4"
            feed4.mkdir()
            (feed4 / "01_filing.txt").write_text(filing, encoding="utf-8")
            man4 = feed4 / reconcile_mod._MANIFEST_NAME
            man4.write_text(valid_line, encoding="utf-8")
            real_lstat = os.lstat

            def _timeout_man4_lstat(path, *a, **kw):
                if path == reconcile_mod._MANIFEST_NAME and kw.get("dir_fd") is not None:
                    raise TimeoutError("manifest lstat timed out")
                return real_lstat(path, *a, **kw)

            with mock.patch.object(reconcile_mod.os, "lstat", side_effect=_timeout_man4_lstat):
                code4_t, _, _ = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed4),
                    "--state-dir", str(state4), "--json",
                ])
            self.assertEqual(code4_t, 4)
            code4_ok, out4_ok, _ = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(feed4),
                "--state-dir", str(state4), "--json",
            ])
            self.assertEqual(code4_ok, 0)
            self.assertTrue(json.loads(out4_ok)["warrant_lifted"])

    def test_g6_r10_regressions_malformed_utf8_manifests_and_partial_timeout_preserves_reversal(self) -> None:
        import hashlib

        from frontier import reconcile as reconcile_mod
        from frontier.redline import run_redline
        from frontier.safety.killswitch import KillSwitch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            receipts = root / "receipts"
            receipts.mkdir()
            filing = (
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n"
            )
            (receipts / "01_filing.txt").write_text(filing, encoding="utf-8")
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(root / "ks", root))
            filing_sha = hashlib.sha256(filing.encode("utf-8")).hexdigest()

            # (1a) Malformed manifest (matching checksum + malformed line) sets conflict=True and empty digests
            #      for both parent and in-feed manifests so typed adjudication cannot vouch or reverse.
            p_base = root / "malformed_parent"
            p_feed = p_base / "feed"
            p_feed.mkdir(parents=True)
            (p_feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            (p_base / reconcile_mod._MANIFEST_NAME).write_text(
                f"{filing_sha}  feed/01_filing.txt\nNOT A VALID MANIFEST LINE\n", encoding="utf-8"
            )
            cap_p = reconcile_mod._load_source_manifests(p_feed, [], [])
            self.assertTrue(cap_p.conflict)
            self.assertEqual(dict(cap_p.digests), {})
            self.assertFalse(cap_p.parent_valid)

            f_feed = root / "malformed_infeed"
            f_feed.mkdir()
            (f_feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            bad_infeed = f"{filing_sha}  01_filing.txt\nNOT A VALID MANIFEST LINE\n".encode("utf-8")
            cap_f = reconcile_mod._load_source_manifests(
                f_feed, [{"rel_path": reconcile_mod._MANIFEST_NAME, "bytes": bad_infeed}], []
            )
            self.assertTrue(cap_f.conflict)
            self.assertEqual(dict(cap_f.digests), {})
            self.assertFalse(cap_f.in_feed_valid)

            # (1b) Invalid UTF-8 in parent or in-feed manifest returns exit 4 UNDER_REVIEW, replaces stale HELD
            #      report, and writes warrant (never exit 1!).
            for where in ("parent", "in_feed"):
                sub = root / f"utf8_{where}"
                ufeed = sub / "feed"
                ufeed.mkdir(parents=True)
                (ufeed / "01_filing.txt").write_text(filing, encoding="utf-8")
                target_man = (sub if where == "parent" else ufeed) / reconcile_mod._MANIFEST_NAME
                target_man.write_bytes(b"\xff\xfe\x80invalid-utf8\n")
                out_u = sub / "report.json"
                warrant_u = sub / "warrant.json"
                out_u.write_text(json.dumps({"disposition": "HELD"}), encoding="utf-8")
                code_u, stdout_u, err_u = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(ufeed),
                    "--out", str(out_u), "--warrant-out", str(warrant_u),
                    "--state-dir", str(sub / "state"), "--json",
                ])
                self.assertEqual(code_u, 4, f"{where}: {err_u}")
                self.assertEqual(json.loads(stdout_u)["disposition"], "UNDER_REVIEW")
                self.assertEqual(json.loads(out_u.read_text(encoding="utf-8"))["disposition"], "UNDER_REVIEW")
                self.assertTrue(warrant_u.is_file())

            # (2) Partial feed timeout after a proven reversal preserves the reversal (exit 4, REVISED,
            #     and recall keeps affected claims halted rather than downgrading them).
            r_root = root / "partial_rev"
            r_feed = r_root / "feed"
            r_feed.mkdir(parents=True)
            r_state = r_root / "state"
            (r_feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            (r_feed / "02_correction.txt").write_text(
                "Published: 2026-10-05T12:00:00Z\n"
                "Correction: The agency reported 999 inspected sites across 14 districts in October, not 420.\n",
                encoding="utf-8",
            )
            out_r = r_root / "reconcile.json"
            code_r1, stdout_r1, err_r1 = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(r_feed),
                "--out", str(out_r), "--state-dir", str(r_state), "--json",
            ])
            self.assertEqual(code_r1, 3, err_r1)
            rep_r1 = json.loads(stdout_r1)
            self.assertEqual(rep_r1["disposition"], "REVISED")
            disproved_ids = [
                row["claim_id"] for row in rep_r1["claim_dispositions"] if row["disposition"] == "REVISED"
            ]
            self.assertTrue(disproved_ids)

            real_open = reconcile_mod.open_regular_at

            def _timeout_corr(fd, name, flags, *a, **kw):
                if name == "02_correction.txt":
                    raise TimeoutError("correction filing timed out")
                return real_open(fd, name, flags, *a, **kw)

            with mock.patch.object(reconcile_mod, "open_regular_at", side_effect=_timeout_corr):
                code_r2, stdout_r2, err_r2 = _run_cli([
                    "reconcile", "--lock", str(lock_path), "--feed-dir", str(r_feed),
                    "--out", str(out_r), "--state-dir", str(r_state), "--json",
                ])
            self.assertEqual(code_r2, 4, err_r2)
            rep_r2 = json.loads(stdout_r2)
            self.assertEqual(rep_r2["disposition"], "REVISED")
            self.assertIn("PROVEN_REVERSAL_CARRIED", rep_r2["reasons"])
            for cid in disproved_ids:
                self.assertIn(cid, rep_r2["carried_reversed_claim_ids"])

    def test_g6_r11_regressions_infeed_skip_parent_conflict_watchdog_timeout_oversized_and_blank_ask(self) -> None:
        import hashlib

        from frontier import reconcile as reconcile_mod
        from frontier.redline import run_redline
        from frontier.safety.killswitch import KillSwitch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            receipts = root / "receipts"
            receipts.mkdir()
            filing = (
                "Published: 2026-10-01T12:00:00Z\n"
                "The agency reported 420 inspected sites across 14 districts in October.\n"
            )
            (receipts / "01_filing.txt").write_text(filing, encoding="utf-8")
            draft = root / "draft.md"
            draft.write_text(
                "The agency reported 420 inspected sites across 14 districts in October [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            run_redline(draft, receipts_dir=receipts, lock_path=lock_path, killswitch=KillSwitch(root / "ks", root))
            filing_sha = hashlib.sha256(filing.encode("utf-8")).hexdigest()

            # (1) Unreadable/skipped in-feed manifest withholds parent provenance (conflict=True, digests={}).
            p_base = root / "skip_infeed"
            p_feed = p_base / "feed"
            p_feed.mkdir(parents=True)
            (p_feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            (p_base / reconcile_mod._MANIFEST_NAME).write_text(
                f"{filing_sha}  feed/01_filing.txt\n", encoding="utf-8"
            )
            cap = reconcile_mod._load_source_manifests(
                p_feed, [], [f"feed:{reconcile_mod._MANIFEST_NAME}"]
            )
            self.assertTrue(cap.conflict)
            self.assertEqual(dict(cap.digests), {})

            # (2) Incomplete feed intake can never resolve a watchdog_trigger blocker.
            fake_blocker = {
                "kind": "watchdog_trigger",
                "id": "run-1",
                "predicate_sha256": "a" * 64,
                "claim_ids": ["C001"],
            }
            fake_watchdog = {
                "quarantined_feed_sources": [],
                "alerts": [{"run_id": "run-1", "status": "CLEAR", "topic": "t", "title": "t", "falsifier": "f"}],
            }
            with mock.patch.object(reconcile_mod, "_watchdog_predicate_sha256", return_value="a" * 64):
                self.assertFalse(
                    reconcile_mod._prior_blocker_resolved(
                        fake_blocker,
                        row_dispositions={"C001": "HELD"},
                        typed_results={},
                        watchdog_report=fake_watchdog,
                        memory_run_ids={"run-1"},
                        draft_checked_clean=True,
                        feed_intake_failed=True,
                    )
                )
                self.assertTrue(
                    reconcile_mod._prior_blocker_resolved(
                        fake_blocker,
                        row_dispositions={"C001": "HELD"},
                        typed_results={},
                        watchdog_report=fake_watchdog,
                        memory_run_ids={"run-1"},
                        draft_checked_clean=True,
                        feed_intake_failed=False,
                    )
                )

            # (3) Oversized in-feed manifest (> _MAX_FILE_BYTES) exits 4 UNDER_REVIEW, replaces prior HELD report,
            #     and writes a warrant (never exit 1!).
            o_root = root / "oversized"
            o_feed = o_root / "feed"
            o_feed.mkdir(parents=True)
            (o_feed / "01_filing.txt").write_text(filing, encoding="utf-8")
            (o_feed / reconcile_mod._MANIFEST_NAME).write_bytes(b"a" * (reconcile_mod._MAX_FILE_BYTES + 1))
            out_o = o_root / "report.json"
            warrant_o = o_root / "warrant.json"
            out_o.write_text(json.dumps({"disposition": "HELD"}), encoding="utf-8")
            code_o, stdout_o, err_o = _run_cli([
                "reconcile", "--lock", str(lock_path), "--feed-dir", str(o_feed),
                "--out", str(out_o), "--warrant-out", str(warrant_o),
                "--state-dir", str(o_root / "state"), "--json",
            ])
            self.assertEqual(code_o, 4, err_o)
            self.assertEqual(json.loads(stdout_o)["disposition"], "UNDER_REVIEW")
            self.assertEqual(json.loads(out_o.read_text(encoding="utf-8"))["disposition"], "UNDER_REVIEW")
            self.assertTrue(warrant_o.is_file())

            # (4) Blank `frontier ask "" --backend mock` preserves M8 exit 1 contract.
            code_b, _, err_b = _run_cli(["ask", "", "--backend", "mock"])
            self.assertEqual(code_b, 1, err_b)


if __name__ == "__main__":
    unittest.main()
