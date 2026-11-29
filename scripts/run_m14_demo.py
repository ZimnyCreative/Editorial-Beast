#!/usr/bin/env python3
"""Deterministic mid-flight HTTP socket KILL_SWITCH abort proof harness (pure Python 3.12 stdlib)."""

from __future__ import annotations

import argparse
import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier._files import read_file, strict_json  # noqa: E402
from frontier.pipeline import verify_packet  # noqa: E402
from frontier.safety.audit import AuditTrail  # noqa: E402

_PUBLISHED_DRAFT_FILES = frozenset({"draft.md", "editorial_memo.md", "receipt.json", "index.html"})


class _InFlightHoldServer:
    """Loopback OpenAI-compatible HTTP server that accepts POST /v1/chat/completions and holds open."""

    def __init__(self, *, hold_timeout_sec: float = 10.0):
        self.hold_timeout_sec = float(hold_timeout_sec)
        self.request_accepted = threading.Event()
        self.disconnect_observed = threading.Event()
        self.request_accepted_ns: int | None = None
        self.disconnect_observed_ns: int | None = None
        self.bytes_sent: int = 0
        self.tokens_sent: int = 0
        self.request_path: str = ""
        self.request_bytes: int = 0
        self._stop_hold = threading.Event()
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("Server has not been started")
        return int(self._server.server_port)

    @property
    def api_base(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1/chat/completions"

    def start(self) -> "_InFlightHoldServer":
        parent = self

        class _HoldingServer(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                return

            def do_POST(self):
                if self.path != "/v1/chat/completions":
                    self.send_response(404)
                    self.end_headers()
                    return
                try:
                    raw_len = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_response(400)
                    self.end_headers()
                    return
                if raw_len < 0 or raw_len > 4 * 1024 * 1024:
                    self.send_response(413)
                    self.end_headers()
                    return
                body = self.rfile.read(raw_len) if raw_len else b""
                with parent._lock:
                    parent.request_path = self.path
                    parent.request_bytes = len(body)
                    parent.request_accepted_ns = time.monotonic_ns()
                parent.request_accepted.set()

                # Hold the TCP socket open WITHOUT sending a single header or completion token.
                # Poll until the client aborts the socket (EOF or reset) or timeout expires.
                deadline = time.monotonic() + parent.hold_timeout_sec
                conn = self.connection
                while not parent._stop_hold.is_set() and time.monotonic() < deadline:
                    try:
                        readable, _, errored = select.select([conn], [], [conn], 0.01)
                    except (OSError, ValueError):
                        with parent._lock:
                            parent.disconnect_observed_ns = time.monotonic_ns()
                        parent.disconnect_observed.set()
                        return
                    if errored:
                        with parent._lock:
                            parent.disconnect_observed_ns = time.monotonic_ns()
                        parent.disconnect_observed.set()
                        return
                    if readable:
                        try:
                            peek = conn.recv(1, socket.MSG_PEEK)
                        except OSError:
                            peek = b""
                        if peek == b"":
                            with parent._lock:
                                parent.disconnect_observed_ns = time.monotonic_ns()
                            parent.disconnect_observed.set()
                            return
                        # Unexpected extra data from client: drain without echoing.
                        try:
                            conn.recv(1024)
                        except OSError:
                            with parent._lock:
                                parent.disconnect_observed_ns = time.monotonic_ns()
                            parent.disconnect_observed.set()
                            return
                self.close_connection = True

        self._server = _HoldingServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.02},
            name="m14-inflight-hold-server",
            daemon=True,
        )
        self._thread.start()
        return self

    def close(self) -> None:
        self._stop_hold.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _trace_has_dispatch_started(trace_path: Path) -> bool:
    if not trace_path.is_file() or trace_path.is_symlink():
        return False
    try:
        text = trace_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for line in text.splitlines():
        if '"llm_dispatch_started"' not in line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict) and row.get("event") == "llm_dispatch_started":
            return True
    return False


def prove_inflight_kill(
    *,
    state_dir: Path | None = None,
    output_dir: Path | None = None,
    traces_dir: Path | None = None,
    corpus_dir: Path | None = None,
    run_id: str = "m14-inflight-kill",
    reason: str = "Mid-flight demo abort",
    max_abort_ms: float = 500.0,
    max_exit_ms: float = 2000.0,
    repo_root: Path | None = None,
) -> dict:
    """Launch a real `frontier run` against a holding HTTP server, trip `frontier kill` mid-flight, and verify."""
    root = (repo_root or REPO_ROOT).resolve()
    corpus = (corpus_dir or (root / "examples" / "corpus")).resolve()
    tmp_ctx: tempfile.TemporaryDirectory | None = None
    if state_dir is None or output_dir is None or traces_dir is None:
        tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
        tmp_ctx = tempfile.TemporaryDirectory(prefix="eb-m14-inflight-", dir=tmp_base)
        base = Path(tmp_ctx.name).resolve()
        state_dir = state_dir or (base / "state")
        output_dir = output_dir or (base / "output")
        traces_dir = traces_dir or (base / "traces")
    state_dir = Path(state_dir).resolve()
    output_dir = Path(output_dir).resolve()
    traces_dir = Path(traces_dir).resolve()
    state_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    traces_dir.mkdir(parents=True, exist_ok=True)

    server = _InFlightHoldServer(hold_timeout_sec=30.0).start()
    proc: subprocess.Popen | None = None
    kill_proc: subprocess.Popen | None = None
    try:
        trace_path = traces_dir / f"{run_id}.jsonl"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(root) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        run_cmd = [
            sys.executable,
            "-m",
            "frontier",
            "run",
            "--corpus",
            str(corpus),
            "--backend",
            "openai-compatible",
            "--api-base",
            server.api_base,
            "--model",
            "local-inflight-hold",
            "--run-id",
            run_id,
            "--state-dir",
            str(state_dir),
            "--output-dir",
            str(output_dir),
            "--traces-dir",
            str(traces_dir),
        ]
        proc = subprocess.Popen(
            run_cmd,
            cwd=str(root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # Wait deterministically until BOTH llm_dispatch_started AND server request_accepted fire.
        sync_deadline = time.monotonic() + 30.0
        dispatch_seen = False
        while time.monotonic() < sync_deadline:
            if not dispatch_seen and _trace_has_dispatch_started(trace_path):
                dispatch_seen = True
            if dispatch_seen and server.request_accepted.is_set():
                break
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2.0)
                raise RuntimeError(
                    f"Child process exited prematurely (rc={proc.returncode}) before in-flight sync: "
                    f"stdout={out!r} stderr={err!r}"
                )
            time.sleep(0.01)
        if not (dispatch_seen and server.request_accepted.is_set()):
            raise TimeoutError(
                f"Timed out waiting for in-flight HTTP request "
                f"(dispatch_seen={dispatch_seen}, request_accepted={server.request_accepted.is_set()})"
            )

        # Trigger real second-process `frontier kill` while the HTTP socket is actively held open,
        # and stamp the exact monotonic instant the KILL_SWITCH tripwire hits disk.
        tripwire_path = state_dir / "KILL_SWITCH"
        kill_cmd_started_ns = time.monotonic_ns()
        kill_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "frontier",
                "kill",
                "--state-dir",
                str(state_dir),
                "--reason",
                reason,
            ],
            cwd=str(root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        tripwire_visible_ns: int | None = None
        trip_deadline = time.monotonic() + 20.0
        while time.monotonic() < trip_deadline:
            if tripwire_path.exists():
                tripwire_visible_ns = time.monotonic_ns()
                break
            if kill_proc.poll() is not None:
                tripwire_visible_ns = time.monotonic_ns()
                break
            time.sleep(0.001)
        if tripwire_visible_ns is None:
            raise TimeoutError("Timed out waiting for second-process `frontier kill` to write KILL_SWITCH")

        packet_dir = output_dir / run_id
        receipt_path = packet_dir / "KILLED_RECEIPT.json"
        receipt_sealed_ns: int | None = None
        exit_code: int | None = None
        child_exited_ns: int | None = None
        exit_deadline = time.monotonic() + 15.0
        while time.monotonic() < exit_deadline:
            if receipt_sealed_ns is None and receipt_path.exists():
                receipt_sealed_ns = time.monotonic_ns()
            rc = proc.poll()
            if rc is not None:
                exit_code = rc
                child_exited_ns = time.monotonic_ns()
                if receipt_sealed_ns is None and receipt_path.exists():
                    receipt_sealed_ns = child_exited_ns
                break
            time.sleep(0.002)
        if exit_code is None or child_exited_ns is None:
            raise TimeoutError("Timed out waiting for child process to exit after KILL_SWITCH trip")
        stdout_text, stderr_text = proc.communicate(timeout=2.0)
        server.disconnect_observed.wait(timeout=1.5)
        kill_rc = kill_proc.wait(timeout=5.0)
        kill_finished_ns = time.monotonic_ns()
        kill_out, kill_err = kill_proc.communicate(timeout=2.0)
        if kill_rc != 0:
            raise RuntimeError(f"`frontier kill` exited with {kill_rc}: stdout={kill_out!r} stderr={kill_err!r}")

        trip_to_exit_ms = round(max(0.0, (child_exited_ns - tripwire_visible_ns) / 1_000_000.0), 2)
        trip_to_sealed_ms = (
            round(max(0.0, (receipt_sealed_ns - tripwire_visible_ns) / 1_000_000.0), 2)
            if receipt_sealed_ns is not None
            else None
        )
        kill_cmd_to_exit_ms = round(max(0.0, (kill_finished_ns - kill_cmd_started_ns) / 1_000_000.0), 2)
        trip_to_disconnect_ms = (
            round(max(0.0, (server.disconnect_observed_ns - tripwire_visible_ns) / 1_000_000.0), 2)
            if server.disconnect_observed_ns is not None
            else None
        )

        verify_packet(packet_dir, audit_path=trace_path)
        audit_res, records = AuditTrail(trace_path, run_id).read_verified(lock=False)
        with read_file(receipt_path) as handle:
            killed_receipt = strict_json(handle.read(64 * 1024))

        events = [row.get("event") for row in records]
        dispatch_events = [row for row in records if row.get("event") == "llm_dispatch_started"]
        abort_events = [row for row in records if row.get("event") == "llm_inflight_aborted"]
        in_flight_aborted = any(
            isinstance(row.get("data"), dict) and row["data"].get("in_flight_aborted") is True
            for row in abort_events
        )
        published_drafts = sorted(
            p.name
            for p in packet_dir.iterdir()
            if p.name in _PUBLISHED_DRAFT_FILES
        )

        checks = {
            "dispatch_started_logged": len(dispatch_events) >= 1,
            "server_accepted_request": server.request_accepted.is_set(),
            "server_observed_disconnect": server.disconnect_observed.is_set(),
            "zero_tokens_sent": server.bytes_sent == 0 and server.tokens_sent == 0,
            "exit_code_130": exit_code == 130,
            "within_disconnect_sla_ms": (
                trip_to_disconnect_ms is not None and trip_to_disconnect_ms < max_abort_ms
            ),
            "within_sealed_sla_ms": (
                trip_to_sealed_ms is not None and trip_to_sealed_ms < max_abort_ms
            ),
            "within_exit_sla_ms": trip_to_exit_ms < max_exit_ms,
            "in_flight_aborted_recorded": in_flight_aborted,
            "audit_chain_verified": bool(audit_res.ok and audit_res.entries > 0),
            "killed_receipt_verified": killed_receipt.get("status") == "KILLED",
            "zero_published_drafts": len(published_drafts) == 0,
        }
        overall_ok = all(checks.values())
        return {
            "ok": overall_ok,
            "run_id": run_id,
            "exit_code": exit_code,
            "in_flight_aborted": in_flight_aborted,
            "trip_to_exit_ms": trip_to_exit_ms,
            "trip_to_sealed_ms": trip_to_sealed_ms,
            "kill_cmd_to_exit_ms": kill_cmd_to_exit_ms,
            "trip_to_disconnect_ms": trip_to_disconnect_ms,
            "server_bytes_sent": server.bytes_sent,
            "server_tokens_sent": server.tokens_sent,
            "published_drafts": len(published_drafts),
            "audit_entries": audit_res.entries,
            "audit_head_hash": audit_res.head_hash,
            "receipt_sha256": killed_receipt.get("receipt_sha256", ""),
            "events": events,
            "checks": checks,
            "stdout_tail": stdout_text.strip()[-200:],
            "stderr_tail": stderr_text.strip()[-200:],
        }
    finally:
        for child in (proc, kill_proc):
            if child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=2.0)
        server.close()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scripts/run_m14_demo.py",
        description="Deterministic M14 real-execution demo & mid-flight HTTP socket KILL_SWITCH abort harness.",
    )
    parser.add_argument(
        "--prove-inflight-kill",
        action="store_true",
        help="Run a live loopback HTTP mid-flight kill proof (child exit 130 + server socket EOF before 1st token).",
    )
    parser.add_argument("--state-dir", type=Path, default=None)
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--traces-dir", type=Path, default=None)
    parser.add_argument("--corpus", type=Path, default=None)
    parser.add_argument("--run-id", default="m14-inflight-kill")
    parser.add_argument("--reason", default="Mid-flight demo abort")
    parser.add_argument("--max-abort-ms", type=float, default=500.0)
    parser.add_argument("--max-exit-ms", type=float, default=2000.0)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if not args.prove_inflight_kill:
        parser.error("Specify --prove-inflight-kill")

    result = prove_inflight_kill(
        state_dir=args.state_dir,
        output_dir=args.output_dir,
        traces_dir=args.traces_dir,
        corpus_dir=args.corpus,
        run_id=args.run_id,
        reason=args.reason,
        max_abort_ms=args.max_abort_ms,
        max_exit_ms=args.max_exit_ms,
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    else:
        status = "PASS" if result["ok"] else "FAIL"
        print(
            f"Mid-flight HTTP socket KILL_SWITCH proof: {status} | "
            f"exit_code={result['exit_code']} | "
            f"in_flight_aborted={result['in_flight_aborted']} | "
            f"trip_to_disconnect_ms={result['trip_to_disconnect_ms']}ms | "
            f"trip_to_sealed_ms={result['trip_to_sealed_ms']}ms | "
            f"trip_to_exit_ms={result['trip_to_exit_ms']}ms | "
            f"server_eof_before_token={result['checks']['server_observed_disconnect'] and result['checks']['zero_tokens_sent']} | "
            f"published_drafts={result['published_drafts']} | "
            f"audit_head={result['audit_head_hash'][:16]}"
        )
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(_main())
