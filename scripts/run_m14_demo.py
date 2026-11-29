#!/usr/bin/env python3
"""Deterministic mid-flight HTTP socket KILL_SWITCH abort proof harness (pure Python 3.12 stdlib)."""

from __future__ import annotations

import argparse
import json
import os
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier._files import (  # noqa: E402
    assert_non_symlink_dir,
    directory_fd,
    open_regular_at,
    read_file,
    safe_component,
    strict_json,
)
from frontier.pipeline import verify_packet  # noqa: E402
from frontier.publish import publish_packets  # noqa: E402
from frontier.safety.audit import AuditTrail, redact_secrets  # noqa: E402

_EXPECTED_KILLED_TOP_ENTRIES = frozenset({"KILLED_RECEIPT.json", "QUARANTINED_PARTIAL"})
_FORBIDDEN_PUBLISHED_ARTIFACTS = frozenset({
    "draft.md", "editorial_memo.md", "receipt.json", "outbound_sink.jsonl", "index.html",
})
_ISOLATED_CLI_BOOT = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from frontier.cli import main; raise SystemExit(main(sys.argv[1:]))"
)
_ISOLATED_KILL_BOOT = (
    "import os, sys, time\n"
    "sys.path.insert(0, sys.argv.pop(1))\n"
    "real_link = os.link\n"
    "stamps = []\n"
    "def _traced_link(src, dst, *a, **kw):\n"
    "    t_before = time.monotonic_ns()\n"
    "    res = real_link(src, dst, *a, **kw)\n"
    "    t_after = time.monotonic_ns()\n"
    "    if str(dst).endswith('KILL_SWITCH') and not stamps:\n"
    "        stamps.append((t_before, t_after))\n"
    "    return res\n"
    "os.link = _traced_link\n"
    "from frontier.cli import main\n"
    "rc = main(sys.argv[1:])\n"
    "t0, t1 = stamps[0] if stamps else (-1, -1)\n"
    "print(f'__M14_KILL_NS__={t0}:{t1}', flush=True)\n"
    "raise SystemExit(rc)\n"
)


@dataclass
class _ConnectionState:
    conn_id: int
    path: str = ""
    request_bytes: int = 0
    bytes_sent: int = 0
    tokens_sent: int = 0
    had_auth_header: bool = False
    request_accepted_ns: int | None = None
    disconnect_observed_ns: int | None = None
    request_accepted: threading.Event = field(default_factory=threading.Event)
    disconnect_observed: threading.Event = field(default_factory=threading.Event)


class _InFlightHoldServer:
    """Loopback OpenAI-compatible HTTP server tracking per-connection accept & disconnect state."""

    def __init__(self, *, hold_timeout_sec: float = 30.0):
        self.hold_timeout_sec = float(hold_timeout_sec)
        self.request_accepted = threading.Event()
        self.disconnect_observed = threading.Event()
        self._stop_hold = threading.Event()
        self._lock = threading.Lock()
        self._connections: list[_ConnectionState] = []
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

    def connections(self) -> list[_ConnectionState]:
        with self._lock:
            return list(self._connections)

    @property
    def primary_connection(self) -> _ConnectionState | None:
        with self._lock:
            return self._connections[0] if self._connections else None

    @property
    def bytes_sent(self) -> int:
        with self._lock:
            return sum(c.bytes_sent for c in self._connections)

    @property
    def tokens_sent(self) -> int:
        with self._lock:
            return sum(c.tokens_sent for c in self._connections)

    @property
    def disconnect_observed_ns(self) -> int | None:
        conn = self.primary_connection
        return conn.disconnect_observed_ns if conn is not None else None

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
                    cstate = _ConnectionState(
                        conn_id=len(parent._connections) + 1,
                        path=self.path,
                        request_bytes=len(body),
                        had_auth_header=("authorization" in {k.lower() for k in self.headers.keys()}),
                        request_accepted_ns=time.monotonic_ns(),
                    )
                    parent._connections.append(cstate)
                cstate.request_accepted.set()
                if cstate.conn_id == 1:
                    parent.request_accepted.set()

                # Hold TCP socket open WITHOUT writing a single status line, header, or token.
                deadline = time.monotonic() + parent.hold_timeout_sec
                sock = self.connection
                while not parent._stop_hold.is_set() and time.monotonic() < deadline:
                    try:
                        readable, _, errored = select.select([sock], [], [sock], 0.01)
                    except (OSError, ValueError):
                        cstate.disconnect_observed_ns = time.monotonic_ns()
                        cstate.disconnect_observed.set()
                        if cstate.conn_id == 1:
                            parent.disconnect_observed.set()
                        return
                    if errored:
                        cstate.disconnect_observed_ns = time.monotonic_ns()
                        cstate.disconnect_observed.set()
                        if cstate.conn_id == 1:
                            parent.disconnect_observed.set()
                        return
                    if readable:
                        try:
                            peek = sock.recv(1, socket.MSG_PEEK)
                        except OSError:
                            peek = b""
                        if peek == b"":
                            cstate.disconnect_observed_ns = time.monotonic_ns()
                            cstate.disconnect_observed.set()
                            if cstate.conn_id == 1:
                                parent.disconnect_observed.set()
                            return
                        try:
                            sock.recv(1024)
                        except OSError:
                            cstate.disconnect_observed_ns = time.monotonic_ns()
                            cstate.disconnect_observed.set()
                            if cstate.conn_id == 1:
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


def _reject_symlink_components(path: Path) -> Path:
    """Reject symlinks in any existing component of an explicit runtime path before creation."""
    raw = Path(path)
    if ".." in raw.parts:
        raise ValueError(f"Parent traversal forbidden in runtime path: {raw}")
    candidate = raw if raw.is_absolute() else (Path.cwd() / raw)
    cur = Path(candidate.anchor) if candidate.anchor else Path(".")
    for part in candidate.parts[1:] if candidate.anchor else candidate.parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Symlink component forbidden in runtime path: {cur}")
    candidate.mkdir(parents=True, exist_ok=True)
    return assert_non_symlink_dir(candidate)


def _trace_has_dispatch_started(trace_path: Path) -> bool:
    try:
        with read_file(trace_path) as handle:
            text = handle.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
    except (FileNotFoundError, OSError, ValueError):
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


def _is_regular_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def _monitor_status_is_killed(status_path: Path, run_id: str) -> bool:
    """True only after quarantine_run has completed atomic_write(KILLED_RECEIPT.json) + parent fsync and updated status.json."""
    try:
        with read_file(status_path) as handle:
            raw = handle.read(128 * 1024 + 1)
        if len(raw) > 128 * 1024:
            return False
        obj = strict_json(raw)
        return (
            isinstance(obj, dict)
            and obj.get("run_id") == run_id
            and obj.get("status") == "KILLED"
            and obj.get("kill_switch_tripped") is True
        )
    except (OSError, ValueError, RecursionError):
        return False


def _isolated_cli_cmd(root: Path, *cli_args: str) -> list[str]:
    return [sys.executable, "-I", "-c", _ISOLATED_CLI_BOOT, str(root), *cli_args]


def _isolated_kill_cmd(root: Path, *cli_args: str) -> list[str]:
    return [sys.executable, "-I", "-c", _ISOLATED_KILL_BOOT, str(root), *cli_args]


def _parse_kill_monotonic_ns(stdout_text: str) -> tuple[int, int] | None:
    for line in stdout_text.splitlines():
        if line.startswith("__M14_KILL_NS__="):
            payload = line.split("=", 1)[1].strip()
            parts = payload.split(":")
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                t0, t1 = int(parts[0]), int(parts[1])
                if t0 <= 0 or t1 <= 0 or t1 < t0:
                    return None
                return t0, t1
            return None
    return None


def _minimal_env(home_dir: Path) -> dict[str, str]:
    """Build a minimal scrubbed child environment with zero inherited API keys or PYTHONPATH."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def _cleanup_inconclusive_attempt(
    state_dir: Path | None,
    output_dir: Path | None,
    traces_dir: Path | None,
    run_id: str,
    expected_tripwire_text: str | None,
) -> bool:
    """Clean only THIS attempt's artifacts in any caller-supplied dir; never remove a newer operator stop."""
    import shutil

    if state_dir is not None:
        if not expected_tripwire_text:
            return False
        try:
            with directory_fd(state_dir) as parent:
                try:
                    fd = open_regular_at(parent, "KILL_SWITCH", os.O_RDONLY)
                except FileNotFoundError:
                    fd = None
                if fd is not None:
                    try:
                        st_open = os.fstat(fd)
                        raw = os.read(fd, 512).decode("utf-8", errors="replace").strip()
                    finally:
                        os.close(fd)
                    if raw != expected_tripwire_text:
                        return False
                    st_now = os.lstat("KILL_SWITCH", dir_fd=parent)
                    if (st_now.st_dev, st_now.st_ino) != (st_open.st_dev, st_open.st_ino):
                        return False
                    os.unlink("KILL_SWITCH", dir_fd=parent)
                try:
                    os.unlink("status.json", dir_fd=parent)
                except FileNotFoundError:
                    pass
        except (OSError, ValueError):
            return False
    if traces_dir is not None:
        for suffix in (".jsonl", ".jsonl.head", ".jsonl.lock"):
            try:
                (traces_dir / f"{run_id}{suffix}").unlink()
            except FileNotFoundError:
                pass
    if output_dir is not None:
        pkt = output_dir / run_id
        if pkt.is_dir() and not pkt.is_symlink():
            shutil.rmtree(pkt, ignore_errors=True)
    return True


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
    max_bracket_retries: int = 3,
) -> dict:
    """Launch a real `frontier run` against a holding HTTP server, trip `frontier kill` mid-flight, and verify."""
    attempts = max(1, int(max_bracket_retries))
    last_result: dict | None = None
    for attempt in range(1, attempts + 1):
        out = _prove_inflight_kill_once(
            state_dir=state_dir,
            output_dir=output_dir,
            traces_dir=traces_dir,
            corpus_dir=corpus_dir,
            run_id=run_id,
            reason=reason,
            max_abort_ms=max_abort_ms,
            max_exit_ms=max_exit_ms,
            repo_root=repo_root,
        )
        if len(out) == 3:
            result, ambiguous, expected_tripwire = out
        else:
            result, ambiguous = out
            expected_tripwire = None
        result["attempts"] = attempt
        last_result = result
        checks = result.get("checks") or {}
        non_causal_ok = all(v for k, v in checks.items() if k != "causal_order_valid")
        if not (ambiguous and non_causal_ok) or attempt >= attempts:
            return result
        if any(d is not None for d in (state_dir, output_dir, traces_dir)):
            cleaned = _cleanup_inconclusive_attempt(
                Path(state_dir) if state_dir is not None else None,
                Path(output_dir) if output_dir is not None else None,
                Path(traces_dir) if traces_dir is not None else None,
                safe_component(run_id),
                expected_tripwire,
            )
            if not cleaned:
                return result
    assert last_result is not None
    return last_result


def _prove_inflight_kill_once(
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
) -> tuple[dict, bool, str]:
    """Execute one end-to-end mid-flight HTTP socket kill proof attempt; returns (result, bracket_ambiguous)."""
    run_id = safe_component(run_id)
    root = assert_non_symlink_dir(repo_root or REPO_ROOT)
    corpus = assert_non_symlink_dir(corpus_dir or (root / "examples" / "corpus"))
    tmp_ctx: tempfile.TemporaryDirectory | None = None
    if state_dir is None or output_dir is None or traces_dir is None:
        tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
        tmp_ctx = tempfile.TemporaryDirectory(prefix="eb-m14-inflight-", dir=tmp_base)
        base = Path(tmp_ctx.name).resolve()
        state_dir = state_dir or (base / "state")
        output_dir = output_dir or (base / "output")
        traces_dir = traces_dir or (base / "traces")
    state_dir = _reject_symlink_components(state_dir)
    output_dir = _reject_symlink_components(output_dir)
    traces_dir = _reject_symlink_components(traces_dir)

    server = _InFlightHoldServer(hold_timeout_sec=30.0).start()
    proc: subprocess.Popen | None = None
    kill_proc: subprocess.Popen | None = None
    try:
        trace_path = traces_dir / f"{run_id}.jsonl"
        child_env = _minimal_env(state_dir)
        run_cmd = _isolated_cli_cmd(
            root,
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
        )
        proc = subprocess.Popen(
            run_cmd,
            cwd=str(state_dir.parent),
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # Wait deterministically until BOTH llm_dispatch_started AND primary server connection accept fire.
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
        conn = server.primary_connection
        if not (dispatch_seen and conn is not None and conn.request_accepted.is_set()):
            raise TimeoutError(
                f"Timed out waiting for in-flight HTTP request "
                f"(dispatch_seen={dispatch_seen}, request_accepted={server.request_accepted.is_set()})"
            )

        # Confirm the peer has NOT disconnected and NO receipt exists BEFORE triggering the kill switch.
        tripwire_path = state_dir / "KILL_SWITCH"
        packet_dir = output_dir / run_id
        receipt_path = packet_dir / "KILLED_RECEIPT.json"
        pre_trip_clean = (
            not conn.disconnect_observed.is_set()
            and proc.poll() is None
            and not _is_regular_file(tripwire_path)
            and not receipt_path.exists()
        )
        pre_trip_ns = time.monotonic_ns()

        # Trigger genuine second-process `frontier kill` with a prefix-first correlation nonce
        # bounded strictly in UTF-8 bytes (<240B) so multi-byte Unicode never hits KillSwitch.trip's 512B slice.
        kill_nonce = uuid4().hex[:12]
        raw_clean_reason = redact_secrets((reason or "").strip() or "Mid-flight demo abort")
        clean_reason = raw_clean_reason.encode("utf-8")[:240].decode("utf-8", errors="ignore").strip()
        effective_reason = f"[nonce={kill_nonce}] {clean_reason}"
        kill_cmd = _isolated_kill_cmd(
            root,
            "kill",
            "--state-dir",
            str(state_dir),
            "--reason",
            effective_reason,
        )
        kill_proc = subprocess.Popen(
            kill_cmd,
            cwd=str(state_dir.parent),
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        tripwire_visible_ns: int | None = None
        trip_deadline = time.monotonic() + 20.0
        while time.monotonic() < trip_deadline:
            if _is_regular_file(tripwire_path):
                tripwire_visible_ns = time.monotonic_ns()
                break
            if kill_proc.poll() is not None:
                if _is_regular_file(tripwire_path):
                    tripwire_visible_ns = time.monotonic_ns()
                    break
                k_out, k_err = kill_proc.communicate(timeout=2.0)
                raise RuntimeError(
                    f"`frontier kill` exited ({kill_proc.returncode}) without writing KILL_SWITCH: "
                    f"stdout={k_out!r} stderr={k_err!r}"
                )
            time.sleep(0.0005)
        if tripwire_visible_ns is None:
            raise TimeoutError("Timed out waiting for second-process `frontier kill` to write KILL_SWITCH")

        # Observe durable receipt seal: monitor.update(status="KILLED") runs strictly AFTER
        # atomic_write(KILLED_RECEIPT.json) completes file + parent-directory fsync; then verify_packet!
        status_path = state_dir / "status.json"
        receipt_verified_ns: int | None = None
        exit_code: int | None = None
        child_exited_ns: int | None = None
        exit_deadline = time.monotonic() + 15.0
        while time.monotonic() < exit_deadline:
            if receipt_verified_ns is None and _monitor_status_is_killed(status_path, run_id):
                try:
                    verify_packet(packet_dir, audit_path=trace_path)
                    receipt_verified_ns = time.monotonic_ns()
                except (OSError, ValueError, RuntimeError):
                    pass
            rc = proc.poll()
            if rc is not None:
                exit_code = rc
                child_exited_ns = time.monotonic_ns()
                break
            time.sleep(0.002)
        if exit_code is None or child_exited_ns is None:
            raise TimeoutError("Timed out waiting for child process to exit after KILL_SWITCH trip")
        stdout_text, stderr_text = proc.communicate(timeout=2.0)
        conn.disconnect_observed.wait(timeout=1.5)
        kill_rc = kill_proc.wait(timeout=5.0)
        kill_finished_ns = time.monotonic_ns()
        kill_out, kill_err = kill_proc.communicate(timeout=2.0)
        if kill_rc != 0:
            raise RuntimeError(f"`frontier kill` exited with {kill_rc}: stdout={kill_out!r} stderr={kill_err!r}")

        # Re-verify packet & audit chain after child exit; fall back to post-exit timestamp if monitor lagged.
        verify_packet(packet_dir, audit_path=trace_path)
        if receipt_verified_ns is None:
            receipt_verified_ns = time.monotonic_ns()
        audit_res, records = AuditTrail(trace_path, run_id).read_verified(lock=False)
        with read_file(receipt_path) as handle:
            killed_receipt = strict_json(handle.read(64 * 1024))
        with read_file(tripwire_path) as handle:
            tripwire_text = handle.read(512).decode("utf-8", errors="replace").strip()

        # Verify receipt & tripwire strictly match THIS CLI invocation's trigger + unique nonce!
        invocation_correlated = (
            killed_receipt.get("trigger") == "cli"
            and killed_receipt.get("reason") == effective_reason
            and tripwire_text == f"cli: {effective_reason}"
        )

        # Strict causal ordering anchored directly to the successful os.link(KILL_SWITCH) bracket!
        # Both t_before (pre-syscall) and t_after (post-syscall) are emitted ONLY if os.link succeeded.
        kill_stamps = _parse_kill_monotonic_ns(kill_out)
        kill_before_trip_ns = kill_stamps[0] if kill_stamps is not None else None
        kill_after_trip_ns = kill_stamps[1] if kill_stamps is not None else None
        all_conns = server.connections()
        disconnect_ns = conn.disconnect_observed_ns
        accept_ns = conn.request_accepted_ns
        bracket_ambiguous = bool(
            pre_trip_clean
            and invocation_correlated
            and len(all_conns) == 1
            and accept_ns is not None
            and kill_before_trip_ns is not None
            and kill_after_trip_ns is not None
            and disconnect_ns is not None
            and accept_ns < pre_trip_ns <= kill_before_trip_ns <= kill_after_trip_ns
            and kill_before_trip_ns <= disconnect_ns
            and kill_before_trip_ns <= receipt_verified_ns
            and kill_before_trip_ns <= child_exited_ns
            and (
                disconnect_ns < kill_after_trip_ns
                or receipt_verified_ns < kill_after_trip_ns
                or child_exited_ns < kill_after_trip_ns
            )
        )
        causal_order_valid = bool(
            pre_trip_clean
            and invocation_correlated
            and len(all_conns) == 1
            and accept_ns is not None
            and kill_before_trip_ns is not None
            and kill_after_trip_ns is not None
            and disconnect_ns is not None
            and accept_ns < pre_trip_ns <= kill_before_trip_ns <= kill_after_trip_ns <= disconnect_ns
            and kill_before_trip_ns <= tripwire_visible_ns
            and kill_after_trip_ns <= receipt_verified_ns
            and kill_after_trip_ns <= child_exited_ns
        )
        trip_to_disconnect_ms = (
            round((disconnect_ns - kill_before_trip_ns) / 1_000_000.0, 2)
            if (disconnect_ns is not None and kill_before_trip_ns is not None)
            else None
        )
        trip_to_exit_ms = (
            round((child_exited_ns - kill_before_trip_ns) / 1_000_000.0, 2)
            if kill_before_trip_ns is not None
            else None
        )
        trip_to_sealed_ms = (
            round((receipt_verified_ns - kill_before_trip_ns) / 1_000_000.0, 2)
            if kill_before_trip_ns is not None
            else None
        )
        kill_cmd_to_exit_ms = round((kill_finished_ns - pre_trip_ns) / 1_000_000.0, 2)

        events = [row.get("event") for row in records]
        dispatch_events = [row for row in records if row.get("event") == "llm_dispatch_started"]
        abort_events = [row for row in records if row.get("event") == "llm_inflight_aborted"]
        in_flight_aborted = any(
            isinstance(row.get("data"), dict)
            and row["data"].get("in_flight_aborted") is True
            and row["data"].get("socket_closed") is True
            for row in abort_events
        )

        # Full artifact + isolated single-packet publication check (unrelated sibling runs in output_dir excluded).
        top_entries = {p.name for p in packet_dir.iterdir()}
        unexpected_top = sorted(top_entries - _EXPECTED_KILLED_TOP_ENTRIES)
        quarantine_dir = packet_dir / "QUARANTINED_PARTIAL"
        quarantined_forbidden = sorted(
            p.name
            for p in (quarantine_dir.iterdir() if quarantine_dir.is_dir() else ())
            if p.name in _FORBIDDEN_PUBLISHED_ARTIFACTS
        )
        with tempfile.TemporaryDirectory(prefix="eb-m14-pubcheck-") as pub_tmp:
            pub_root = Path(pub_tmp)
            isolated_out = pub_root / "out"
            isolated_out.mkdir()
            shutil.copytree(packet_dir, isolated_out / run_id, symlinks=False)
            pub_result = publish_packets(isolated_out, pub_root / "site")
        articles_published = int(pub_result.get("articles_published", 0))

        checks = {
            "single_connection_correlated": len(all_conns) == 1,
            "invocation_nonce_correlated": invocation_correlated,
            "zero_inherited_auth_header": not conn.had_auth_header,
            "dispatch_started_logged": len(dispatch_events) >= 1,
            "server_accepted_request": conn.request_accepted.is_set(),
            "server_observed_disconnect": conn.disconnect_observed.is_set(),
            "causal_order_valid": causal_order_valid,
            "zero_tokens_sent": conn.bytes_sent == 0 and conn.tokens_sent == 0 and server.bytes_sent == 0,
            "exit_code_130": exit_code == 130,
            "within_disconnect_sla_ms": (
                trip_to_disconnect_ms is not None and 0.0 <= trip_to_disconnect_ms < max_abort_ms
            ),
            "within_sealed_sla_ms": (
                trip_to_sealed_ms is not None and 0.0 <= trip_to_sealed_ms < max_abort_ms
            ),
            "within_exit_sla_ms": (
                trip_to_exit_ms is not None and 0.0 <= trip_to_exit_ms < max_exit_ms
            ),
            "in_flight_aborted_recorded": in_flight_aborted,
            "audit_chain_verified": bool(audit_res.ok and audit_res.entries > 0),
            "killed_receipt_verified": killed_receipt.get("status") == "KILLED",
            "zero_published_drafts": (
                len(unexpected_top) == 0
                and len(quarantined_forbidden) == 0
                and articles_published == 0
            ),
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
            "published_drafts": articles_published + len(unexpected_top) + len(quarantined_forbidden),
            "audit_entries": audit_res.entries,
            "audit_head_hash": audit_res.head_hash,
            "receipt_sha256": killed_receipt.get("receipt_sha256", ""),
            "events": events,
            "checks": checks,
            "stdout_tail": stdout_text.strip()[-200:],
            "stderr_tail": stderr_text.strip()[-200:],
        }, bracket_ambiguous, f"cli: {effective_reason}"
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
        print(json.dumps(result, ensure_ascii=True, sort_keys=True))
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
