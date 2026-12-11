"""Official Gemini REST, deterministic mock, and offline recording replay."""

import hashlib
import html
import http.client
import math
import os
import re
import socket
import ssl
import stat
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from queue import Empty, Queue
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPHandler, HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener,
)

from frontier._files import (
    append_bytes, atomic_write, canonical_json, directory_fd, file_lock, read_file, resolve_trusted_root,
    safe_component, strict_json,
)
from frontier._mock_editorial import editorial_response
from frontier.config import DEFAULT_GEMINI_HOST, FrontierConfig
from frontier.safety.audit import GENESIS, AuditTrail, redact_secrets, utc_now
from frontier.safety.budget import BudgetController, UsageRecord
from frontier.safety.guardrails import (
    FirewallBlocked, OutboundFirewall, contains_sensitive_or_canary_tokens, inspect_untrusted_text,
)
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped

GEMINI_HOST = DEFAULT_GEMINI_HOST
GEMINI_ORIGIN = f"https://{GEMINI_HOST}"
EDITORIAL_PROTOCOL = "Frontier editorial protocol v2."
GALLEY_RULE = (
    "Galley rule: the essay body is prose for the reader; "
    "every audit note belongs to the editor's memo."
)
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_TRACE_BYTES = 64 * 1024 * 1024
_POLL_SECONDS = 0.05
_OPENAI_POLL_SECONDS = 0.015
_RETRY_DELAYS = (1.0, 3.0, 7.0)
_TRANSIENT_STATUS = {429, 503}
_UNBILLED_REJECT_STATUS = {400, 401, 403, 404, 429, 503}


@dataclass(frozen=True)
class LLMRequest:
    stage: str
    system_prompt: str
    user_prompt: str
    max_tokens: int = 2048
    temperature: float = 0.3
    response_mime_type: str | None = None
    metadata: dict = field(default_factory=dict)
    response_schema: dict | None = None

    def __post_init__(self):
        if not isinstance(self.stage, str) or not self.stage.strip():
            raise ValueError("LLM stage must be non-empty")
        if not all(isinstance(value, str) for value in (self.system_prompt, self.user_prompt)):
            raise ValueError("LLM prompts must be text")
        if type(self.max_tokens) is not int or self.max_tokens < 1:
            raise ValueError("LLM max_tokens must be a positive integer")
        if not math.isfinite(self.temperature) or not 0 <= self.temperature <= 2:
            raise ValueError("LLM temperature must be between 0 and 2")


@dataclass(frozen=True)
class LLMResponse:
    text: str
    backend: str
    model: str
    latency_ms: float
    usage: UsageRecord
    recorded_or_mock: bool
    finish_reason: str
    provenance: dict = field(default_factory=dict)


class GeminiApiError(RuntimeError):
    pass


class StageDeadlineExceeded(GeminiApiError):
    """Raised when a stage call exceeds its monotonic stage deadline (M11 §3.8)."""

    def __init__(self, stage: str, dispatched: bool, attempts: int):
        self.stage = stage
        self.dispatched = dispatched
        self.attempts = attempts
        super().__init__(
            f"Stage '{stage}' exceeded deadline after {attempts} attempt(s) "
            f"(dispatched={dispatched})"
        )


class _Ticket:
    """Idempotent reservation settlement wrapper so a late response can never double-settle."""

    def __init__(self, budget: BudgetController, raw_ticket, audit: AuditTrail | None):
        self._budget = budget
        self._raw = raw_ticket
        self._audit = audit
        self._lock = threading.Lock()
        self._closed = False
        self.outcome: str | None = None

    @property
    def raw(self):
        return self._raw

    def mark_settled(self) -> bool:
        with self._lock:
            if self._closed:
                return False
            self._closed = True
            self.outcome = "settled"
            return True

    def close(
        self,
        outcome: str,
        *,
        dispatched: bool | None = None,
        reason: str = "",
        audit_override: object = None,
    ) -> bool:
        with self._lock:
            if self._closed:
                return False
            self._closed = True
            self.outcome = outcome
        settle = outcome == "settled_unknown"
        was_dispatched = (outcome != "released") if dispatched is None else bool(dispatched)
        self._budget.close_reservation(
            self._raw,
            settle=settle,
            reason=reason or f"Reservation closed ({outcome})",
            dispatched=was_dispatched,
            audit=self._audit if audit_override is None else audit_override,
        )
        return True


class _GeminiHTTPError(GeminiApiError):
    def __init__(self, status, usage_metadata=None):
        self.status = status
        self.usage_metadata = usage_metadata
        super().__init__(f"Gemini API returned HTTP {status}")


class ReplayError(RuntimeError):
    pass


class LLMBackend(ABC):
    backend: str

    def __init__(self, config: FrontierConfig, killswitch: KillSwitch,
                 budget: BudgetController, audit: AuditTrail | None):
        self.config = config
        self.killswitch = killswitch
        self.budget = budget
        self.audit = audit
        self.model = config.model.removeprefix("models/")

    @abstractmethod
    def generate(self, request: LLMRequest) -> LLMResponse:
        """Generate one stage response after checking the kill switch and budget."""


class _NonBlockingAuditProxy:
    """Zero-TOCTOU non-blocking audit adapter for KillSwitch-path reservation settlement."""

    def __init__(self, audit: AuditTrail):
        self._audit = audit

    def append(self, stage: str, event: str, actor: str = "frontier", data: dict | None = None) -> dict:
        _try_append_audit(self._audit, stage, event, actor, data or {})
        return {}


def _try_append_audit(audit: AuditTrail | None, stage: str, event: str, actor: str, data: dict) -> bool:
    """Append one hash-chained audit record holding BOTH locks non-blockingly (zero TOCTOU, zero stall)."""
    if audit is None:
        return False
    if not audit._lock.acquire(blocking=False):
        return False
    try:
        lock_path = audit.path.with_name(audit.path.name + ".lock")
        try:
            with file_lock(lock_path, blocking=False):
                try:
                    verification, records = audit.read_verified(lock=False)
                    if not verification.ok or (records and records[0]["run_id"] != audit.run_id):
                        audit._invalidate()
                        return False
                    head_path = audit.path.with_name(audit.path.name + ".head")
                    # Initialize genesis checkpoint or repair any prior 1-line .head lag BEFORE appending.
                    if records:
                        expected_prior = canonical_json(
                            {"entries": len(records), "head_hash": verification.head_hash}
                        ) + b"\n"
                        try:
                            with read_file(head_path) as prior_file:
                                prior_raw = prior_file.read(4096)
                        except FileNotFoundError:
                            prior_raw = b""
                        if prior_raw != expected_prior:
                            atomic_write(head_path, expected_prior)
                    elif not head_path.exists():
                        atomic_write(
                            head_path,
                            canonical_json({"entries": 0, "head_hash": GENESIS}) + b"\n",
                        )
                    prev_hash = verification.head_hash
                    entry = {
                        "seq": len(records) + 1,
                        "ts_utc": utc_now(),
                        "run_id": audit.run_id,
                        "stage": redact_secrets(stage),
                        "event": redact_secrets(event),
                        "actor": redact_secrets(actor),
                        "data": redact_secrets(data or {}),
                        "prev_hash": prev_hash,
                    }
                    entry_hash = hashlib.sha256(canonical_json(entry)).hexdigest()
                    entry["entry_hash"] = entry_hash
                    append_bytes(audit.path, canonical_json(entry) + b"\n")
                    atomic_write(
                        head_path,
                        canonical_json({"entries": entry["seq"], "head_hash": entry_hash}) + b"\n",
                    )
                    audit._invalidate()
                    return True
                except (OSError, RuntimeError, ValueError):
                    audit._invalidate()
                    return False
        except OSError:
            return False
    finally:
        audit._lock.release()


def _read_killswitch_trip_readonly(killswitch: KillSwitch, checkpoint: int) -> tuple[str, str, str] | None:
    """Read-only trip detection returning (reason, trigger, ts_utc) without mutating killswitch._event/_last."""
    if (
        hasattr(killswitch, "_lock")
        and hasattr(killswitch, "_event")
        and hasattr(killswitch, "_generation")
        and hasattr(killswitch, "_persisted_trip")
    ):
        with killswitch._lock:
            if killswitch._last and (killswitch._event.is_set() or checkpoint != killswitch._generation):
                return (killswitch._last.reason, killswitch._last.trigger, killswitch._last.ts_utc)
        trip = killswitch._persisted_trip()
        if trip is not None:
            return (trip.reason, trip.trigger, trip.ts_utc)
        return None
    if (
        hasattr(killswitch, "_lock")
        and hasattr(killswitch, "_event")
        and hasattr(killswitch, "_generation")
        and hasattr(killswitch, "tripwire_status")
    ):
        with killswitch._lock:
            if killswitch._last and (killswitch._event.is_set() or checkpoint != killswitch._generation):
                return (killswitch._last.reason, killswitch._last.trigger, killswitch._last.ts_utc)
        tripped, reason = killswitch.tripwire_status()
        if tripped:
            return (reason or "Filesystem tripwire exists", "filesystem", utc_now())
        return None
    try:
        killswitch.assert_alive("watcher", "socket watch", since=checkpoint)
        return None
    except KillSwitchTripped as error:
        return (error.reason, error.trigger, error.ts_utc)


def _has_transient_exclusive_tripwire(killswitch: KillSwitch) -> bool:
    """Detect the brief st_nlink==2 window while atomic_write(exclusive=True) links then unlinks its temp file."""
    for path in getattr(killswitch, "_observed", ()):
        try:
            with directory_fd(path.parent) as parent:
                info = os.lstat(path.name, dir_fd=parent)
                if stat.S_ISREG(info.st_mode) and info.st_nlink == 2:
                    return True
        except (OSError, ValueError):
            continue
    return False


def _assert_alive_settled(
    killswitch: KillSwitch,
    stage: str,
    action: str,
    checkpoint: int,
    *,
    cancellation: "_Cancellation | None" = None,
    settle_sec: float = 0.15,
) -> None:
    """Verify killswitch without latching transient st_nlink==2 writes or losing an observed kill across clear."""
    if (
        hasattr(killswitch, "_lock")
        and hasattr(killswitch, "_event")
        and hasattr(killswitch, "_generation")
        and hasattr(killswitch, "tripwire_status")
    ):
        with killswitch._lock:
            if killswitch._last and (killswitch._event.is_set() or checkpoint != killswitch._generation):
                killswitch.assert_alive(stage, action, since=checkpoint)
                return
        observed_trip = _read_killswitch_trip_readonly(killswitch, checkpoint)
        if observed_trip is not None:
            if cancellation is not None:
                cancellation.record_watcher_trip(*observed_trip)
            if (
                observed_trip[1] == "filesystem"
                and observed_trip[0] == "unreadable or symlink tripwire"
                and _has_transient_exclusive_tripwire(killswitch)
            ):
                deadline = time.monotonic() + settle_sec
                while time.monotonic() < deadline:
                    time.sleep(0.002)
                    settled = _read_killswitch_trip_readonly(killswitch, checkpoint)
                    if settled is None:
                        break
                    if not (settled[1] == "filesystem" and settled[0] == "unreadable or symlink tripwire"):
                        observed_trip = settled
                        if cancellation is not None:
                            cancellation.record_watcher_trip(*observed_trip)
                        break
                    if not _has_transient_exclusive_tripwire(killswitch):
                        break
            killswitch.assert_alive(stage, action, since=checkpoint)
            # If another process cleared KILL_SWITCH between our read and assert_alive(), retain the observed trip!
            raise KillSwitchTripped(observed_trip[0], observed_trip[1], observed_trip[2], stage, action)
        captured = cancellation.get_watcher_trip() if cancellation is not None else None
        if captured is not None:
            raise KillSwitchTripped(captured[0], captured[1], captured[2], stage, action)
        return
    killswitch.assert_alive(stage, action, since=checkpoint)
    captured = cancellation.get_watcher_trip() if cancellation is not None else None
    if captured is not None:
        raise KillSwitchTripped(captured[0], captured[1], captured[2], stage, action)


def _teardown_and_assert_alive(
    killswitch: KillSwitch,
    stage: str,
    action: str,
    checkpoint: int,
    cancellation: "_Cancellation",
    watch_stop: threading.Event | None,
    watcher: threading.Thread | None,
    worker: threading.Thread | None,
) -> bool:
    """Seal socket, join worker while watcher is active, stop+join watcher, and fail closed if kill checks stall."""
    dispatched = cancellation.seal()
    if worker is not None and worker.is_alive():
        worker.join(timeout=0.05)
    if watch_stop is not None:
        watch_stop.set()
    if watcher is not None:
        watcher.join(timeout=0.5)
        if watcher.is_alive():
            _assert_alive_settled(killswitch, stage, action, checkpoint, cancellation=cancellation)
            raise KillSwitchTripped(
                "Kill switch watcher stalled during teardown", "watcher", utc_now(), stage, action,
            )
    if not cancellation.wait_kill_check_idle(timeout=0.5):
        _assert_alive_settled(killswitch, stage, action, checkpoint, cancellation=cancellation)
        raise KillSwitchTripped(
            "Worker kill check stalled during teardown", "watcher", utc_now(), stage, action,
        )
    # Both watcher and any worker pre-dispatch kill check are guaranteed idle before this final trip read.
    _assert_alive_settled(killswitch, stage, action, checkpoint, cancellation=cancellation)
    return dispatched


def _start_kill_socket_watcher(
    killswitch: KillSwitch, checkpoint: int, cancellation: "_Cancellation",
) -> tuple[threading.Event, threading.Thread]:
    """Poll killswitch off-thread (zero audit I/O, zero latch mutation) and close sockets within <=10ms."""
    stop = threading.Event()

    def _watch():
        while True:
            try:
                trip = _read_killswitch_trip_readonly(killswitch, checkpoint)
                if trip is not None:
                    cancellation.record_watcher_trip(*trip)
                    cancellation.seal()
                    if (
                        trip[1] == "filesystem"
                        and trip[0] == "unreadable or symlink tripwire"
                        and _has_transient_exclusive_tripwire(killswitch)
                    ):
                        deadline = time.monotonic() + 0.15
                        while not stop.is_set() and time.monotonic() < deadline:
                            time.sleep(0.002)
                            settled = _read_killswitch_trip_readonly(killswitch, checkpoint)
                            if settled is None:
                                break
                            if not (
                                settled[1] == "filesystem"
                                and settled[0] == "unreadable or symlink tripwire"
                            ):
                                cancellation.record_watcher_trip(*settled)
                                break
                    return
            except Exception:
                return
            if stop.wait(0.01):
                return

    watcher = threading.Thread(target=_watch, name="frontier-kill-watch", daemon=True)
    watcher.start()
    return stop, watcher


class _Cancellation:
    def __init__(self, deadline: float | None = None):
        self._lock = threading.Lock()
        self._kill_check_cond = threading.Condition(self._lock)
        self._active_kill_checks = 0
        self._cancelled = threading.Event()
        self.dispatch_event = threading.Event()
        self._sealed = False
        self._socket: socket.socket | None = None
        self._socket_closed = False
        self._watcher_trip: tuple[str, str, str] | None = None
        self._kill_check: tuple[KillSwitch, int] | None = None
        self._deadline: float | None = deadline
        self.dispatched = False
        self.dispatch_started_ns: int | None = None

    def set_deadline(self, deadline: float | None) -> None:
        if deadline is None:
            return
        with self._lock:
            if self._deadline is None or deadline < self._deadline:
                self._deadline = float(deadline)

    def remaining_timeout(self, fallback: float | None = None) -> float | None:
        with self._lock:
            deadline = self._deadline
        if deadline is None:
            return fallback
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Request monotonic wall-clock deadline exceeded")
        if isinstance(fallback, (int, float)) and fallback > 0:
            return min(remaining, float(fallback))
        return remaining

    def apply_deadline(
        self, sock: socket.socket | None = None, *, fallback: float | None = None,
    ) -> float | None:
        remaining = self.remaining_timeout(fallback)
        target = sock
        if target is None:
            with self._lock:
                target = self._socket
        if target is not None and remaining is not None:
            try:
                target.settimeout(remaining)
            except OSError:
                if self.cancelled:
                    raise OSError("Request was cancelled") from None
        return remaining

    def set_kill_check(self, killswitch: KillSwitch, checkpoint: int) -> None:
        with self._lock:
            self._kill_check = (killswitch, checkpoint)

    def wait_kill_check_idle(self, timeout: float = 0.5) -> bool:
        """Wait until any in-flight check_before_dispatch() finishes recording its trip result."""
        deadline = time.monotonic() + timeout
        with self._kill_check_cond:
            while self._active_kill_checks > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._kill_check_cond.wait(timeout=remaining)
            return True

    def check_before_dispatch(self) -> None:
        """Recheck killswitch immediately before sending bytes (after TCP/TLS connect)."""
        with self._kill_check_cond:
            if self._sealed or self.cancelled:
                raise OSError("Request was cancelled")
            kill_check = self._kill_check
            if kill_check is None:
                return
            self._active_kill_checks += 1
        try:
            killswitch, checkpoint = kill_check
            trip = _read_killswitch_trip_readonly(killswitch, checkpoint)
            if trip is not None:
                self.record_watcher_trip(*trip)
                self.seal()
                raise OSError("Request cancelled before dispatch")
        finally:
            with self._kill_check_cond:
                self._active_kill_checks -= 1
                if self._active_kill_checks == 0:
                    self._kill_check_cond.notify_all()

    def record_watcher_trip(self, reason: str, trigger: str, ts_utc: str) -> None:
        with self._lock:
            try:
                self._seal_locked()
            finally:
                self._watcher_trip = (reason, trigger, ts_utc)
                self._cancelled.set()

    def get_watcher_trip(self) -> tuple[str, str, str] | None:
        with self._lock:
            return self._watcher_trip

    @property
    def cancelled(self) -> bool:
        return self._cancelled.is_set()

    def attach(self, sock: socket.socket) -> None:
        with self._lock:
            if self._sealed or self.cancelled:
                sock.close()
                raise OSError("Request was cancelled")
            self._socket = sock

    def _resolve_addresses(self, address, fallback: float | None):
        rem = self.remaining_timeout(fallback)
        if self._deadline is None:
            return socket.getaddrinfo(*address, type=socket.SOCK_STREAM)
        # Bound DNS resolution to the remaining monotonic wall-clock budget.
        resolved_q: Queue = Queue(maxsize=1)

        def _lookup():
            try:
                resolved_q.put((True, socket.getaddrinfo(*address, type=socket.SOCK_STREAM)))
            except BaseException as exc:
                resolved_q.put((False, exc))

        t = threading.Thread(target=_lookup, name="frontier-dns-lookup", daemon=True)
        t.start()
        try:
            ok, value = resolved_q.get(timeout=rem)
        except Empty:
            raise TimeoutError("DNS resolution exceeded monotonic wall-clock deadline") from None
        self.remaining_timeout()
        if not ok:
            raise value
        return value

    def connect(self, address, timeout, source_address):
        if isinstance(timeout, (int, float)) and timeout > 0:
            self.set_deadline(time.monotonic() + float(timeout))
        fallback = timeout if isinstance(timeout, (int, float)) else None
        # Fail fast pre-connect if deadline is already exhausted before DNS/TCP.
        self.remaining_timeout(fallback)
        last_error = None
        for family, sock_type, proto, _, target in self._resolve_addresses(address, fallback):
            if self.cancelled:
                raise OSError("Request was cancelled")
            rem = self.remaining_timeout(fallback)
            sock = socket.socket(family, sock_type, proto)
            try:
                self.attach(sock)
                sock.settimeout(rem)
                if source_address:
                    sock.bind(source_address)
                sock.connect(target)
                self.remaining_timeout()
                return sock
            except OSError as error:
                last_error = error
                sock.close()
                if isinstance(error, TimeoutError):
                    # Check whether wall-clock budget is exhausted across remaining addresses.
                    self.remaining_timeout()
        raise last_error or OSError("Destination resolved to no usable addresses")

    def begin_dispatch(self) -> bool:
        with self._lock:
            if self._sealed or self.cancelled or self._watcher_trip is not None:
                raise OSError("Request was cancelled")
            # sendall can fail after writing an unknown number of bytes.
            if not self.dispatched:
                self.dispatched = True
                self.dispatch_started_ns = time.monotonic_ns()
                return True
            return False

    def notify_dispatched(self) -> bool:
        """Signal the main thread (lock-free, zero I/O) that request bytes have been sent."""
        if self.cancelled:
            return False
        self.dispatch_event.set()
        return True

    def _seal_locked(self) -> bool:
        self._sealed = True
        dispatched = self.dispatched
        sock = self._socket
        self._socket = None
        if sock is not None:
            closed_by_seal = False
            try:
                if isinstance(sock, ssl.SSLSocket):
                    # Bypass ssl.SSLSocket.shutdown() which clears _sslobj BEFORE TCP shutdown,
                    # preventing any concurrent sendall() from falling back to plaintext writes.
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
                else:
                    sock.shutdown(socket.SHUT_RDWR)
                closed_by_seal = True
            except OSError:
                closed_by_seal = False
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
                if closed_by_seal:
                    self._socket_closed = True
        self._cancelled.set()
        return dispatched

    def seal(self) -> bool:
        """Atomically seal cancellation, close any active socket, and return whether dispatch began."""
        with self._lock:
            return self._seal_locked()

    def seal_with_status(self) -> tuple[bool, bool]:
        """Atomically seal cancellation and return ``(dispatched, socket_closed)`` without blocking."""
        dispatched = self.seal()
        with self._lock:
            socket_closed = self._socket_closed
        return dispatched, socket_closed

    def cancel(self) -> None:
        self.seal()


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class _DispatchTracking:
    def send(self, data):
        if self.sock is None and self.auto_open:
            self.connect()
        self.cancellation.check_before_dispatch()
        self.cancellation.apply_deadline(self.sock, fallback=getattr(self, "timeout", None))
        first = self.cancellation.begin_dispatch()
        super().send(data)
        if first:
            self.cancellation.notify_dispatched()


class _HttpTransport(HTTPHandler):
    def __init__(self, cancellation):
        super().__init__()
        self.cancellation = cancellation

    def http_open(self, request):
        cancellation = self.cancellation

        class Connection(_DispatchTracking, http.client.HTTPConnection):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.cancellation = cancellation
                self._create_connection = cancellation.connect

        return self.do_open(Connection, request)


class _HttpsTransport(HTTPSHandler):
    def __init__(self, cancellation):
        super().__init__(context=ssl.create_default_context())
        self.cancellation = cancellation

    def https_open(self, request):
        cancellation = self.cancellation

        class Connection(_DispatchTracking, http.client.HTTPSConnection):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.cancellation = cancellation
                self._create_connection = cancellation.connect

            def connect(self):
                http.client.HTTPConnection.connect(self)
                self.sock = self._context.wrap_socket(
                    self.sock, server_hostname=self.host, do_handshake_on_connect=False,
                )
                cancellation.attach(self.sock)
                cancellation.apply_deadline(self.sock, fallback=getattr(self, "timeout", None))
                self.sock.do_handshake()
                cancellation.remaining_timeout()

        return self.do_open(Connection, request, context=self._context)


def _read_response_bounded(
    response,
    max_bytes: int,
    cancellation: _Cancellation,
    *,
    size_error: str,
    error_cls=GeminiApiError,
) -> bytes:
    """Read HTTP body incrementally while enforcing both byte cap and monotonic deadline (anti-slowloris)."""
    if hasattr(response, "read1"):
        read_chunk = response.read1
    elif isinstance(response, HTTPError) and hasattr(getattr(response, "fp", None), "read1"):
        read_chunk = response.fp.read1
    else:
        read_chunk = response.read
    chunks: list[bytes] = []
    total = 0
    while True:
        if cancellation.cancelled:
            raise OSError("Request was cancelled")
        cancellation.apply_deadline()
        want = min(65536, max_bytes + 1 - total)
        chunk = read_chunk(want)
        # Re-check wall-clock budget after EVERY read (including delayed EOF).
        cancellation.remaining_timeout()
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise error_cls(size_error)
    if cancellation.cancelled:
        raise OSError("Request was cancelled")
    cancellation.remaining_timeout()
    return b"".join(chunks)


def _open_with_deadline(opener, request, timeout: float | None, cancellation: _Cancellation):
    """Run ``opener.open`` bounded by ``cancellation``'s monotonic wall-clock deadline (connect + TLS + headers)."""
    rem = cancellation.remaining_timeout(timeout)
    if cancellation._deadline is None:
        return opener.open(request, timeout=rem)
    open_q: Queue = Queue(maxsize=1)
    abandoned = threading.Event()

    def _do_open():
        try:
            resp = opener.open(request, timeout=rem)
        except BaseException as exc:
            open_q.put((False, exc))
            return
        if abandoned.is_set():
            try:
                resp.close()
            except Exception:
                pass
            return
        open_q.put((True, resp))

    t = threading.Thread(target=_do_open, name="frontier-http-open", daemon=True)
    t.start()
    try:
        ok, value = open_q.get(timeout=rem)
    except Empty:
        abandoned.set()
        cancellation.seal()
        raise TimeoutError("HTTP connect/header read exceeded monotonic wall-clock deadline") from None
    try:
        cancellation.remaining_timeout()
    except TimeoutError:
        if ok:
            try:
                value.close()
            except Exception:
                pass
        raise
    if not ok:
        raise value
    return value


def _urllib_transport(url: str, body: bytes, headers: dict, timeout: float,
                      cancellation: _Cancellation) -> bytes:
    if isinstance(timeout, (int, float)) and timeout > 0:
        cancellation.set_deadline(time.monotonic() + float(timeout))
    effective_timeout = cancellation.remaining_timeout(timeout)
    handler = (_HttpsTransport(cancellation) if url.startswith("https://")
               else _HttpTransport(cancellation))
    opener = build_opener(ProxyHandler({}), _NoRedirects(), handler)
    request = Request(url, data=body, headers=headers, method="POST")
    try:
        with _open_with_deadline(opener, request, effective_timeout, cancellation) as response:
            # Verify HTTP status/header read finished within the monotonic deadline.
            cancellation.apply_deadline()
            body = _read_response_bounded(
                response,
                _MAX_RESPONSE_BYTES,
                cancellation,
                size_error="Gemini API response exceeds the local size limit",
                error_cls=GeminiApiError,
            )
    except HTTPError as error:
        cancellation.remaining_timeout()
        metadata = None
        with error:
            if error.code in _UNBILLED_REJECT_STATUS:
                error_body = _read_response_bounded(
                    error,
                    _MAX_RESPONSE_BYTES,
                    cancellation,
                    size_error="Gemini error response exceeds the local size limit",
                    error_cls=GeminiApiError,
                )
                try:
                    details = strict_json(error_body)
                except (ValueError, RecursionError):
                    details = None
                if isinstance(details, dict):
                    metadata = details.get("usageMetadata")
        raise _GeminiHTTPError(error.code, metadata) from None
    return body


def _test_origin(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1"
            or parsed.port is None or parsed.netloc != f"127.0.0.1:{parsed.port}"
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("The injected Gemini HTTP origin must be a loopback IPv4 address and port")
    return f"http://127.0.0.1:{parsed.port}"


def _append_record(path: Path, request: LLMRequest, response: LLMResponse, api_key: str):
    strip_secrets = lambda value: redact_secrets(value, extra_secrets=(api_key,))
    with file_lock(path.with_name(path.name + ".lock")):
        try:
            entries = _read_recording(path)
        except ReplayError as error:
            if not isinstance(error.__cause__, FileNotFoundError):
                raise
            entries = []
        record = {
            "call_index": len(entries) + 1,
            "stage": request.stage,
            "request": strip_secrets(asdict(request)),
            "response": {
                **asdict(response),
                "text": strip_secrets(response.text),
                "finish_reason": strip_secrets(response.finish_reason),
                "provenance": strip_secrets(response.provenance),
            },
        }
        append_bytes(path, canonical_json(record) + b"\n")


def _read_recording(path: Path) -> list[dict]:
    entries = []
    try:
        with read_file(path) as file:
            size = 0
            while raw := file.readline(_MAX_RESPONSE_BYTES * 2 + 1):
                size += len(raw)
                if (size > _MAX_TRACE_BYTES or len(raw) > _MAX_RESPONSE_BYTES * 2
                        or not raw.endswith(b"\n")):
                    raise ValueError("Trace is oversized or incomplete")
                row = strict_json(raw)
                if (not isinstance(row, dict) or type(row.get("call_index")) is not int
                        or row["call_index"] != len(entries) + 1
                        or not isinstance(row.get("stage"), str)
                        or not isinstance(row.get("response"), dict)):
                    raise ValueError("Invalid trace record")
                entries.append(row)
    except FileNotFoundError as error:
        raise ReplayError("Recording does not exist") from error
    except (OSError, ValueError, RecursionError):
        raise ReplayError("Recording is unreadable or malformed") from None
    return entries


class GeminiApiBackend(LLMBackend):
    backend = "gemini-api"
    galley_strict = True

    def __init__(self, config, killswitch, budget, audit, *, recording_path=None,
                 transport=None, base_url=None, enable_search_grounding=None):
        super().__init__(config, killswitch, budget, audit)
        if not config.gemini_api_key:
            raise ValueError("Set GEMINI_API_KEY_FILE or GEMINI_API_KEY for gemini-api")
        self._api_key = config.gemini_api_key
        self.recording_path = (config.workspace_path(Path(recording_path))
                               if recording_path is not None else None)
        self._transport = transport or _urllib_transport
        self._tracks_dispatch = transport is None
        self._base_url = _test_origin(base_url) if base_url is not None else GEMINI_ORIGIN
        self.enable_search_grounding = (config.enable_search_grounding if enable_search_grounding
                                        is None else enable_search_grounding)

    def _payload(self, request: LLMRequest):
        config = self.config
        generation = {"maxOutputTokens": request.max_tokens, "temperature": request.temperature}
        if request.response_mime_type:
            generation["responseMimeType"] = request.response_mime_type
        if request.response_schema is not None:
            generation["responseSchema"] = request.response_schema
        if config.thinking_level:
            generation["thinkingConfig"] = {"thinkingLevel": config.thinking_level.upper()}
        elif config.thinking_budget is not None:
            generation["thinkingConfig"] = {"thinkingBudget": config.thinking_budget}
        payload = {
            "systemInstruction": {"parts": [{"text": self._redact(request.system_prompt)}]},
            "contents": [{"role": "user", "parts": [{"text": self._redact(request.user_prompt)}]}],
            "generationConfig": generation,
        }
        prompt = request.system_prompt + "\n" + request.user_prompt
        if (self.enable_search_grounding and not request.metadata.get("untrusted")
                and "<untrusted_source_data" not in prompt.casefold()
                and self._api_key not in prompt
                and not contains_sensitive_or_canary_tokens(prompt)):
            payload["tools"] = [{"google_search": {}}]
        return payload

    def _redact(self, value: str) -> str:
        return redact_secrets(value, extra_secrets=(self._api_key,))

    def _emit_dispatch_started(self, stage: str, target_url: str) -> None:
        host = (urlsplit(target_url).hostname or "").strip().lower()
        _try_append_audit(
            self.audit,
            stage,
            "llm_dispatch_started",
            "llm",
            {"backend": self.backend, "host": host, "in_flight": True},
        )

    def _emit_inflight_aborted(self, stage: str, cancellation: _Cancellation, *, socket_closed: bool) -> None:
        in_flight_ms = (
            round((time.monotonic_ns() - cancellation.dispatch_started_ns) / 1_000_000.0, 2)
            if cancellation.dispatch_started_ns is not None
            else 0.0
        )
        _try_append_audit(
            self.audit,
            stage,
            "llm_inflight_aborted",
            "llm",
            {
                "backend": self.backend,
                "in_flight_aborted": True,
                "socket_closed": bool(socket_closed),
                "in_flight_ms": in_flight_ms,
            },
        )

    def _call(
        self, request, payload, checkpoint, url, headers, cancellation,
        *, timeout_sec: float | None = None, deadline: float | None = None,
    ):
        start = time.monotonic()
        result: Queue = Queue(maxsize=1)
        if deadline is not None:
            end_deadline = deadline
            timeout = max(0.01, end_deadline - start)
        else:
            timeout = self.config.step_timeout_sec if timeout_sec is None else max(0.01, float(timeout_sec))
            end_deadline = start + timeout

        cancellation.set_deadline(end_deadline)
        cancellation.set_kill_check(self.killswitch, checkpoint)

        def request_worker():
            try:
                cancellation.check_before_dispatch()
                if not self._tracks_dispatch:
                    if cancellation.begin_dispatch():
                        cancellation.notify_dispatched()
                body = self._transport(url, payload, headers, timeout, cancellation)
                result.put((True, body))
            except Exception as error:
                result.put((False, error))

        # R2 P2 #6: Verify killswitch and deadline BEFORE starting worker thread so dispatched stays False.
        _assert_alive_settled(self.killswitch, request.stage, "Gemini request", checkpoint, cancellation=cancellation)
        if end_deadline - time.monotonic() <= 0:
            raise StageDeadlineExceeded(request.stage, False, 1)

        watch_stop: threading.Event | None = None
        watcher: threading.Thread | None = None
        worker: threading.Thread | None = None
        dispatch_logged = False
        try:
            watch_stop, watcher = _start_kill_socket_watcher(self.killswitch, checkpoint, cancellation)
            _assert_alive_settled(
                self.killswitch, request.stage, "Gemini request", checkpoint, cancellation=cancellation,
            )
            worker = threading.Thread(target=request_worker, name="frontier-gemini", daemon=True)
            worker.start()
            while True:
                _assert_alive_settled(
                    self.killswitch, request.stage, "Gemini request", checkpoint, cancellation=cancellation,
                )
                if not dispatch_logged and cancellation.dispatch_event.is_set():
                    dispatch_logged = True
                    self._emit_dispatch_started(request.stage, url)
                    _assert_alive_settled(
                        self.killswitch, request.stage, "Gemini request", checkpoint, cancellation=cancellation,
                    )
                remaining = end_deadline - time.monotonic()
                if remaining <= 0:
                    _assert_alive_settled(
                        self.killswitch, request.stage, "Gemini request", checkpoint, cancellation=cancellation,
                    )
                    ws, wt, wk = watch_stop, watcher, worker
                    watch_stop = None
                    watcher = None
                    worker = None
                    dispatched = _teardown_and_assert_alive(
                        self.killswitch, request.stage, "Gemini request", checkpoint, cancellation, ws, wt, wk,
                    )
                    raise StageDeadlineExceeded(request.stage, dispatched, 1)
                try:
                    ok, value = result.get(timeout=min(_POLL_SECONDS, remaining))
                except Empty:
                    continue
                _assert_alive_settled(
                    self.killswitch, request.stage, "Gemini request", checkpoint, cancellation=cancellation,
                )
                if not dispatch_logged and cancellation.dispatch_event.is_set():
                    dispatch_logged = True
                    self._emit_dispatch_started(request.stage, url)
                    _assert_alive_settled(
                        self.killswitch, request.stage, "Gemini request", checkpoint, cancellation=cancellation,
                    )
                ws, wt, wk = watch_stop, watcher, worker
                watch_stop = None
                watcher = None
                worker = None
                _teardown_and_assert_alive(
                    self.killswitch, request.stage, "Gemini request", checkpoint, cancellation, ws, wt, wk,
                )
                if ok:
                    return value
                if isinstance(value, HTTPError):
                    value.close()
                    raise _GeminiHTTPError(value.code) from None
                if isinstance(value, _GeminiHTTPError):
                    raise value
                if isinstance(value, GeminiApiError):
                    raise GeminiApiError(self._redact(str(value))) from None
                raise GeminiApiError("Gemini transport failed") from None
        except KillSwitchTripped:
            dispatched, socket_closed = cancellation.seal_with_status()
            if dispatched:
                if not dispatch_logged and cancellation.dispatch_event.is_set():
                    dispatch_logged = True
                    self._emit_dispatch_started(request.stage, url)
                self._emit_inflight_aborted(request.stage, cancellation, socket_closed=socket_closed)
            raise
        finally:
            if watch_stop is not None:
                watch_stop.set()
            cancellation.seal()
            if watcher is not None:
                watcher.join(timeout=0.05)
            if worker is not None and worker.is_alive():
                worker.join(timeout=0.05)

    def generate(self, request: LLMRequest) -> LLMResponse:
        checkpoint = self.killswitch.checkpoint(request.stage, "Gemini preflight")
        payload = self._payload(request)
        encoded = canonical_json(payload)
        started = time.monotonic()
        stage_deadline = started + self.config.step_timeout_sec
        call_cap = float(self.config.call_timeout_sec or self.config.step_timeout_sec)
        url = f"{self._base_url}/v1beta/models/{self.model}:generateContent"
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "x-goog-api-key": self._api_key}
        if self._base_url == GEMINI_ORIGIN:
            prompt = f"{request.system_prompt}\n{request.user_prompt}"
            if self._api_key in prompt:
                raise FirewallBlocked("Sensitive material in outbound request")
            decision = OutboundFirewall(self.config.allowed_domains).check_outbound(
                url, payload=prompt, headers=headers,
            )
            if not decision.allowed:
                raise FirewallBlocked(decision.reason)
        with self.budget.paid_request_lock():
            http_retry = 0
            timeout_retries = 0
            attempts = 0
            while True:
                self.killswitch.assert_alive(request.stage, "reserve Gemini request", since=checkpoint)
                now = time.monotonic()
                remaining = stage_deadline - now
                if remaining <= 0:
                    raise StageDeadlineExceeded(request.stage, False, attempts)
                attempts += 1
                attempt_deadline = min(stage_deadline, now + call_cap)
                try:
                    reply, candidates, usage = self._attempt(
                        request, encoded, checkpoint, url, headers, "tools" in payload,
                        attempt_deadline=attempt_deadline,
                    )
                    break
                except StageDeadlineExceeded as error:
                    _assert_alive_settled(self.killswitch, request.stage, "Gemini request", checkpoint)
                    # M11 §3.8: Retry ONLY pre-dispatch (dispatched=False), once, with identical request & zero thinking downgrade!
                    rem_after = stage_deadline - time.monotonic()
                    if (not error.dispatched and timeout_retries == 0 and rem_after > 0):
                        _assert_alive_settled(self.killswitch, request.stage, "retry Gemini request", checkpoint)
                        timeout_retries += 1
                        if self.audit is not None:
                            self.audit.append(
                                request.stage, "llm_retry", "llm", {"reason": "pre_dispatch_deadline"},
                            )
                        continue
                    _assert_alive_settled(self.killswitch, request.stage, "Gemini request", checkpoint)
                    raise StageDeadlineExceeded(request.stage, error.dispatched, attempts) from None
                except _GeminiHTTPError as error:
                    _assert_alive_settled(self.killswitch, request.stage, "Gemini request", checkpoint)
                    if error.status not in _TRANSIENT_STATUS or http_retry == len(_RETRY_DELAYS):
                        raise
                    delay = min(_RETRY_DELAYS[http_retry], max(0.0, stage_deadline - time.monotonic()))
                    http_retry += 1
                    if delay <= 0:
                        _assert_alive_settled(self.killswitch, request.stage, "Gemini request", checkpoint)
                        raise StageDeadlineExceeded(request.stage, False, attempts) from None
                    self._backoff(request.stage, checkpoint, delay)
        self.killswitch.assert_alive(request.stage, "process Gemini response", since=checkpoint)
        try:
            candidate = candidates[0] if candidates else {}
            text = "".join(part["text"] for part in candidate.get("content", {}).get("parts", [])
                           if "text" in part and not part.get("thought", False))
            reason = candidate.get("finishReason", reply.get("promptFeedback", {}).get(
                "blockReason", "UNKNOWN",
            ))
            if not isinstance(reason, str):
                raise ValueError
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            raise GeminiApiError("Gemini returned an invalid candidate") from None
        model_version = reply.get("modelVersion")
        provenance: dict = (
            {"provider_model_version": self._redact(model_version)}
            if isinstance(model_version, str) else {}
        )
        if "tools" in payload and isinstance(candidate.get("groundingMetadata"), dict):
            provenance["grounding_metadata"] = self._bounded_grounding_metadata(candidate["groundingMetadata"])
        response = LLMResponse(
            self._redact(text), self.backend, self.model, round((time.monotonic() - started) * 1000, 3),
            usage, False, self._redact(reason),
            provenance,
        )
        if self.recording_path is not None:
            self.killswitch.assert_alive(request.stage, "write recording", since=checkpoint)
            _append_record(self.recording_path, request, response, self._api_key)
        return response

    def _backoff(self, stage, checkpoint, delay):
        deadline = time.monotonic() + delay
        while True:
            self.killswitch.assert_alive(stage, "wait to retry Gemini request", since=checkpoint)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(_POLL_SECONDS, remaining))

    def _attempt(
        self, request, encoded, checkpoint, url, headers, grounded,
        *, attempt_timeout: float | None = None, attempt_deadline: float | None = None,
    ):
        started_utc = utc_now()
        estimated_input = max(1, (len(encoded) + 2) // 3)
        raw_ticket = self.budget.preflight_check(
            request.stage, estimated_input, request.max_tokens, True, model=self.model,
            estimated_search_queries=int(grounded), shared_output_limit=True,
        )
        ticket = _Ticket(self.budget, raw_ticket, self.audit)
        cancellation = _Cancellation()
        rejected = False
        kill_tripped = False
        reason = "Request failed before dispatch"
        try:
            if self.audit is not None and self._base_url == GEMINI_ORIGIN:
                self.audit.append(request.stage, "outbound_allowed", "firewall", {"host": GEMINI_HOST})
            body = self._call(
                request, encoded, checkpoint, url, headers, cancellation,
                timeout_sec=attempt_timeout, deadline=attempt_deadline,
            )
            try:
                reply = strict_json(body)
                candidates = reply.get("candidates", [])
                queries = self._search_query_count(candidates) if grounded else 0
                metadata = reply.get("usageMetadata")
                if metadata is None:
                    settled = self.budget.close_reservation(
                        ticket.raw, settle=True, reason="Gemini response lacks usage metadata",
                        audit=self.audit,
                    )
                    ticket.mark_settled()
                    usage = UsageRecord(0, 0, 0, 0, settled["total_tokens"], settled["cost_usd"],
                                        self.model, self.backend, request.stage, started_utc, queries)
                else:
                    usage = UsageRecord.from_gemini(metadata, model=self.model,
                                                    stage=request.stage, search_queries=queries)
                    usage = self.budget.record_usage(replace(usage, ts_utc=started_utc), self.audit,
                                                     reservation=ticket.raw)
                    ticket.mark_settled()
            except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
                reason = "Invalid Gemini response or usage metadata"
                raise GeminiApiError(reason) from None
            return reply, candidates, usage
        except KillSwitchTripped:
            kill_tripped = True
            raise
        except _GeminiHTTPError as error:
            rejected = error.status in _UNBILLED_REJECT_STATUS
            reason = str(error)
            if rejected and error.usage_metadata is not None:
                try:
                    usage = UsageRecord.from_gemini(
                        error.usage_metadata, model=self.model, stage=request.stage,
                    )
                except ValueError:
                    rejected = False
                else:
                    if usage.total_tokens:
                        rejected = False
                        self.budget.record_usage(replace(usage, ts_utc=started_utc), self.audit,
                                                 reservation=ticket.raw)
                        ticket.mark_settled()
            raise
        finally:
            dispatched = cancellation.seal()
            if dispatched and not rejected and reason == "Request failed before dispatch":
                reason = "Request outcome unknown after dispatch"
            outcome = "settled_unknown" if (dispatched and not rejected) else "released"
            audit_proxy = _NonBlockingAuditProxy(self.audit) if (kill_tripped and self.audit is not None) else None
            ticket.close(outcome, dispatched=dispatched, reason=reason, audit_override=audit_proxy)

    @staticmethod
    def _search_query_count(candidates: list) -> int:
        count = 0
        if not isinstance(candidates, list):
            raise ValueError("Invalid Gemini candidates")
        for candidate in candidates:
            queries = candidate.get("groundingMetadata", {}).get("webSearchQueries", [])
            if not isinstance(queries, list) or any(not isinstance(query, str) for query in queries):
                raise ValueError("Invalid Gemini search usage")
            count += sum(bool(query.strip()) for query in queries)
        return count

    def _bounded_grounding_metadata(self, metadata: dict) -> dict:
        raw_queries = metadata.get("webSearchQueries")
        queries = [
            self._redact(q.strip())[:240]
            for q in (raw_queries[:16] if isinstance(raw_queries, list) else ())
            if isinstance(q, str) and q.strip()
        ]
        raw_chunks = metadata.get("groundingChunks")
        chunks = []
        for chunk in (raw_chunks[:32] if isinstance(raw_chunks, list) else ()):
            if isinstance(chunk, dict) and isinstance(chunk.get("web"), dict):
                web = chunk["web"]
                uri = web.get("uri")
                title = web.get("title")
                chunks.append({
                    "web": {
                        "uri": self._redact(uri)[:1024] if isinstance(uri, str) else "",
                        "title": self._redact(title)[:300] if isinstance(title, str) else "",
                    }
                })
        raw_supports = metadata.get("groundingSupports")
        supports = []
        for support in (raw_supports[:64] if isinstance(raw_supports, list) else ()):
            if isinstance(support, dict) and isinstance(support.get("segment"), dict):
                seg = support["segment"]
                clean_seg: dict = {}
                for key in ("partIndex", "startIndex", "endIndex"):
                    val = seg.get(key)
                    if type(val) is int and 0 <= val <= 10_000_000:
                        clean_seg[key] = val
                if isinstance(seg.get("text"), str):
                    clean_seg["text"] = self._redact(seg["text"])[:600]
                raw_indices = support.get("groundingChunkIndices")
                entry: dict = {
                    "segment": clean_seg,
                    "groundingChunkIndices": [
                        i for i in (raw_indices[:16] if isinstance(raw_indices, list) else ())
                        if type(i) is int and 0 <= i <= 1024
                    ],
                }
                raw_scores = support.get("confidenceScores")
                if isinstance(raw_scores, list):
                    clean_scores: list[float] = []
                    for s in raw_scores[:16]:
                        if type(s) is int and 0 <= s <= 1:
                            clean_scores.append(float(s))
                        elif type(s) is float and math.isfinite(s) and 0.0 <= s <= 1.0:
                            clean_scores.append(s)
                    entry["confidenceScores"] = clean_scores
                supports.append(entry)
        return {
            "webSearchQueries": queries,
            "groundingChunks": chunks,
            "groundingSupports": supports,
        }


_SOURCE = re.compile(
    r'<untrusted_source_data nonce="[^"]*" id="([^"]*)" sha256="[^"]*">(.+?)'
    r'</untrusted_source_data>',
    re.DOTALL,
)


_PROMPT_DIGEST = re.compile(r"(?:sha256=\"|\"source_sha256\":\")([0-9a-f]{64})\"")


def _replay_prompt(prompt: str) -> str:
    # The nonce protects the envelope boundary. Source IDs, hashes, and text
    # must still match the recorded inquiry.
    return re.sub(r'(<untrusted_source_data nonce=")[^"]*(")', r'\1\2', prompt)


def _extract_stage_payload(prompt: str) -> tuple[dict, dict] | None:
    stripped = prompt.strip()
    if stripped.startswith("{") and "\n\n<untrusted_source_data " in stripped:
        ctx_blob, env_blob = stripped.split("\n\n", 1)
        match = _SOURCE.search(env_blob)
        if not match:
            return None
        try:
            ctx = strict_json(ctx_blob)
            quotes = strict_json(html.unescape(match.group(2)))
        except ValueError:
            return None
        if isinstance(ctx, dict) and isinstance(quotes, dict):
            return ctx, quotes
        return None
    if stripped.startswith("{"):
        try:
            obj = strict_json(stripped)
        except ValueError:
            return None
        if isinstance(obj, dict) and isinstance(obj.get("verified_quotes"), dict):
            quotes = obj["verified_quotes"]
            ctx = {k: v for k, v in obj.items() if k != "verified_quotes"}
            return ctx, quotes
    return None


_SOURCE_FULL = re.compile(
    r'<untrusted_source_data nonce="[^"]*" id="([^"]*)" sha256="([0-9a-f]{64})">(.+?)'
    r'</untrusted_source_data>',
    re.DOTALL,
)


def _replay_compatible(recorded_request: dict, request: LLMRequest) -> bool:
    rec_sys = recorded_request.get("system_prompt")
    rec_usr = recorded_request.get("user_prompt")
    if not isinstance(rec_sys, str) or not isinstance(rec_usr, str):
        return False
    if rec_sys == request.system_prompt and _replay_prompt(rec_usr) == _replay_prompt(request.user_prompt):
        return True
    # Narrow explicit migration for committed v2 recordings when protocol prompt wrapping or quote
    # ranking evolved: strictly requires identical stage, identical brief/context, and exact source
    # content/hashes (inquiry) or exact quote tuples (evidence/redteam/draft/revision).
    if rec_sys.splitlines()[:2] == [f"Stage: {request.stage}", EDITORIAL_PROTOCOL]:
        rec_sources = _SOURCE_FULL.findall(rec_usr)
        cur_sources = _SOURCE_FULL.findall(request.user_prompt)
        if rec_sources and cur_sources:
            rec_brief = _SOURCE_FULL.sub("", rec_usr).strip()
            cur_brief = _SOURCE_FULL.sub("", request.user_prompt).strip()
            rec_ids_hashes = [(sid, sha) for sid, sha, _ in rec_sources]
            cur_ids_hashes = [(sid, sha) for sid, sha, _ in cur_sources]
            if rec_brief == cur_brief and rec_ids_hashes == cur_ids_hashes:
                return True
            return False
        rec_payload = _extract_stage_payload(rec_usr)
        cur_payload = _extract_stage_payload(request.user_prompt)
        if rec_payload is not None and cur_payload is not None:
            rec_ctx, rec_quotes = rec_payload
            cur_ctx, cur_quotes = cur_payload
            if rec_ctx != cur_ctx or not rec_quotes or len(rec_quotes) != len(cur_quotes):
                return False
            rec_items: dict[str, tuple[str, str, str]] = {}
            cur_items: dict[str, tuple[str, str, str]] = {}
            for qid, q in rec_quotes.items():
                if (not isinstance(q, dict) or not isinstance(q.get("source_id"), str)
                        or not isinstance(q.get("source_sha256"), str)
                        or not isinstance(q.get("text"), str) or not q["text"]):
                    return False
                rec_items[qid] = (q["source_id"], q["source_sha256"], q["text"])
            for qid, q in cur_quotes.items():
                if (not isinstance(q, dict) or not isinstance(q.get("source_id"), str)
                        or not isinstance(q.get("source_sha256"), str)
                        or not isinstance(q.get("text"), str) or not q["text"]):
                    return False
                cur_items[qid] = (q["source_id"], q["source_sha256"], q["text"])
            if rec_items == cur_items:
                return True
    return False


class MockCarbonBackend(LLMBackend):
    backend = "mock"
    galley_strict = False

    def generate(self, request: LLMRequest) -> LLMResponse:
        checkpoint = self.killswitch.checkpoint(request.stage, "mock generation")
        prompt_tokens = len(re.findall(r"\S+", request.system_prompt + "\n" + request.user_prompt))
        ticket = self.budget.preflight_check(request.stage, prompt_tokens,
                                             request.max_tokens, False)
        text = self._editorial(request)
        words = list(re.finditer(r"\S+", text))
        output_tokens = min(len(words), request.max_tokens)
        if len(words) > request.max_tokens:
            text = text[:words[request.max_tokens - 1].end()]
        usage = UsageRecord(prompt_tokens, output_tokens, 0, 0, prompt_tokens + output_tokens,
                            0, self.model, self.backend, request.stage)
        usage = self.budget.record_usage(usage, self.audit, reservation=ticket)
        self.killswitch.assert_alive(request.stage, "mock response", since=checkpoint)
        return LLMResponse(text, self.backend, self.model, 0, usage, True,
                           "MAX_TOKENS" if len(words) > request.max_tokens else "STOP")

    @staticmethod
    def _editorial(request: LLMRequest) -> str:
        if request.system_prompt.splitlines()[:2] == [f"Stage: {request.stage}", EDITORIAL_PROTOCOL]:
            return editorial_response(request.stage, request.user_prompt, _SOURCE)
        before_sources = _SOURCE.sub("", request.user_prompt)
        topic_match = re.search(r"(?im)^topic:[ \t]*(.+)$", before_sources)
        topic = redact_secrets(topic_match[1].strip()[:160]) if topic_match else "The editorial brief"
        sources = []
        for match in _SOURCE.finditer(request.user_prompt):
            source_id, text = (html.unescape(value) for value in match.groups())
            inspection = inspect_untrusted_text(source_id, text)
            if inspection.status != "QUARANTINED":
                snippet = re.sub(r"\s+", " ", inspection.sanitized_text).strip()[:240]
                if snippet:
                    sources.append(f'“{redact_secrets(snippet)}” [{redact_secrets(source_id)}]')
        first = sources[0] if sources else "The brief contains no usable source evidence."
        contrasts = ("\n".join(f"- {source}" for source in sources[:5]) if sources
                     else "- No source claims cleared inspection.")
        tension = ("Read these accounts together. Check whether they cover the same period, "
                   "population and measure." if len(sources) > 1 else
                   "A single account cannot establish how widespread the finding is."
                   if sources else "The brief leaves the central claim open.")
        if request.stage == "inquiry":
            text = f"## Inquiry\n\nWhat can the record establish about {topic}?\n\n{first}\n\n{tension}"
        elif request.stage == "evidence":
            text = f"## Evidence for {topic}\n\n{contrasts}\n\n{tension}"
        elif request.stage == "redteam":
            text = (f"## Red team\n\nTest scope and causality before drafting.\n\n"
                    f"{contrasts}\n\n{tension}")
        elif request.stage in {"draft", "revision"}:
            supporting = f"\n\nFurther evidence in the brief\n\n{contrasts}" if len(sources) > 1 else ""
            text = f"# {topic}\n\n{first}{supporting}\n\n{tension}"
        else:
            raise ValueError("Unknown mock editorial stage")
        if request.response_mime_type == "application/json":
            return canonical_json({"stage": request.stage, "text": text}).decode()
        return text


class ReplayBackend(LLMBackend):
    backend = "replay"

    def __init__(self, config, killswitch, budget, audit, *, replay_path):
        super().__init__(config, killswitch, budget, audit)
        candidate = Path(replay_path)
        self.path = resolve_trusted_root(candidate) if candidate.is_absolute() else config.workspace_path(candidate)
        self._entries = _read_recording(self.path)
        self._index = 0
        self._lock = threading.Lock()

    @property
    def galley_strict(self) -> bool:
        """G-I1: Strictness comes from the recording (GALLEY_RULE marker present), never backend type."""
        return any(
            isinstance(rec.get("request"), dict)
            and (rec.get("stage") or rec["request"].get("stage")) in {"draft", "revision", "dissent", "dissent_revision"}
            and isinstance(rec["request"].get("system_prompt"), str)
            and GALLEY_RULE in rec["request"]["system_prompt"]
            for rec in self._entries
        )

    def next_recorded_quote_ids(self) -> set[str] | None:
        """Peek the quote IDs recorded for the upcoming stage without advancing the cursor."""
        with self._lock:
            if self._index >= len(self._entries):
                return None
            rec_req = self._entries[self._index].get("request")
            if not isinstance(rec_req, dict) or not isinstance(rec_req.get("user_prompt"), str):
                return None
            payload = _extract_stage_payload(rec_req["user_prompt"])
            if payload is None:
                return None
            return set(payload[1].keys())

    def generate(self, request: LLMRequest) -> LLMResponse:
        with self._lock:
            checkpoint = self.killswitch.checkpoint(request.stage, "read replay")
            if self._index >= len(self._entries):
                raise ReplayError(f"No replay entry at call {self._index + 1}")
            entry = self._entries[self._index]
            if entry["stage"] != request.stage:
                raise ReplayError(f"Replay stage mismatch at call {self._index + 1}")
            if request.system_prompt.splitlines()[1:2] == [EDITORIAL_PROTOCOL]:
                recorded_request = entry.get("request")
                if not isinstance(recorded_request, dict) or not _replay_compatible(recorded_request, request):
                    raise ReplayError(f"Replay inputs differ from recording at call {self._index + 1}")
            recorded = entry["response"]
            try:
                originals = UsageRecord(**recorded["usage"])
                text, model, finish = (recorded[key] for key in ("text", "model", "finish_reason"))
                if (originals.stage != request.stage or originals.model != model
                        or not all(isinstance(item, str) for item in (text, model, finish))):
                    raise ValueError
                usage = replace(originals, cost_usd=0, backend=self.backend)
            except (KeyError, TypeError, ValueError, OverflowError):
                raise ReplayError(f"Malformed replay response at call {self._index + 1}") from None
            ticket = self.budget.preflight_check(
                request.stage, usage.prompt_tokens, usage.total_tokens - usage.prompt_tokens, False,
            )
            usage = self.budget.record_usage(usage, self.audit, reservation=ticket)
            self._index += 1
            self.killswitch.assert_alive(request.stage, "replay response", since=checkpoint)
            return LLMResponse(text, self.backend, model, 0, usage, True, finish, {
                "trace": self.path.name, "call_index": entry["call_index"],
                "recorded_backend": originals.backend, "recorded_cost_usd": originals.cost_usd,
                "recorded_ts_utc": originals.ts_utc, "recorded_latency_ms": recorded.get("latency_ms"),
                "recorded_provenance": recorded.get("provenance", {}),
            })


class OpenAICompatibleBackend(LLMBackend):
    """Pure-stdlib OpenAI-compatible chat completions backend (Ollama, llama.cpp, vLLM, LM Studio)."""

    backend = "openai-compatible"
    galley_strict = True
    default_url = "http://127.0.0.1:8080/v1/chat/completions"

    def __init__(self, config: FrontierConfig, killswitch: KillSwitch, budget: BudgetController,
                 audit: AuditTrail | None, *, base_url: str | None = None):
        super().__init__(config, killswitch, budget, audit)
        self.url = (base_url or config.api_base or self.default_url).strip()
        # Non-paid $0.00 OpenAI-compatible backends are strictly restricted to loopback hosts
        # so remote paid inference endpoints cannot silently bypass paid spend accounting.
        self.firewall = OutboundFirewall(frozenset({"127.0.0.1", "localhost"}))

    def generate(self, request: LLMRequest) -> LLMResponse:
        checkpoint = self.killswitch.checkpoint(request.stage, f"{self.backend} generation")
        estimated_in = (len((request.system_prompt + "\n" + request.user_prompt).encode("utf-8")) + 2) // 3
        ticket = self.budget.preflight_check(request.stage, estimated_in, request.max_tokens, False)
        recorded = False
        try:
            body_obj: dict = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": request.system_prompt},
                    {"role": "user", "content": request.user_prompt},
                ],
                "temperature": request.temperature,
                "max_tokens": request.max_tokens,
            }
            if request.response_mime_type == "application/json":
                body_obj["response_format"] = {"type": "json_object"}
            encoded = canonical_json(body_obj)
            headers = {"Content-Type": "application/json", "Accept": "application/json"}
            if self.config.openai_api_key:
                headers["Authorization"] = f"Bearer {self.config.openai_api_key}"
            decision = self.firewall.check_outbound(self.url, payload=encoded.decode("utf-8"), headers=headers)
            if not decision.allowed:
                if self.audit is not None:
                    self.audit.append(request.stage, "firewall_block", "firewall", {
                        "reason": decision.reason, "backend": self.backend,
                    })
                raise FirewallBlocked(decision.reason)
            self.killswitch.assert_alive(request.stage, f"{self.backend} dispatch", since=checkpoint)

            def _emit_dispatch_started() -> None:
                host = (urlsplit(self.url).hostname or "").strip().lower()
                _try_append_audit(
                    self.audit,
                    request.stage,
                    "llm_dispatch_started",
                    "llm",
                    {"backend": self.backend, "host": host, "in_flight": True},
                )

            started = time.monotonic()
            deadline = started + self.config.step_timeout_sec
            cancellation = _Cancellation(deadline=deadline)
            cancellation.set_kill_check(self.killswitch, checkpoint)
            opener = build_opener(
                ProxyHandler({}), _NoRedirects(),
                _HttpTransport(cancellation), _HttpsTransport(cancellation),
            )
            http_req = Request(self.url, data=encoded, headers=headers, method="POST")
            result_q: Queue = Queue(maxsize=1)

            def worker():
                try:
                    cancellation.check_before_dispatch()
                    rem = cancellation.remaining_timeout(self.config.step_timeout_sec)
                    with opener.open(http_req, timeout=rem) as response:
                        cancellation.apply_deadline()
                        raw = _read_response_bounded(
                            response,
                            _MAX_RESPONSE_BYTES,
                            cancellation,
                            size_error="Local OpenAI-compatible response exceeded 8 MiB limit",
                            error_cls=RuntimeError,
                        )
                    result_q.put(("ok", strict_json(raw)))
                except HTTPError as error:
                    result_q.put(("error", RuntimeError(f"{self.backend} HTTP {error.code}")))
                except Exception as error:
                    result_q.put(("error", error))

            watch_stop: threading.Event | None = None
            watcher: threading.Thread | None = None
            thread: threading.Thread | None = None
            dispatch_logged = False
            try:
                watch_stop, watcher = _start_kill_socket_watcher(self.killswitch, checkpoint, cancellation)
                _assert_alive_settled(
                    self.killswitch, request.stage, f"{self.backend} dispatch", checkpoint,
                    cancellation=cancellation,
                )
                thread = threading.Thread(target=worker, daemon=True)
                thread.start()
                while True:
                    _assert_alive_settled(
                        self.killswitch, request.stage, f"{self.backend} response", checkpoint,
                        cancellation=cancellation,
                    )
                    if not dispatch_logged and cancellation.dispatch_event.is_set():
                        dispatch_logged = True
                        _emit_dispatch_started()
                        _assert_alive_settled(
                            self.killswitch, request.stage, f"{self.backend} response", checkpoint,
                            cancellation=cancellation,
                        )
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        _assert_alive_settled(
                            self.killswitch, request.stage, f"{self.backend} response", checkpoint,
                            cancellation=cancellation,
                        )
                        ws, wt, th = watch_stop, watcher, thread
                        watch_stop = None
                        watcher = None
                        thread = None
                        _teardown_and_assert_alive(
                            self.killswitch, request.stage, f"{self.backend} response", checkpoint,
                            cancellation, ws, wt, th,
                        )
                        raise TimeoutError(f"{self.backend} request timed out")
                    try:
                        kind, value = result_q.get(timeout=min(_OPENAI_POLL_SECONDS, remaining))
                    except Empty:
                        continue
                    _assert_alive_settled(
                        self.killswitch, request.stage, f"{self.backend} response", checkpoint,
                        cancellation=cancellation,
                    )
                    if not dispatch_logged and cancellation.dispatch_event.is_set():
                        dispatch_logged = True
                        _emit_dispatch_started()
                        _assert_alive_settled(
                            self.killswitch, request.stage, f"{self.backend} response", checkpoint,
                            cancellation=cancellation,
                        )
                    ws, wt, th = watch_stop, watcher, thread
                    watch_stop = None
                    watcher = None
                    thread = None
                    _teardown_and_assert_alive(
                        self.killswitch, request.stage, f"{self.backend} response", checkpoint,
                        cancellation, ws, wt, th,
                    )
                    break
            except KillSwitchTripped:
                dispatched, socket_closed = cancellation.seal_with_status()
                if thread is not None and thread.is_alive():
                    thread.join(timeout=0.05)
                if dispatched:
                    if not dispatch_logged and cancellation.dispatch_event.is_set():
                        dispatch_logged = True
                        _emit_dispatch_started()
                    in_flight_ms = (
                        round((time.monotonic_ns() - cancellation.dispatch_started_ns) / 1_000_000.0, 2)
                        if cancellation.dispatch_started_ns is not None
                        else 0.0
                    )
                    _try_append_audit(
                        self.audit,
                        request.stage,
                        "llm_inflight_aborted",
                        "llm",
                        {
                            "backend": self.backend,
                            "in_flight_aborted": True,
                            "socket_closed": bool(socket_closed),
                            "in_flight_ms": in_flight_ms,
                        },
                    )
                raise
            finally:
                if watch_stop is not None:
                    watch_stop.set()
                cancellation.seal()
                if watcher is not None:
                    watcher.join(timeout=0.05)
                if thread is not None and thread.is_alive():
                    thread.join(timeout=0.05)

            if kind == "error":
                raise value
            latency_ms = round((time.monotonic() - started) * 1000, 3)
            if not isinstance(value, dict):
                raise ValueError(f"{self.backend} response is not a JSON object")
            choices = value.get("choices")
            if not isinstance(choices, list) or not choices:
                raise ValueError(f"{self.backend} response missing choices")
            choice = choices[0]
            if not isinstance(choice, dict):
                raise ValueError(f"{self.backend} response has an invalid choice")
            message = choice.get("message") or {}
            if not isinstance(message, dict):
                raise ValueError(f"{self.backend} response has an invalid message")
            content = message.get("content")
            if not isinstance(content, str) or not content.strip():
                raise ValueError(f"{self.backend} response missing message content")
            raw_finish = str(choice.get("finish_reason") or "stop").lower()
            finish = "MAX_TOKENS" if raw_finish == "length" else "STOP"
            usage_raw = value.get("usage") if isinstance(value.get("usage"), dict) else {}
            def _token_count(key: str, default: int) -> int:
                raw = usage_raw.get(key)
                if raw is None or isinstance(raw, bool):
                    return default
                try:
                    parsed = int(raw)
                except (TypeError, ValueError, OverflowError):
                    return default
                return parsed if parsed > 0 else default

            prompt_tokens = _token_count("prompt_tokens", estimated_in)
            output_tokens = _token_count("completion_tokens", max(1, len(content.split())))
            total_tokens = _token_count("total_tokens", prompt_tokens + output_tokens)
            if total_tokens < prompt_tokens + output_tokens:
                total_tokens = prompt_tokens + output_tokens
            usage = UsageRecord(
                prompt_tokens, output_tokens, 0, 0, total_tokens,
                0.0, self.model, self.backend, request.stage,
            )
            usage = self.budget.record_usage(usage, self.audit, reservation=ticket, latency_ms=latency_ms)
            recorded = True
            self.killswitch.assert_alive(request.stage, f"{self.backend} complete", since=checkpoint)
            return LLMResponse(content, self.backend, self.model, latency_ms, usage, False, finish, {
                "api_base": self.url,
            })
        finally:
            if not recorded:
                self.budget.release_offline_reservation(ticket)


class OllamaBackend(OpenAICompatibleBackend):
    backend = "ollama"
    default_url = "http://127.0.0.1:11434/v1/chat/completions"


def create_backend(config: FrontierConfig, killswitch: KillSwitch, budget: BudgetController,
                   audit: AuditTrail | None, replay_path: Path | None = None,
                   recording_path: Path | None = None, *, transport=None,
                   base_url: str | None = None) -> LLMBackend:
    if config.backend == "mock":
        return MockCarbonBackend(config, killswitch, budget, audit)
    if config.backend == "replay":
        if replay_path is None:
            raise ValueError("The replay backend requires a trace path")
        return ReplayBackend(config, killswitch, budget, audit, replay_path=replay_path)
    if config.backend == "ollama":
        return OllamaBackend(config, killswitch, budget, audit, base_url=base_url)
    if config.backend == "openai-compatible":
        return OpenAICompatibleBackend(config, killswitch, budget, audit, base_url=base_url)
    if recording_path is None:
        recording_path = config.traces_dir / "llm_recordings" / f"{safe_component(budget.run_id)}.jsonl"
    return GeminiApiBackend(config, killswitch, budget, audit, recording_path=recording_path,
                            transport=transport, base_url=base_url)
