"""Persistent, fail-closed emergency stop and run quarantine."""

import hashlib
import os
import signal
import stat
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple
from uuid import uuid4

from frontier._files import (
    assert_path_within,
    atomic_write,
    canonical_json,
    directory_fd,
    file_lock,
    resolve_trusted_root,
    safe_component,
)
from frontier.safety.audit import GENESIS, AuditTrail, redact_secrets, utc_now


class KillSwitchTripped(RuntimeError):
    def __init__(self, reason: str, trigger: str, ts_utc: str, stage: str, action: str,
                 receipt_path: Path | None = None):
        self.reason = reason
        self.trigger = trigger
        self.ts_utc = ts_utc
        self.stage = stage
        self.action = action
        self.receipt_path = receipt_path
        super().__init__(f"Kill switch tripped during {stage} ({action}): {reason}")


class _Trip(NamedTuple):
    reason: str
    trigger: str
    ts_utc: str


class KillSwitch:
    def __init__(self, state_dir: Path, repo_root: Path | None = None, *, shared_tripwires=(),
                 signal_target: "KillSwitch | None" = None):
        """`shared_tripwires` are operator stops. Every poll reads them. trip() and clear() do not touch them.
        When `signal_target` is set, OS signals trip that operator switch so the stop survives case cleanup.
        """
        self.state_dir = resolve_trusted_root(Path(state_dir))
        self.tripwire = self.state_dir / "KILL_SWITCH"
        paths = [self.tripwire]
        if repo_root is not None:
            root_wire = resolve_trusted_root(Path(repo_root)) / "KILL_SWITCH"
            if root_wire != self.tripwire:
                paths.append(root_wire)
        self._paths = tuple(paths)
        readonly = []
        for raw in shared_tripwires:
            path = Path(raw)
            if not path.is_absolute():
                path = self.state_dir / path
            if ".." in path.parts:
                raise ValueError("Parent traversal in shared tripwire")
            if path not in self._paths and path not in readonly:
                readonly.append(path)
        self._shared_tripwires = tuple(readonly)
        self._observed = self._paths + self._shared_tripwires
        self._signal_target = signal_target
        self._operator_audit = AuditTrail(self.state_dir / "operator_audit.jsonl", "operator")
        self._lock = threading.RLock()
        self._event = threading.Event()
        self._last: _Trip | None = None
        self._generation = 0

    def _audit_operator(self, event: str, data: dict) -> None:
        try:
            self._operator_audit.append("operator", event, "kill_switch", data)
        except (OSError, RuntimeError, ValueError):
            pass

    def trip(self, reason: str, trigger: str = "programmatic") -> None:
        reason = redact_secrets(reason.strip() or "Operator requested stop")
        trigger = redact_secrets(trigger.strip() or "programmatic")
        with self._lock:
            self._remember(_Trip(reason, trigger, utc_now()))
        payload = f"{trigger}: {reason}\n".encode("utf-8")[:512]
        try:
            atomic_write(self.tripwire, payload, exclusive=True)
        except FileExistsError:
            # Any existing inode is already an externally visible trip.
            pass
        except (OSError, ValueError):
            raise RuntimeError("Run stopped, but the kill tripwire could not be persisted") from None
        self._audit_operator("kill_tripped", {"trigger": trigger, "reason": reason})

    def clear(self, *, actor: str = "operator") -> None:
        """Archive tripwires into state_dir/tripwire_archive/ on explicit operator reset."""
        archive_dir = self.state_dir / "tripwire_archive"
        archived: list[str] = []
        with self._lock:
            for index, path in enumerate(self._paths):
                try:
                    with directory_fd(path.parent) as parent:
                        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                        if stat.S_ISDIR(info.st_mode):
                            raise ValueError("Move the directory tripwire before clearing the stop")
                        archive_name = f"KILL_SWITCH.{index}.{uuid4().hex}_old"
                        with directory_fd(archive_dir, create=True) as dst:
                            try:
                                os.rename(path.name, archive_name, src_dir_fd=parent, dst_dir_fd=dst)
                            except OSError:
                                # Cross-device or restricted rename fallback: read if regular, archive, unlink.
                                raw = b"symlink or non-regular tripwire archived\n"
                                if stat.S_ISREG(info.st_mode):
                                    fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                                    try:
                                        raw = os.read(fd, 4096)
                                    finally:
                                        os.close(fd)
                                atomic_write(archive_dir / archive_name, raw, exclusive=True)
                                os.unlink(path.name, dir_fd=parent)
                            os.fsync(dst)
                        os.fsync(parent)
                        archived.append(archive_name)
                except FileNotFoundError:
                    continue
            self._event.clear()
        self._audit_operator("kill_cleared", {"actor": actor, "archived": archived})

    def _remember(self, trip: _Trip) -> None:
        if not self._event.is_set():
            self._generation += 1
            self._last = trip
            self._event.set()

    @staticmethod
    def _read_tripwire(path: Path) -> str | None:
        bad = "unreadable or symlink tripwire"
        try:
            with directory_fd(path.parent) as parent:
                info = os.lstat(path.name, dir_fd=parent)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    return bad
                fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=parent)
                try:
                    observed = os.fstat(fd)
                    if (not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1
                            or (info.st_dev, info.st_ino) != (observed.st_dev, observed.st_ino)):
                        return bad
                    raw = os.read(fd, 512)
                finally:
                    os.close(fd)
                return redact_secrets(raw.decode("utf-8", "replace").strip()
                                      or "Filesystem tripwire exists")
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return bad

    def _poll(self) -> None:
        if self._event.is_set():
            return
        trip = self._persisted_trip()
        if trip is not None:
            self._remember(trip)

    def _persisted_trip(self) -> _Trip | None:
        for path in self._observed:
            reason = self._read_tripwire(path)
            if reason is not None:
                trigger, sep, message = reason.partition(": ")
                if not sep or trigger not in {"http", "cli", "programmatic", "SIGUSR1", "SIGINT", "SIGTERM"}:
                    trigger, message = "filesystem", reason
                return _Trip(message, trigger, utc_now())
        return None

    def tripwire_status(self) -> tuple[bool, str]:
        """Read current operator state without latching it as an active run would."""
        trip = self._persisted_trip()
        return (True, trip.reason) if trip is not None else (False, "")

    def is_tripped(self) -> bool:
        with self._lock:
            self._poll()
            return self._event.is_set()

    @property
    def reason(self) -> str:
        with self._lock:
            self._poll()
            return self._last.reason if self._event.is_set() and self._last else ""

    def checkpoint(self, stage: str, action: str) -> int:
        with self._lock:
            self.assert_alive(stage, action)
            return self._generation

    def assert_alive(self, stage: str, action: str, *, since: int | None = None) -> None:
        with self._lock:
            self._poll()
            if self._last and (self._event.is_set()
                               or (since is not None and since != self._generation)):
                raise KillSwitchTripped(*self._last, stage, action)

    @contextmanager
    def install_signal_handlers(self):
        if threading.current_thread() is not threading.main_thread():
            # Python only permits installing handlers on the main thread.
            yield self
            return
        previous = {}

        def handler(signum, _frame):
            name = signal.Signals(signum).name
            reason = f"Received {name}"
            if self._signal_target is not None and self._signal_target is not self:
                try:
                    self._signal_target.trip(reason, name)
                except RuntimeError:
                    # trip() already latched the target's process stop before attempting disk I/O.
                    pass
                with self._lock:
                    self._remember(_Trip(reason, name, utc_now()))
                return
            try:
                self.trip(reason, name)
            except RuntimeError:
                # trip() already latched the process stop before attempting disk I/O.
                pass

        try:
            for name in ("SIGUSR1", "SIGINT", "SIGTERM"):
                signum = getattr(signal, name, None)
                if signum is not None:
                    previous[signum] = signal.signal(signum, handler)
            yield self
        finally:
            for signum, original in previous.items():
                signal.signal(signum, original)


def quarantine_partial(run: Path) -> list[str]:
    quarantine = run / "QUARANTINED_PARTIAL"
    with directory_fd(run, create=True) as original, directory_fd(quarantine, create=True) as target:
        existing = set(os.listdir(target))
        for name in sorted(os.listdir(original)):
            if name in {quarantine.name, "KILLED_RECEIPT.json"}:
                continue
            moved_name = f"{uuid4().hex}_{name}" if name in existing else name
            os.rename(name, moved_name, src_dir_fd=original, dst_dir_fd=target)
            existing.add(moved_name)
        os.fsync(original)
        os.fsync(target)
    return sorted(existing)


def quarantine_run(run_id, output_dir, audit, monitor, stage, action, reason, trigger) -> Path:
    """Move partial artifacts out of the run directory and seal a kill receipt."""
    run_id = safe_component(run_id)
    run = assert_path_within(Path(run_id), Path(output_dir))
    receipt = run / "KILLED_RECEIPT.json"
    with file_lock(run.parent / f".{run_id}.quarantine.lock"):
        quarantined_files = quarantine_partial(run)
        data = redact_secrets({
            "run_id": run_id, "status": "KILLED", "trigger": trigger, "reason": reason,
            "halted_stage": stage, "halted_action": action, "ts_utc": utc_now(),
            "quarantined_files": quarantined_files,
            **({"audit_path": str(audit.path)} if audit is not None else {}),
        })
        head = GENESIS
        if audit is not None:
            try:
                head = audit.append(stage, "kill_switch_tripped", "kill_switch", data)["entry_hash"]
            except (OSError, RuntimeError, ValueError):
                try:
                    head = audit.read_verified()[0].head_hash
                except (OSError, RuntimeError, ValueError):
                    pass
        data["audit_head_hash"] = head
        data["receipt_sha256"] = hashlib.sha256(canonical_json(data)).hexdigest()
        atomic_write(receipt, canonical_json(data) + b"\n")
    if monitor is not None:
        monitor.update(status="KILLED", stage=stage, kill_switch_tripped=True,
                       kill_reason=reason, audit_head_hash=head)
    return receipt


DEADMAN_TRIGGERS = frozenset({
    "operator_kill", "canary_trip", "step_timeout", "sigkill_recovery",
    "cli", "file", "http", "SIGINT", "SIGTERM", "SIGUSR1",
})


def seal_deadman_press(
    run_id: str,
    output_dir: Path,
    audit,
    monitor,
    *,
    stage: str,
    action: str,
    reason: str,
    trigger: str = "operator_kill",
) -> Path:
    """Unified fail-closed Deadman Press seal path for kill, canary, timeout, and SIGKILL recovery."""
    if trigger not in DEADMAN_TRIGGERS:
        raise ValueError(f"Unsupported Deadman Press trigger: {trigger!r}")
    return quarantine_run(run_id, output_dir, audit, monitor, stage, action, reason, trigger)


def recover_orphaned_run(
    run_id: str,
    output_dir: Path,
    audit,
    monitor,
    *,
    state_dir: Path | None = None,
    reason: str = "SIGKILL crash recovery",
) -> Path:
    """Seal an orphaned run directory after SIGKILL into QUARANTINED_PARTIAL + KILLED_RECEIPT.json.

    Acquires non-blocking .run.lock so active runs cannot be touched, refuses missing directories,
    and refuses completed (receipt.json) or already-sealed (KILLED_RECEIPT.json) runs.
    """
    safe_id = safe_component(run_id)
    resolved_state = state_dir if state_dir is not None else getattr(monitor, "state_dir", None)
    if resolved_state is None:
        raise ValueError("recover_orphaned_run requires state_dir or a monitor bound to state_dir")
    resolved_state = resolve_trusted_root(Path(resolved_state))
    resolved_state.mkdir(parents=True, exist_ok=True)
    run = assert_path_within(Path(safe_id), Path(output_dir))
    with file_lock(resolved_state / ".run.lock", blocking=False):
        if not run.is_dir():
            raise FileNotFoundError(f"Run directory does not exist: {safe_id}")
        with file_lock(run.parent / f".{safe_id}.quarantine.lock"):
            if (run / "receipt.json").exists():
                raise RuntimeError("Cannot recover a completed run that already has receipt.json")
            if (run / "KILLED_RECEIPT.json").exists():
                raise RuntimeError("Run is already sealed with KILLED_RECEIPT.json")
            quarantined_files = quarantine_partial(run)
            data = redact_secrets({
                "run_id": safe_id, "status": "KILLED", "trigger": "sigkill_recovery", "reason": reason,
                "halted_stage": "recovery", "halted_action": "sigkill_recovery", "ts_utc": utc_now(),
                "quarantined_files": quarantined_files,
                **({"audit_path": str(audit.path)} if audit is not None else {}),
            })
            head = GENESIS
            if audit is not None:
                try:
                    head = audit.append("recovery", "kill_switch_tripped", "kill_switch", data)["entry_hash"]
                except (OSError, RuntimeError, ValueError):
                    try:
                        head = audit.read_verified()[0].head_hash
                    except (OSError, RuntimeError, ValueError):
                        pass
            data["audit_head_hash"] = head
            data["receipt_sha256"] = hashlib.sha256(canonical_json(data)).hexdigest()
            receipt = run / "KILLED_RECEIPT.json"
            atomic_write(receipt, canonical_json(data) + b"\n")
        if monitor is not None:
            monitor.update(status="KILLED", stage="recovery", kill_switch_tripped=True,
                           kill_reason=reason, audit_head_hash=head)
        return receipt
