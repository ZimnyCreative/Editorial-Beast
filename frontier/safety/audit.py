"""Append-only, checkpointed audit records and shared secret redaction."""

import hashlib
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from frontier._files import (
    append_bytes,
    atomic_write,
    canonical_json,
    file_lock,
    read_file,
    resolve_trusted_root,
    strict_json,
)

GENESIS = "GENESIS"
REDACTED = "[REDACTED]"
_SECRET_KEYS = {
    "apikey", "geminiapikey", "googleapikey", "xapikey", "xgoogapikey", "token",
    "accesstoken", "refreshtoken", "authtoken", "bearertoken", "idtoken", "secret",
    "clientsecret", "password", "passwd", "authorization", "proxyauthorization",
    "privatekey", "cookie", "setcookie",
}
_SECRET_VALUE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]+"
    r"|\b(?:AIza[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{8,}|tvly-[A-Za-z0-9_-]{8,}|"
    r"gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|"
    r"xox[baprs]-[A-Za-z0-9-]{8,}|(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,})",
    re.IGNORECASE,
)
_SECRET_ASSIGNMENT = re.compile(
    r"""(?<![\w-])(?:api[_ -]?key|gemini_api_key|x-goog-api-key|"""
    r"""(?:access[_ -]?)?token|(?:client[_ -]?)?secret|password|"""
    r"""authorization|cookie)["']?[ \t]*[:=][ \t]*"""
    r"""(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;]+))""",
    re.IGNORECASE,
)
_CREDENTIAL = re.compile(r"[A-Za-z0-9._~+/=-]{12,}\Z")
_CANARY_VALUE = re.compile(
    r"\b(?:AGW-CANARY-[A-Za-z0-9_-]+|CANARY[_-][A-Za-z0-9_-]{4,}|"
    r"canary_token[ \t]*[:=][ \t]*\S+)", re.IGNORECASE,
)


def _credential_assignment(match) -> bool:
    value = next(group for group in match.groups() if group is not None)
    return bool(_CREDENTIAL.fullmatch(value) or _SECRET_VALUE.search(value))


def has_canary_text(value: str) -> bool:
    return bool(_CANARY_VALUE.search(value))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def is_sensitive_key(key: str) -> bool:
    return re.sub(r"[^a-z0-9]", "", key.casefold()) in _SECRET_KEYS


def has_secret_text(value: str) -> bool:
    return bool(_SECRET_VALUE.search(value) or any(
        _credential_assignment(match) for match in _SECRET_ASSIGNMENT.finditer(value)
    ))


def redact_secrets(obj, *, extra_secrets: tuple[str, ...] = ()):
    """Redact nested keys, recognized secret formats, and caller-known values."""
    if isinstance(obj, dict):
        return {
            redact_secrets(key, extra_secrets=extra_secrets):
            REDACTED if isinstance(key, str) and is_sensitive_key(key)
            else redact_secrets(value, extra_secrets=extra_secrets)
            for key, value in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [redact_secrets(value, extra_secrets=extra_secrets) for value in obj]
    if isinstance(obj, str):
        for secret in extra_secrets:
            if secret:
                obj = obj.replace(secret, REDACTED)
        obj = _CANARY_VALUE.sub(REDACTED, obj)
        obj = _SECRET_ASSIGNMENT.sub(
            lambda match: REDACTED if _credential_assignment(match) else match[0], obj,
        )
        return _SECRET_VALUE.sub(REDACTED, obj)
    return obj


class AuditVerificationResult(NamedTuple):
    ok: bool
    entries: int
    head_hash: str
    errors: list[str]


_FIELDS = {"seq", "ts_utc", "run_id", "stage", "event", "actor", "data",
           "prev_hash", "entry_hash"}


def _checkpoint(path: Path) -> Path:
    return path.with_name(path.name + ".head")


def _lock_path(path: Path) -> Path:
    return path.with_name(path.name + ".lock")


def _scan(path: Path) -> tuple[AuditVerificationResult, list[dict]]:
    head = GENESIS
    records: list[dict] = []
    run_id = None
    try:
        try:
            with read_file(path) as file:
                for seq, raw in enumerate(file, 1):
                    try:
                        if not raw.endswith(b"\n"):
                            raise ValueError("unterminated record")
                        row = strict_json(raw)
                        if (not isinstance(row, dict) or row.keys() != _FIELDS
                                or not isinstance(row["data"], dict)
                                or any(not isinstance(row[key], str)
                                       for key in _FIELDS - {"seq", "data"})):
                            raise ValueError("invalid record shape")
                        if type(row["seq"]) is not int or row["seq"] != seq:
                            raise ValueError("sequence discontinuity")
                        run_id = row["run_id"] if run_id is None else run_id
                        if row["run_id"] != run_id or row["prev_hash"] != head:
                            raise ValueError("run or previous hash mismatch")
                        unsigned = {key: value for key, value in row.items() if key != "entry_hash"}
                        digest = hashlib.sha256(canonical_json(unsigned)).hexdigest()
                        if digest != row["entry_hash"]:
                            raise ValueError("entry hash mismatch")
                        head = digest
                        records.append(row)
                    except (ValueError, TypeError, RecursionError):
                        return AuditVerificationResult(
                            False, len(records), head, [f"Invalid audit entry {seq}"],
                        ), records
            log_exists = True
        except FileNotFoundError:
            log_exists = False
        try:
            with read_file(_checkpoint(path)) as file:
                marker = strict_json(file.read(4096))
        except FileNotFoundError:
            if not log_exists:
                return AuditVerificationResult(True, 0, GENESIS, []), []
            raise ValueError("missing audit checkpoint") from None
        if marker != {"entries": len(records), "head_hash": head}:
            # Safe 1-line .head lag crash recovery on SIGKILL between append_bytes and _write_head:
            # only valid if log has exactly 1 more cryptographically chained record whose prev_hash
            # matches the checkpoint head_hash. Truncation or multi-line drift always fails.
            if (isinstance(marker, dict) and marker.keys() == {"entries", "head_hash"}
                    and type(marker["entries"]) is int
                    and len(records) == marker["entries"] + 1
                    and records[-1]["prev_hash"] == marker["head_hash"]):
                return AuditVerificationResult(True, len(records), head, []), records
            raise ValueError("audit checkpoint mismatch")
        if not log_exists and marker["entries"]:
            raise ValueError("missing audit log")
        return AuditVerificationResult(True, len(records), head, []), records
    except (OSError, ValueError, TypeError, RecursionError):
        return AuditVerificationResult(
            False, len(records), head, ["Audit log or checkpoint is unreadable or inconsistent"],
        ), records


def _stat_sig(path: Path):
    try:
        info = os.lstat(path)
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    except OSError:
        return None


def verify_audit_log(path: Path) -> AuditVerificationResult:
    path = resolve_trusted_root(Path(path).parent) / Path(path).name
    try:
        with file_lock(_lock_path(path)):
            return _scan(path)[0]
    except (OSError, ValueError):
        return AuditVerificationResult(False, 0, GENESIS, ["Audit lock is unavailable"])


class AuditTrail:
    def __init__(self, path: Path, run_id: str):
        raw = Path(path)
        self.path = resolve_trusted_root(raw.parent) / raw.name
        self.run_id = redact_secrets(run_id)
        self._lock = threading.Lock()
        self._cache_sig = None
        self._cache_records: list[dict] | None = None
        self._cache_head = GENESIS
        self._cache_entries = 0

    def _current_sig(self):
        return (_stat_sig(self.path), _stat_sig(_checkpoint(self.path)))

    def _invalidate(self):
        self._cache_sig = None
        self._cache_records = None

    def _load_locked(self, *, use_cache: bool = False) -> tuple[AuditVerificationResult, list[dict]]:
        if use_cache and self._cache_records is not None and self._cache_sig is not None:
            sig = self._current_sig()
            if sig == self._cache_sig and sig[0] is not None and sig[1] is not None:
                return (
                    AuditVerificationResult(True, self._cache_entries, self._cache_head, []),
                    list(self._cache_records),
                )
        verification, records = _scan(self.path)
        if verification.ok:
            self._cache_sig = self._current_sig()
            self._cache_records = list(records)
            self._cache_head = verification.head_hash
            self._cache_entries = verification.entries
        else:
            self._invalidate()
        return verification, records

    @property
    def head_hash(self) -> str:
        return self.read_verified()[0].head_hash

    def read_verified(self, *, lock=True, use_cache: bool = False) -> tuple[AuditVerificationResult, list[dict]]:
        if not lock:
            return _scan(self.path)
        with self._lock, file_lock(_lock_path(self.path)):
            return self._load_locked(use_cache=use_cache)

    def append(self, stage: str, event: str, actor: str = "frontier",
               data: dict | None = None) -> dict:
        with self._lock, file_lock(_lock_path(self.path)):
            verification, records = self._load_locked(use_cache=True)
            if not verification.ok or (records and records[0]["run_id"] != self.run_id):
                self._invalidate()
                raise RuntimeError("Audit trail is corrupt or belongs to another run")
            # Repair any prior 1-line .head lag BEFORE appending a new row so a second
            # consecutive .head write failure can never create an unrecoverable 2-line lag.
            if records:
                cp = _checkpoint(self.path)
                needs_repair = not cp.exists()
                if not needs_repair:
                    try:
                        with read_file(cp) as handle:
                            meta = strict_json(handle.read(4096))
                        needs_repair = (
                            not isinstance(meta, dict)
                            or meta.get("entries") != verification.entries
                            or meta.get("head_hash") != verification.head_hash
                        )
                    except (OSError, ValueError):
                        needs_repair = True
                if needs_repair:
                    self._write_head(verification.entries, verification.head_hash)
            row = redact_secrets({
                "seq": verification.entries + 1, "ts_utc": utc_now(), "run_id": self.run_id,
                "stage": stage, "event": event, "actor": actor,
                "data": data if data is not None else {}, "prev_hash": verification.head_hash,
            })
            if not isinstance(row["data"], dict):
                raise TypeError("Audit data must be a dictionary")
            row["entry_hash"] = hashlib.sha256(canonical_json(row)).hexdigest()
            try:
                if not records:
                    self._write_head(0, GENESIS)
                append_bytes(self.path, canonical_json(row) + b"\n")
                self._write_head(row["seq"], row["entry_hash"])
            except Exception:
                self._invalidate()
                raise
            records.append(row)
            self._cache_records = records
            self._cache_entries = row["seq"]
            self._cache_head = row["entry_hash"]
            self._cache_sig = self._current_sig()
            return row

    def _write_head(self, entries: int, head: str) -> None:
        atomic_write(_checkpoint(self.path), canonical_json({"entries": entries, "head_hash": head}))
