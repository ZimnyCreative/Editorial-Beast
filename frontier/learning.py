"""Closed-loop cross-run editorial self-learning ledger ($0.00 stdlib, SHA-256 hash-chained).

Persists verified defect classes caught by ``frontier redline``, ``frontier diff``,
``frontier dissent``, or ``frontier watchdog`` into a tamper-evident JSONL chain
(default ``state/editorial_lessons.jsonl``) with a companion ``.head`` checkpoint
anchor and reads them back on subsequent runs to:
1. Format active project-specific guardrails for injection into ``prompts/revision_desk.md``
   (via ``<!-- LEARNED_GUARDRAILS_SLOT -->``).
2. Elevate repeated defect classes from warning to hard block (SPIKE / auto-revision).

Security model & documented trust boundary:
- Each entry chains ``prev_hash -> entry_hash`` using canonical JSON SHA-256, and
  every write atomically updates a companion ``<ledger>.head`` checkpoint recording
  ``count`` and ``head_hash`` under an exclusive ``fcntl.flock`` lock.
- Verification fails closed on single-record edits, truncation, emptying, or deletion
  whenever the companion ``.head`` checkpoint (or an externally pinned ``expected_head``)
  is present. Because this is an unkeyed local hash chain, an adversary with write
  access to *both* the ledger and its local ``.head`` file could rewrite both from
  scratch unless ``.head`` is anchored externally (e.g., in git or CI).
"""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Iterator

from frontier._files import assert_non_symlink_dir, atomic_write, read_file, strict_json
from frontier.safety.audit import GENESIS, has_secret_text, redact_secrets, utc_now

LESSONS_SCHEMA_VERSION = "frontier-editorial-lessons-v1"
LESSONS_HEAD_SCHEMA_VERSION = "frontier-editorial-lessons-head-v1"
DEFAULT_LESSONS_PATH = Path("state/editorial_lessons.jsonl")
DEFAULT_ESCALATION_THRESHOLD = 2
LEARNED_GUARDRAILS_SLOT = "<!-- LEARNED_GUARDRAILS_SLOT -->"
_MAX_LESSONS_BYTES = 4 * 1024 * 1024
_MAX_HEAD_BYTES = 16 * 1024
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
_CONTROL_OR_NL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_HARD_BLOCK_PREFIX_RE = re.compile(r"^\[LEARNED HARD BLOCK(?:\s*·\s*SPIKE)?\]\s*", re.I)

DEFECT_CLASSES: frozenset[str] = frozenset(
    {
        "rate_vs_count_inversion",
        "schedule_vs_completion_tense",
        "unsourced_numeric_assertion",
        "single_origin_collapse",
        "silent_walkback",
        "falsifier_tripped",
        "quote_drift",
        "numeric_drift",
        "phantom_actor_attribution",
        "spliced_source_attribution",
        "omitted_intermediate_edition",
        "scope_or_window_mismatch",
        "overloaded_opening_cadence",
    }
)

PULITZER_DEFECT_CLASSES: frozenset[str] = frozenset(
    {
        "phantom_actor_attribution",
        "spliced_source_attribution",
        "omitted_intermediate_edition",
        "scope_or_window_mismatch",
        "overloaded_opening_cadence",
    }
)

REDLINE_KIND_TO_DEFECT: dict[str, str] = {
    "MATH_INVERSION": "rate_vs_count_inversion",
    "SCHEDULE_VS_COMPLETION_TENSE": "schedule_vs_completion_tense",
    "UNSOURCED_NUMERIC_ASSERTION": "unsourced_numeric_assertion",
    "SINGLE_ORIGIN_COLLAPSE": "single_origin_collapse",
    "QUOTE_DRIFTED": "quote_drift",
    "QUOTE_UNSOURCED": "quote_drift",
    "NUMERIC_DRIFT": "numeric_drift",
    "PHANTOM_ACTOR_ATTRIBUTION": "phantom_actor_attribution",
    "SPLICED_SOURCE_ATTRIBUTION": "spliced_source_attribution",
    "OMITTED_INTERMEDIATE_EDITION": "omitted_intermediate_edition",
    "SCOPE_OR_WINDOW_MISMATCH": "scope_or_window_mismatch",
    "OVERLOADED_OPENING_CADENCE": "overloaded_opening_cadence",
}

CLAIM_DIFF_CATEGORY_TO_DEFECT: dict[str, str] = {
    "SILENT_WALKBACK": "silent_walkback",
    "MAGNITUDE_SHIFT": "silent_walkback",
    "DROPPED_COMMITMENT": "silent_walkback",
}

DEFAULT_COUNTER_RULES: dict[str, str] = {
    "rate_vs_count_inversion": (
        "Check numerator and denominator together: never assert a rate fell when the denominator shrank faster than the numerator."
    ),
    "schedule_vs_completion_tense": (
        "Never assert past-tense completion ('published', 'released', 'issued') from a corpus notice that only states a future schedule ('will publish', 'scheduled to be released')."
    ),
    "unsourced_numeric_assertion": (
        "Bind every percentage, count, dollar figure, and exact date to a verified [S00x] source quote or locked claim; cut or hedge uncited statistics."
    ),
    "single_origin_collapse": (
        "Attribute syndicated or derivative rewrites to their single original filing rather than counting mirrors as independent corroboration."
    ),
    "silent_walkback": (
        "Disclose every modal downgrade, scope softening, polarity reversal, or dropped threshold with an explicit dated correction or erratum."
    ),
    "falsifier_tripped": (
        "Reopen and revise the prior thesis whenever a recorded falsifier condition is triggered by new primary evidence."
    ),
    "quote_drift": (
        "Verify every quotation verbatim against its locked primary source line before publication; never alter modal verbs or numbers inside quotation marks."
    ),
    "numeric_drift": (
        "Reconcile every draft figure and sign against the highest-ranked primary source line for the same unit before shipping."
    ),
    "phantom_actor_attribution": (
        "Never cite a primary statistical or regulatory filing [S00x] for an unnamed ideological camp, synthetic red-team opponent, or unverified market-pricing reaction not stated in that source."
    ),
    "spliced_source_attribution": (
        "Never splice a figure from one source [S00A] and a direct quotation or verdict from a different source [S00B] under one shared generic actor; name each speaker or publication in its own clause."
    ),
    "omitted_intermediate_edition": (
        "Never call a sequence of dated editions or months 'consecutive' while omitting an intermediate release or month; include every intermediate edition or drop 'consecutive'."
    ),
    "scope_or_window_mismatch": (
        "Keep scope, sign direction, and reference window aligned: compare subset to subset and total to total, never call a negative downward revision 'missing' units, and test later periods only with data covering that exact window."
    ),
    "overloaded_opening_cadence": (
        "Open cleanly under 42 words without cramming >=4 figures into sentence one; on a retraction, lead immediately in two plain sentences, and follow dense analytical clauses with crisp landing sentences under 14 words."
    ),
}

_REQUIRED_ENTRY_KEYS = frozenset(
    {
        "schema_version",
        "seq",
        "recorded_at_utc",
        "defect_class",
        "signature",
        "counter_rule",
        "source_run_id",
        "draft_sha256",
        "hit_count",
        "severity",
        "status",
        "prev_hash",
        "entry_hash",
    }
)


def _canonical_entry_hash(payload: dict[str, Any]) -> str:
    body = {k: v for k, v in payload.items() if k != "entry_hash"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _default_head_path(lessons_path: Path) -> Path:
    return lessons_path.with_name(lessons_path.name + ".head")


def _default_lock_path(lessons_path: Path) -> Path:
    return lessons_path.with_name(lessons_path.name + ".lock")


def _validate_lessons_path(lessons_path: Path) -> Path:
    raw = Path(lessons_path)
    if ".." in raw.parts:
        raise ValueError(f"Parent traversal not allowed in lessons path: {lessons_path}")
    if raw.is_symlink():
        raise ValueError(f"Lessons path must not be a symlink: {lessons_path}")
    abs_path = raw if raw.is_absolute() else (Path.cwd().resolve() / raw)
    parent = abs_path.parent
    if parent.exists():
        assert_non_symlink_dir(parent)
    else:
        cur = parent
        while not cur.exists() and cur != cur.parent:
            cur = cur.parent
        if cur.exists():
            assert_non_symlink_dir(cur)
    if abs_path.is_symlink():
        raise ValueError(f"Lessons path must not be a symlink: {abs_path}")
    if abs_path.exists() and not abs_path.is_file():
        raise ValueError(f"Lessons path must be a regular file: {abs_path}")
    return abs_path


@contextmanager
def _lessons_file_lock(lessons_path: Path) -> Iterator[None]:
    """Serialize read-modify-write updates to the lessons ledger via exclusive flock."""
    lock_path = _validate_lessons_path(_default_lock_path(lessons_path))
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _sanitize_field(value: str, *, field_name: str, max_len: int = 320) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Lesson {field_name} must be a string")
    text = _CONTROL_OR_NL_RE.sub(" ", value)
    text = " ".join(text.split()).strip()
    if has_secret_text(text):
        raise ValueError(f"Refusing to persist sensitive/secret text in lesson {field_name}")
    cleaned = redact_secrets(text)
    return cleaned[:max_len]


def _sanitize_for_prompt(value: str, *, max_len: int = 320) -> str:
    text = _CONTROL_OR_NL_RE.sub(" ", str(value or ""))
    text = " ".join(text.split()).strip()
    # Neutralize markdown heading / HTML / code-fence tokens that could inject prompt structure.
    text = text.replace("```", "'''").replace("<", "(").replace(">", ")")
    if text.startswith("#"):
        text = text.lstrip("#").strip()
    return redact_secrets(text)[:max_len]


def _read_head_checkpoint(head_path: Path) -> tuple[bool, list[str], dict[str, Any] | None]:
    try:
        hp = _validate_lessons_path(head_path)
    except ValueError as exc:
        return False, [str(exc)], None
    if not hp.exists():
        return True, [], None
    try:
        with read_file(hp) as fh:
            raw = fh.read(_MAX_HEAD_BYTES + 1)
    except OSError as exc:
        return False, [f"Unable to read lessons head checkpoint: {exc}"], None
    if len(raw) > _MAX_HEAD_BYTES:
        return False, ["Lessons head checkpoint exceeds maximum size"], None
    try:
        obj = strict_json(raw)
    except ValueError as exc:
        return False, [f"Invalid lessons head checkpoint JSON: {exc}"], None
    if not isinstance(obj, dict):
        return False, ["Lessons head checkpoint must be a JSON object"], None
    if obj.get("schema_version") != LESSONS_HEAD_SCHEMA_VERSION:
        return False, [f"Unsupported head checkpoint schema_version: {obj.get('schema_version')!r}"], None
    cnt = obj.get("count")
    hhash = obj.get("head_hash")
    if isinstance(cnt, bool) or not isinstance(cnt, int) or cnt < 1:
        return False, [f"Invalid head checkpoint count: {cnt!r}"], None
    if not isinstance(hhash, str) or not _HEX64_RE.fullmatch(hhash):
        return False, [f"Invalid head checkpoint head_hash: {hhash!r}"], None
    return True, [], obj


def verify_lessons_chain(
    lessons_path: Path,
    *,
    checkpoint_path: Path | None = None,
    expected_head_hash: str | None = None,
    expected_min_count: int | None = None,
) -> tuple[bool, list[str], list[dict[str, Any]]]:
    """Fail-closed verification of the SHA-256 hash-chained lessons JSONL ledger and checkpoint."""
    try:
        path = _validate_lessons_path(lessons_path)
    except ValueError as exc:
        return False, [str(exc)], []

    head_path = checkpoint_path if checkpoint_path is not None else _default_head_path(path)
    head_ok, head_errs, head_obj = _read_head_checkpoint(head_path)
    if not head_ok:
        return False, head_errs, []

    if not path.exists():
        if head_obj is not None or expected_head_hash is not None or (expected_min_count and expected_min_count > 0):
            return (
                False,
                ["Lessons ledger missing/deleted while checkpoint or expected anchor requires existing entries"],
                [],
            )
        return True, [], []

    try:
        with read_file(path) as fh:
            raw_bytes = fh.read(_MAX_LESSONS_BYTES + 1)
    except OSError as exc:
        return False, [f"Unable to read lessons file: {exc}"], []

    if len(raw_bytes) > _MAX_LESSONS_BYTES:
        return False, ["Lessons file exceeds maximum allowed size"], []
    if b"\x00" in raw_bytes:
        return False, ["Lessons file contains NUL bytes"], []

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return False, [f"Lessons file is not valid UTF-8: {exc}"], []

    errors: list[str] = []
    entries: list[dict[str, Any]] = []
    expected_prev = GENESIS
    expected_seq = 1

    for line_idx, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = strict_json(line.encode("utf-8"))
        except ValueError as exc:
            errors.append(f"line {line_idx}: invalid JSON ({exc})")
            continue
        if not isinstance(obj, dict):
            errors.append(f"line {line_idx}: entry must be a JSON object")
            continue
        missing = sorted(_REQUIRED_ENTRY_KEYS - set(obj.keys()))
        if missing:
            errors.append(f"line {line_idx}: missing required keys {missing}")
            continue
        if obj.get("schema_version") != LESSONS_SCHEMA_VERSION:
            errors.append(f"line {line_idx}: unsupported schema_version {obj.get('schema_version')!r}")
        seq = obj.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq != expected_seq:
            errors.append(f"line {line_idx}: expected seq={expected_seq}, got {seq!r}")
        dclass = obj.get("defect_class")
        if not isinstance(dclass, str) or dclass not in DEFECT_CLASSES:
            errors.append(f"line {line_idx}: unknown defect_class {dclass!r}")
        for sfield in ("signature", "counter_rule", "source_run_id", "recorded_at_utc"):
            val = obj.get(sfield)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"line {line_idx}: {sfield} must be a non-empty string")
            elif _CONTROL_OR_NL_RE.search(val):
                errors.append(f"line {line_idx}: {sfield} contains forbidden newline/control characters")
            elif has_secret_text(val):
                errors.append(f"line {line_idx}: {sfield} contains sensitive/secret material")
        dsha = obj.get("draft_sha256")
        if not isinstance(dsha, str) or (dsha != "" and not _HEX64_RE.fullmatch(dsha)):
            errors.append(f"line {line_idx}: invalid draft_sha256 {dsha!r}")
        hit_count = obj.get("hit_count")
        if isinstance(hit_count, bool) or not isinstance(hit_count, int) or hit_count < 0:
            errors.append(f"line {line_idx}: invalid hit_count {hit_count!r}")
        severity = obj.get("severity")
        if not isinstance(severity, str) or severity not in {"warn", "hard_block", "retired"}:
            errors.append(f"line {line_idx}: invalid severity {severity!r}")
        status = obj.get("status")
        if not isinstance(status, str) or status not in {"active", "retired"}:
            errors.append(f"line {line_idx}: invalid status {status!r}")
        prev_hash = obj.get("prev_hash")
        if prev_hash != expected_prev:
            errors.append(f"line {line_idx}: broken chain prev_hash {prev_hash!r} != expected {expected_prev!r}")
        entry_hash = obj.get("entry_hash")
        computed = _canonical_entry_hash(obj)
        if not isinstance(entry_hash, str) or not _HEX64_RE.fullmatch(entry_hash) or entry_hash != computed:
            errors.append(f"line {line_idx}: entry_hash mismatch (tampered record)")
        entries.append(obj)
        expected_prev = computed
        expected_seq += 1

    # P1-6: Fail closed on empty/truncated/rewritten ledger vs .head checkpoint or external anchor.
    if head_obj is not None:
        if len(entries) != head_obj["count"]:
            errors.append(
                f"truncation/count mismatch against head checkpoint: ledger has {len(entries)} entries, checkpoint expects {head_obj['count']}"
            )
        actual_head = entries[-1]["entry_hash"] if entries else GENESIS
        if actual_head != head_obj["head_hash"]:
            errors.append(
                f"head_hash mismatch against checkpoint: actual {actual_head} != expected {head_obj['head_hash']}"
            )
    if expected_min_count is not None and len(entries) < expected_min_count:
        errors.append(f"ledger truncated below expected_min_count={expected_min_count} (found {len(entries)})")
    if expected_head_hash is not None:
        actual_head = entries[-1]["entry_hash"] if entries else GENESIS
        if actual_head != expected_head_hash.strip().lower():
            errors.append(f"ledger head_hash {actual_head} does not match expected_head_hash")
    if not entries and path.exists() and path.stat().st_size == 0 and head_obj is not None:
        errors.append("lessons ledger emptied against existing head checkpoint")

    return len(errors) == 0, errors, entries


def _write_ledger_and_checkpoint(path: Path, entries: list[dict[str, Any]]) -> None:
    payload = "".join(json.dumps(e, sort_keys=True, ensure_ascii=True) + "\n" for e in entries).encode("utf-8")
    if len(payload) > _MAX_LESSONS_BYTES:
        raise ValueError(
            f"Refusing to append: ledger size {len(payload)} bytes would exceed {_MAX_LESSONS_BYTES}-byte limit"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    prior_ledger: bytes | None
    try:
        with read_file(path) as fh:
            prior_ledger = fh.read(_MAX_LESSONS_BYTES + 1)
    except FileNotFoundError:
        prior_ledger = None
    atomic_write(path, payload)
    try:
        _write_head_checkpoint(path, entries)
    except BaseException:
        # Keep ledger and .head consistent: a ledger ahead of its checkpoint would fail closed forever.
        try:
            if prior_ledger is not None:
                atomic_write(path, prior_ledger)
            else:
                path.unlink()
        except OSError:
            pass
        raise


def _write_head_checkpoint(path: Path, entries: list[dict[str, Any]]) -> None:
    head_doc = {
        "schema_version": LESSONS_HEAD_SCHEMA_VERSION,
        "count": len(entries),
        "head_hash": entries[-1]["entry_hash"],
        "updated_at_utc": utc_now(),
    }
    head_path = _validate_lessons_path(_default_head_path(path))
    atomic_write(head_path, (json.dumps(head_doc, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def record_lesson(
    lessons_path: Path,
    *,
    defect_class: str,
    counter_rule: str = "",
    signature: str = "",
    source_run_id: str = "manual",
    draft_sha256: str = "",
    escalation_threshold: int = DEFAULT_ESCALATION_THRESHOLD,
) -> dict[str, Any]:
    """Append a hash-chained editorial lesson under flock, escalating on genuine repeats."""
    if defect_class not in DEFECT_CLASSES:
        raise ValueError(f"Unknown defect_class {defect_class!r}; expected one of {sorted(DEFECT_CLASSES)}")
    if isinstance(escalation_threshold, bool) or not isinstance(escalation_threshold, int) or escalation_threshold < 1:
        raise ValueError("escalation_threshold must be a positive integer")
    clean_dsha = str(draft_sha256 or "").strip().lower()
    if clean_dsha and not _HEX64_RE.fullmatch(clean_dsha):
        raise ValueError(f"Invalid draft_sha256 {draft_sha256!r}")

    path = _validate_lessons_path(lessons_path)
    clean_sig = _sanitize_field(
        _HARD_BLOCK_PREFIX_RE.sub("", signature or defect_class),
        field_name="signature",
        max_len=160,
    ) or defect_class  # blank input would otherwise brick the ledger on re-verify
    clean_rule = _sanitize_field(
        counter_rule or DEFAULT_COUNTER_RULES[defect_class],
        field_name="counter_rule",
        max_len=360,
    ) or _sanitize_field(DEFAULT_COUNTER_RULES[defect_class], field_name="counter_rule", max_len=360)
    raw_run_id = _sanitize_field(source_run_id or "manual", field_name="source_run_id", max_len=128)
    clean_run_id = raw_run_id if _SAFE_RUN_ID_RE.fullmatch(raw_run_id) else "run-sanitized"

    with _lessons_file_lock(path):
        ok, errors, entries = verify_lessons_chain(path)
        if not ok:
            raise ValueError(f"Refusing to append to tampered/invalid lessons ledger: {'; '.join(errors)}")

        # P2-5: Do not double-count re-running the exact same unchanged draft for the same defect class.
        if clean_dsha:
            for ent in reversed(entries):
                if ent.get("defect_class") == defect_class:
                    if ent.get("status") == "active" and ent.get("draft_sha256") == clean_dsha:
                        return ent
                    break

        # Compute cumulative active hits since last retirement (if any) for this defect_class.
        class_hits = 0
        for ent in entries:
            if ent.get("defect_class") == defect_class:
                if ent.get("status") == "retired":
                    class_hits = 0
                else:
                    class_hits = max(class_hits, int(ent.get("hit_count") or 0))

        new_hits = class_hits + 1
        severity = "hard_block" if new_hits >= escalation_threshold else "warn"
        prev_hash = entries[-1]["entry_hash"] if entries else GENESIS
        next_seq = len(entries) + 1

        entry: dict[str, Any] = {
            "schema_version": LESSONS_SCHEMA_VERSION,
            "seq": next_seq,
            "recorded_at_utc": utc_now(),
            "defect_class": defect_class,
            "signature": clean_sig,
            "counter_rule": clean_rule,
            "source_run_id": clean_run_id,
            "draft_sha256": clean_dsha,
            "hit_count": new_hits,
            "severity": severity,
            "status": "active",
            "prev_hash": prev_hash,
        }
        entry["entry_hash"] = _canonical_entry_hash(entry)
        _write_ledger_and_checkpoint(path, [*entries, entry])
        return entry


def retire_lesson(
    lessons_path: Path,
    *,
    defect_class: str,
    reason: str = "operator waiver",
    source_run_id: str = "waiver",
) -> dict[str, Any]:
    """Append an auditable hash-chained retirement/waiver entry clearing a defect class's hard block."""
    if defect_class not in DEFECT_CLASSES:
        raise ValueError(f"Unknown defect_class {defect_class!r}")
    path = _validate_lessons_path(lessons_path)
    clean_reason = _sanitize_field(reason or "operator waiver", field_name="reason", max_len=240)
    raw_run_id = _sanitize_field(source_run_id or "waiver", field_name="source_run_id", max_len=128)
    clean_run_id = raw_run_id if _SAFE_RUN_ID_RE.fullmatch(raw_run_id) else "waiver"

    with _lessons_file_lock(path):
        ok, errors, entries = verify_lessons_chain(path)
        if not ok:
            raise ValueError(f"Refusing to retire on tampered/invalid lessons ledger: {'; '.join(errors)}")
        prev_hash = entries[-1]["entry_hash"] if entries else GENESIS
        entry: dict[str, Any] = {
            "schema_version": LESSONS_SCHEMA_VERSION,
            "seq": len(entries) + 1,
            "recorded_at_utc": utc_now(),
            "defect_class": defect_class,
            "signature": f"retired:{defect_class}",
            "counter_rule": f"RETIRED: {clean_reason}",
            "source_run_id": clean_run_id,
            "draft_sha256": "",
            "hit_count": 0,
            "severity": "retired",
            "status": "retired",
            "prev_hash": prev_hash,
        }
        entry["entry_hash"] = _canonical_entry_hash(entry)
        _write_ledger_and_checkpoint(path, [*entries, entry])
        return entry


def load_active_lessons(
    lessons_path: Path,
    *,
    escalation_threshold: int = DEFAULT_ESCALATION_THRESHOLD,
    checkpoint_path: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Verify and aggregate active cross-run lessons keyed by ``defect_class``."""
    if isinstance(escalation_threshold, bool) or not isinstance(escalation_threshold, int) or escalation_threshold < 1:
        raise ValueError("escalation_threshold must be a positive integer")
    path = _validate_lessons_path(lessons_path)
    head_path = checkpoint_path if checkpoint_path is not None else _default_head_path(path)
    if path.exists() or head_path.exists():
        with _lessons_file_lock(path):
            ok, errors, entries = verify_lessons_chain(path, checkpoint_path=checkpoint_path)
    else:
        ok, errors, entries = verify_lessons_chain(path, checkpoint_path=checkpoint_path)
    if not ok:
        raise ValueError(f"Lessons ledger failed integrity verification: {'; '.join(errors)}")

    by_class: dict[str, dict[str, Any]] = {}
    for ent in entries:
        dclass = str(ent["defect_class"])
        if ent.get("status") == "retired":
            by_class.pop(dclass, None)
            continue
        hits = int(ent["hit_count"])
        cur = by_class.get(dclass)
        sigs = sorted({*(cur["signatures"] if cur else ()), str(ent["signature"])})
        by_class[dclass] = {
            "defect_class": dclass,
            "hit_count": hits,
            "severity": "hard_block" if hits >= escalation_threshold else str(ent["severity"]),
            "hard_block_on_repeat": hits >= max(1, escalation_threshold - 1),
            "hard_block": hits >= escalation_threshold,
            "counter_rule": _sanitize_for_prompt(str(ent["counter_rule"]), max_len=360),
            "signatures": sigs,
            "last_run_id": _sanitize_for_prompt(str(ent["source_run_id"]), max_len=128),
            "last_draft_sha256": str(ent.get("draft_sha256") or ""),
            "last_recorded_at_utc": str(ent["recorded_at_utc"]),
            "entry_hash": str(ent["entry_hash"]),
        }
    return by_class


def record_lessons_from_redline(
    lessons_path: Path,
    redline_report: dict[str, Any],
    *,
    source_run_id: str = "",
    escalation_threshold: int = DEFAULT_ESCALATION_THRESHOLD,
    include_classes: frozenset[str] | set[str] | None = None,
) -> list[dict[str, Any]]:
    """Record deduplicated lessons for all verified defect classes in a redline report."""
    findings = redline_report.get("findings") or []
    if not isinstance(findings, list):
        return []
    run_id = source_run_id or str(redline_report.get("draft_name") or "redline")
    draft_sha = str(redline_report.get("draft_sha256") or "")
    seen_classes: set[str] = set()
    recorded: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "")
        dclass = REDLINE_KIND_TO_DEFECT.get(kind)
        if not dclass or dclass in seen_classes:
            continue
        if include_classes is not None and dclass not in include_classes:
            continue
        seen_classes.add(dclass)
        raw_msg = _HARD_BLOCK_PREFIX_RE.sub("", str(item.get("message") or ""))
        sig = f"{kind.lower()}:{raw_msg[:90]}"
        entry = record_lesson(
            lessons_path,
            defect_class=dclass,
            counter_rule=DEFAULT_COUNTER_RULES[dclass],
            signature=sig,
            source_run_id=run_id,
            draft_sha256=draft_sha,
            escalation_threshold=escalation_threshold,
        )
        recorded.append(entry)
    return recorded


def record_lessons_from_claim_diff(
    lessons_path: Path,
    diff_report: dict[str, Any],
    *,
    source_run_id: str = "",
    escalation_threshold: int = DEFAULT_ESCALATION_THRESHOLD,
) -> list[dict[str, Any]]:
    """Record deduplicated lessons for silent walkbacks / shifts found by ``run_claim_diff``."""
    changes = diff_report.get("changes") or []
    if not isinstance(changes, list):
        return []
    run_id = source_run_id or str(diff_report.get("after_name") or "claim-diff")
    after_sha = str(diff_report.get("after_sha256") or "")
    seen_classes: set[str] = set()
    recorded: list[dict[str, Any]] = []
    for item in changes:
        if not isinstance(item, dict):
            continue
        cat = str(item.get("category") or "")
        dclass = CLAIM_DIFF_CATEGORY_TO_DEFECT.get(cat)
        if not dclass or dclass in seen_classes:
            continue
        seen_classes.add(dclass)
        raw_sum = _HARD_BLOCK_PREFIX_RE.sub("", str(item.get("summary") or ""))
        sig = f"{cat.lower()}:{raw_sum[:90]}"
        entry = record_lesson(
            lessons_path,
            defect_class=dclass,
            counter_rule=DEFAULT_COUNTER_RULES[dclass],
            signature=sig,
            source_run_id=run_id,
            draft_sha256=after_sha,
            escalation_threshold=escalation_threshold,
        )
        recorded.append(entry)
    return recorded


def format_revision_guardrails(
    lessons_path: Path,
    *,
    base_prompt: str | None = None,
    escalation_threshold: int = DEFAULT_ESCALATION_THRESHOLD,
) -> str:
    """Format sanitized active learned lessons as Revision Desk guardrails."""
    active = load_active_lessons(lessons_path, escalation_threshold=escalation_threshold)
    if not active:
        return base_prompt if base_prompt is not None else ""

    lines = [
        "## Active Learned Guardrails (Cross-Run Memory)",
        "",
        "The following project-specific rules were promoted from verified prior-run defects:",
        "",
    ]
    for dclass in sorted(active):
        row = active[dclass]
        tag = "HARD BLOCK / SPIKE ON REPEAT" if row["hard_block_on_repeat"] else "WATCH"
        safe_run = re.sub(r"[^A-Za-z0-9._:@/-]", "_", str(row["last_run_id"]))[:128]
        safe_rule = _sanitize_for_prompt(row["counter_rule"], max_len=360)
        lines.append(
            f"- **[{tag}] `{dclass}`** (hits={row['hit_count']}, last_run=`{safe_run}`): {safe_rule}"
        )
    block = "\n".join(lines)

    if base_prompt is None:
        return block
    if LEARNED_GUARDRAILS_SLOT in base_prompt:
        return base_prompt.replace(LEARNED_GUARDRAILS_SLOT, block)
    return base_prompt.rstrip() + "\n\n" + block + "\n"
