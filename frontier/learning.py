"""Closed-loop cross-run editorial self-learning ledger ($0.00 stdlib, SHA-256 hash-chained).

Persists verified defect classes caught by ``frontier redline``, ``frontier diff``,
``frontier dissent``, or ``frontier watchdog`` into a tamper-evident JSONL chain
(default ``state/editorial_lessons.jsonl``) and reads them back on subsequent runs to:
1. Inject active project-specific guardrails into the Revision Desk prompt.
2. Elevate repeated defect classes from warning to hard block (SPIKE / auto-revision).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any

from frontier._files import assert_non_symlink_dir, atomic_write, read_file, strict_json
from frontier.safety.audit import GENESIS, has_secret_text, redact_secrets, utc_now

LESSONS_SCHEMA_VERSION = "frontier-editorial-lessons-v1"
DEFAULT_LESSONS_PATH = Path("state/editorial_lessons.jsonl")
DEFAULT_ESCALATION_THRESHOLD = 2
LEARNED_GUARDRAILS_SLOT = "<!-- LEARNED_GUARDRAILS_SLOT -->"
_MAX_LESSONS_BYTES = 4 * 1024 * 1024
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")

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
        "hit_count",
        "severity",
        "prev_hash",
        "entry_hash",
    }
)


def _canonical_entry_hash(payload: dict[str, Any]) -> str:
    body = {k: v for k, v in payload.items() if k != "entry_hash"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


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


def _sanitize_field(value: str, *, field_name: str, max_len: int = 320) -> str:
    text = " ".join(str(value or "").split()).strip()
    if has_secret_text(text):
        raise ValueError(f"Refusing to persist sensitive/secret text in lesson {field_name}")
    cleaned = redact_secrets(text)
    return cleaned[:max_len]


def verify_lessons_chain(lessons_path: Path) -> tuple[bool, list[str], list[dict[str, Any]]]:
    """Fail-closed verification of the SHA-256 hash-chained lessons JSONL ledger."""
    try:
        path = _validate_lessons_path(lessons_path)
    except ValueError as exc:
        return False, [str(exc)], []

    if not path.exists():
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
        hit_count = obj.get("hit_count")
        if isinstance(hit_count, bool) or not isinstance(hit_count, int) or hit_count < 1:
            errors.append(f"line {line_idx}: invalid hit_count {hit_count!r}")
        severity = obj.get("severity")
        if severity not in {"warn", "hard_block"}:
            errors.append(f"line {line_idx}: invalid severity {severity!r}")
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

    return len(errors) == 0, errors, entries


def record_lesson(
    lessons_path: Path,
    *,
    defect_class: str,
    counter_rule: str = "",
    signature: str = "",
    source_run_id: str = "manual",
    escalation_threshold: int = DEFAULT_ESCALATION_THRESHOLD,
) -> dict[str, Any]:
    """Append a hash-chained editorial lesson, incrementing hit count and escalating on repeats."""
    if defect_class not in DEFECT_CLASSES:
        raise ValueError(f"Unknown defect_class {defect_class!r}; expected one of {sorted(DEFECT_CLASSES)}")
    if isinstance(escalation_threshold, bool) or not isinstance(escalation_threshold, int) or escalation_threshold < 1:
        raise ValueError("escalation_threshold must be a positive integer")

    path = _validate_lessons_path(lessons_path)
    ok, errors, entries = verify_lessons_chain(path)
    if not ok:
        raise ValueError(f"Refusing to append to tampered/invalid lessons ledger: {'; '.join(errors)}")

    clean_sig = _sanitize_field(signature or defect_class, field_name="signature", max_len=160)
    clean_rule = _sanitize_field(
        counter_rule or DEFAULT_COUNTER_RULES[defect_class],
        field_name="counter_rule",
        max_len=360,
    )
    raw_run_id = _sanitize_field(source_run_id or "manual", field_name="source_run_id", max_len=128)
    clean_run_id = raw_run_id if _SAFE_RUN_ID_RE.fullmatch(raw_run_id) else "run-sanitized"

    prior_hits = 0
    for ent in entries:
        if ent.get("defect_class") == defect_class and ent.get("signature") == clean_sig:
            prior_hits = max(prior_hits, int(ent.get("hit_count") or 0))
    # Also track class-level hits so repeating the same defect class with a fresh signature still escalates.
    class_hits = 0
    for ent in entries:
        if ent.get("defect_class") == defect_class:
            class_hits = max(class_hits, int(ent.get("hit_count") or 0))

    new_hits = max(prior_hits, class_hits) + 1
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
        "hit_count": new_hits,
        "severity": severity,
        "prev_hash": prev_hash,
    }
    entry["entry_hash"] = _canonical_entry_hash(entry)

    all_entries = [*entries, entry]
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(e, sort_keys=True, ensure_ascii=True) + "\n" for e in all_entries).encode("utf-8")
    atomic_write(path, payload)
    return entry


def load_active_lessons(
    lessons_path: Path,
    *,
    escalation_threshold: int = DEFAULT_ESCALATION_THRESHOLD,
) -> dict[str, dict[str, Any]]:
    """Verify and aggregate active cross-run lessons keyed by ``defect_class``."""
    if isinstance(escalation_threshold, bool) or not isinstance(escalation_threshold, int) or escalation_threshold < 1:
        raise ValueError("escalation_threshold must be a positive integer")
    ok, errors, entries = verify_lessons_chain(lessons_path)
    if not ok:
        raise ValueError(f"Lessons ledger failed integrity verification: {'; '.join(errors)}")

    by_class: dict[str, dict[str, Any]] = {}
    for ent in entries:
        dclass = str(ent["defect_class"])
        hits = int(ent["hit_count"])
        cur = by_class.get(dclass)
        # An existing class with hits >= escalation_threshold - 1 triggers hard_block on the next repeat.
        # Also mark hard_block_active when stored severity is already hard_block OR hits >= escalation_threshold.
        if cur is None or hits >= cur["hit_count"]:
            by_class[dclass] = {
                "defect_class": dclass,
                "hit_count": hits,
                "severity": "hard_block" if hits >= escalation_threshold else str(ent["severity"]),
                "hard_block_on_repeat": hits >= max(1, escalation_threshold - 1),
                "hard_block": hits >= escalation_threshold,
                "counter_rule": str(ent["counter_rule"]),
                "signatures": sorted({*(cur["signatures"] if cur else ()), str(ent["signature"])}),
                "last_run_id": str(ent["source_run_id"]),
                "last_recorded_at_utc": str(ent["recorded_at_utc"]),
                "entry_hash": str(ent["entry_hash"]),
            }
        else:
            cur["signatures"] = sorted({*cur["signatures"], str(ent["signature"])})
    return by_class


def record_lessons_from_redline(
    lessons_path: Path,
    redline_report: dict[str, Any],
    *,
    source_run_id: str = "",
    escalation_threshold: int = DEFAULT_ESCALATION_THRESHOLD,
) -> list[dict[str, Any]]:
    """Record deduplicated lessons for all verified defect classes in a redline report."""
    findings = redline_report.get("findings") or []
    if not isinstance(findings, list):
        return []
    run_id = source_run_id or str(redline_report.get("draft_name") or "redline")
    seen_classes: set[str] = set()
    recorded: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "")
        dclass = REDLINE_KIND_TO_DEFECT.get(kind)
        if not dclass or dclass in seen_classes:
            continue
        seen_classes.add(dclass)
        sig = f"{kind.lower()}:{str(item.get('message') or '')[:90]}"
        entry = record_lesson(
            lessons_path,
            defect_class=dclass,
            counter_rule=DEFAULT_COUNTER_RULES[dclass],
            signature=sig,
            source_run_id=run_id,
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
        sig = f"{cat.lower()}:{str(item.get('summary') or '')[:90]}"
        entry = record_lesson(
            lessons_path,
            defect_class=dclass,
            counter_rule=DEFAULT_COUNTER_RULES[dclass],
            signature=sig,
            source_run_id=run_id,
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
    """Format active learned lessons as Revision Desk guardrails (and inject into base_prompt if given)."""
    active = load_active_lessons(lessons_path, escalation_threshold=escalation_threshold)
    if not active:
        return base_prompt if base_prompt is not None else ""

    lines = [
        "## Active Learned Guardrails (Cross-Run Memory)",
        "",
        "The following project-specific rules were promoted automatically from verified prior-run defects:",
        "",
    ]
    for dclass in sorted(active):
        row = active[dclass]
        tag = "HARD BLOCK / SPIKE ON REPEAT" if row["hard_block_on_repeat"] else "WATCH"
        lines.append(
            f"- **[{tag}] `{dclass}`** (hits={row['hit_count']}, last_run=`{row['last_run_id']}`): "
            f"{row['counter_rule']}"
        )
    block = "\n".join(lines)

    if base_prompt is None:
        return block
    if LEARNED_GUARDRAILS_SLOT in base_prompt:
        return base_prompt.replace(LEARNED_GUARDRAILS_SLOT, block)
    return base_prompt.rstrip() + "\n\n" + block + "\n"
