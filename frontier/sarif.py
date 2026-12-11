"""Redacted-by-default SARIF 2.1.0 exporter for Editorial Beast findings.

Pure Python 3.12 stdlib serializer emitting valid SARIF 2.1.0 JSON for ``frontier diff``,
``frontier redline``, and ``frontier spike`` (including ``--recheck``).

Security invariant (``Sol #08/#44``):
    By default (``include_excerpts=False``), raw contract clauses, draft prose, and
    quote text are **never** emitted into ``message.text`` or ``properties``. Only
    structural diagnostics, rule IDs, line numbers, and SHA-256 hashes are written so
    confidential DPA/M&A/clinical prose cannot leak into CI/GitHub Code Scanning PR
    annotations. Operators can opt into local unredacted output with
    ``--sarif-include-excerpts``.
"""

from __future__ import annotations

import json
import math
import urllib.parse
from pathlib import Path, PurePosixPath
from typing import Any

from frontier import __version__
from frontier._files import atomic_write
from frontier.safety.audit import REDACTED, is_sensitive_key, redact_secrets

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "Editorial Beast"
TOOL_INFORMATION_URI = "https://github.com/ZimnyCreative/Editorial-Beast"

_REDACTION_HINT = "excerpt redacted; pass --sarif-include-excerpts for local unredacted output"

# Closed vocabulary of grammatical/structural markers safe to mention in redacted diff diagnostics.
_SAFE_STRUCTURAL_MARKERS = frozenset({
    "shall",
    "shall not",
    "must",
    "must not",
    "will",
    "will not",
    "won't",
    "required to",
    "guaranteed",
    "commit to",
    "commits to",
    "may",
    "might",
    "could",
    "should",
    "can",
    "aim to",
    "aims to",
    "endeavor to",
    "endeavors to",
    "strive to",
    "strives to",
    "reasonably",
    "commercially reasonable",
    "best efforts",
    "generally",
    "typically",
    "where feasible",
    "promptly",
    "never",
    "zero",
    "none",
    "no third parties",
    "do not sell",
    "do not share",
    "will not sell",
    "will not share",
    "all users",
    "all customers",
    "all data",
    "all records",
    "all sites",
    "every user",
    "every customer",
    "every record",
    "every site",
    "with affiliates",
    "with partners",
    "with trusted partners",
    "select third parties",
    "third-party partners",
    "in certain cases",
    "in certain circumstances",
    "except as",
    "unless otherwise",
    "most users",
    "most customers",
    "most sites",
    "some users",
    "some customers",
    "some sites",
    "selected users",
    "selected customers",
    "selected sites",
    "unqualified",
    "removed",
})

# Static rule catalog (short descriptions contain zero draft/contract prose).
_RULE_DESCRIPTIONS: dict[str, str] = {
    # frontier diff categories
    "SILENT_WALKBACK": "Undisclosed modal downgrade, hedge insertion, polarity flip, or scope softening.",
    "MAGNITUDE_SHIFT": "Undisclosed numeric magnitude shift or sign flip between document versions.",
    "DROPPED_COMMITMENT": "Binding commitment present in v1 silently removed without replacement in v2.",
    "DISCLOSED_CORRECTION": "Material revision explicitly acknowledged with a disclosure marker in v2.",
    "EFFECTIVE_CHANGE_VIA_DEFINITION": "Unchanged operative clause affected by a modified defined term.",
    # frontier redline / spike / arithmetic kinds
    "MATH_INVERSION": "Rate-versus-count direction inversion detected in draft prose.",
    "RATE_MISMATCH": "Stated percentage or rate conflicts with cited baseline and changed values.",
    "ARITHMETIC_DRIFT": "Computed arithmetic delta or ratio disagrees with stated draft figure.",
    "BPS_PP_RELATIVE_PCT_CONFLATION": "Percentage-point or basis-point change conflated with relative percentage.",
    "POWER_ENERGY_UNIT_MISMATCH": "Power and energy units conflated or scaled inconsistently.",
    "UNICODE_NUMERIC_HAZARD": "Superscript, footnote-marker, or vulgar-fraction numeric hazard detected.",
    "SUPPRESSED_VALUE_AS_ZERO": "Suppressed or unavailable receipt cell asserted as zero.",
    "NUMERIC_DRIFT": "Numeric assertion drifts from the cited primary-source receipt.",
    "UNIT_MISMATCH": "Unit or currency scale conflicts with the cited receipt.",
    "UNSOURCED_NUMERIC_ASSERTION": "Numeric assertion lacks supporting evidence in eligible receipts.",
    "QUOTE_DRIFTED": "Direct quote wording diverges from the cited receipt text.",
    "QUOTE_UNSOURCED": "Direct quote not found verbatim in any eligible receipt.",
    "UNBALANCED_QUOTE": "Unbalanced quotation mark detected in draft prose.",
    "SINGLE_ORIGIN_COLLAPSE": "Multiple citations collapse to a single underlying source origin.",
    "SELF_CITATION_NUMERIC_EVIDENCE": "Numeric claim cites only self-authored prior draft or dissent.",
    "SPLICED_SOURCE_ATTRIBUTION": "Claim splices facts across distinct sources under a single attribution.",
    "PHANTOM_ACTOR_ATTRIBUTION": "Claim attributes an action or statement to an unsupported actor.",
    "SCOPE_OR_WINDOW_MISMATCH": "Claim scope or time window mismatches the cited primary receipt.",
    "SCHEDULE_VS_COMPLETION_TENSE": "Scheduled or proposed action written in completed past tense.",
    "OMITTED_INTERMEDIATE_EDITION": "Revision sequence omits an intermediate edition or superseding release.",
    "SCOPE_HINGE": "Universal scope claim vulnerable to a single counterexample.",
    "DEADLINE_HINGE": "Hard deadline claim requiring clock source and boundary receipt.",
    "UNIVERSAL_NEGATIVE_UNVERIFIABLE": "Universal negative assertion cannot be verified by absence alone.",
    "AI_META_NARRATION": "AI sandbox or harness meta-narration leaked into draft prose.",
    "PROSE_CRAFT_TELL": "Editorial craft tell flagged during copy-desk pass.",
    "RHYTHM_MONOTONY": "Consecutive long-sentence cadence monotony flagged.",
    "OVERLOADED_OPENING_CADENCE": "Overloaded opening sentence structure flagged.",
    # frontier redline --recheck statuses
    "SIGN_FLIP": "Primary filing reversed the sign or direction of a locked claim.",
    "MAGNITUDE_DRIFT": "Primary filing shifted the magnitude of a locked numeric claim.",
    "SOURCE_QUARANTINED": "Primary filing for a locked claim was quarantined by guardrails.",
    "UNVERIFIABLE": "Locked claim could not be positively verified against current filings.",
}


def map_sarif_level(severity: object) -> str:
    """Map Editorial Beast severities cleanly to SARIF 2.1.0 levels."""
    norm = str(severity or "").strip().casefold()
    if norm in {"hard_block", "critical", "high", "error"}:
        return "error"
    if norm in {"medium", "warn", "warning"}:
        return "warning"
    if norm in {"low", "info", "note"}:
        return "note"
    return "warning"


def _positive_line(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 1:
        return value
    return None


def _safe_coverage_summary(value: object) -> dict[str, bool | int | float] | None:
    if not isinstance(value, dict):
        return None
    out: dict[str, bool | int | float] = {}
    for k, v in value.items():
        if isinstance(v, float) and not math.isfinite(v):
            continue  # NaN/Infinity are not valid JSON
        if isinstance(v, (bool, int, float)):
            out[str(k)] = v
    return out or None


def normalize_artifact_uri(path_or_name: str | Path | None, *, fallback: str = "document") -> str:
    """Return a clean, relative POSIX URI that never exposes absolute host paths."""
    raw = str(path_or_name or "").strip()
    if not raw or raw == "-":
        raw = fallback
    candidate = Path(raw)
    if candidate.is_absolute():
        try:
            rel = candidate.resolve().relative_to(Path.cwd().resolve())
            posix = rel.as_posix()
        except (OSError, ValueError):
            posix = candidate.name or fallback
    else:
        parts = [p for p in PurePosixPath(raw.replace("\\", "/")).parts if p not in {"", ".", "..", "/"}]
        posix = "/".join(parts) if parts else fallback
    return urllib.parse.quote(posix, safe="/._-:@")


def _safe_vocab_markers(values: object) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return []
    out: list[str] = []
    for item in values:
        token = " ".join(str(item).strip().casefold().split())
        if token in _SAFE_STRUCTURAL_MARKERS and token not in out:
            out.append(token)
    return out


def _redact_obj_secrets(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {
            str(k): REDACTED if is_sensitive_key(str(k)) else _redact_obj_secrets(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_obj_secrets(v) for v in value]
    if isinstance(value, tuple):
        return [_redact_obj_secrets(v) for v in value]
    return value


def _rule_short_description(rule_id: str) -> str:
    if rule_id in _RULE_DESCRIPTIONS:
        return _RULE_DESCRIPTIONS[rule_id]
    readable = rule_id.replace("_", " ").strip().capitalize() or "Diagnostic finding"
    return f"Editorial Beast diagnostic rule: {readable}."


def _build_redacted_diff_message(rule_id: str, change: dict[str, Any], v1_line: int | None, v2_line: int | None) -> str:
    if v1_line is not None and v2_line is not None:
        loc_str = f"L{v1_line} -> L{v2_line}"
    elif v2_line is not None:
        loc_str = f"L{v2_line}"
    elif v1_line is not None:
        loc_str = f"L{v1_line} (removed in v2)"
    else:
        loc_str = "L1"

    details = change.get("details") if isinstance(change.get("details"), dict) else {}

    if rule_id == "SILENT_WALKBACK":
        parts: list[str] = []
        strong_m = _safe_vocab_markers(details.get("strong_modals_v1"))
        weak_m = _safe_vocab_markers(details.get("weak_modals_v2"))
        hedges = _safe_vocab_markers(details.get("added_hedges"))
        strong_s = _safe_vocab_markers(details.get("strong_scopes_v1"))
        soft_s = _safe_vocab_markers(details.get("soft_scopes_v2"))
        dropped_nums = details.get("dropped_numbers")
        if strong_m and weak_m:
            parts.append(f"Modal obligation downgraded ('{strong_m[0]}' -> '{weak_m[0]}')")
        elif hedges:
            parts.append(f"Hedge inserted ('{hedges[0]}')")
        if details.get("polarity_flip"):
            parts.append("Modal polarity flipped")
        if strong_s or soft_s:
            src_s = strong_s[0] if strong_s else "unqualified"
            dst_s = soft_s[0] if soft_s else "removed"
            parts.append(f"Commitment scope softened ('{src_s}' -> '{dst_s}')")
        if isinstance(dropped_nums, list) and dropped_nums:
            parts.append(f"Quantitative threshold dropped ({len(dropped_nums)} value(s))")
        if details.get("appended_override"):
            parts.append("Appended override/softening clause weakens prior commitments")
        desc = "; ".join(parts) if parts else "Undisclosed commitment walkback detected"
    elif rule_id == "MAGNITUDE_SHIFT":
        shifts = details.get("numeric_shifts")
        count = len(shifts) if isinstance(shifts, list) and shifts else 1
        sign_flip = any(isinstance(s, dict) and s.get("sign_flip") for s in (shifts if isinstance(shifts, list) else ()))
        sf_part = ", sign flip" if sign_flip else ""
        desc = f"Undisclosed numeric shift ({count} value(s){sf_part})"
    elif rule_id == "DROPPED_COMMITMENT":
        markers = _safe_vocab_markers(details.get("dropped_markers"))
        m_part = f" ({', '.join(markers[:4])})" if markers else ""
        desc = f"Binding commitment{m_part} removed without replacement"
    elif rule_id == "DISCLOSED_CORRECTION":
        desc = "Explicitly disclosed update in v2"
    elif rule_id == "EFFECTIVE_CHANGE_VIA_DEFINITION":
        def_line = None
        for key in ("definition_v2_line", "definition_line", "def_v2_line", "def_line"):
            def_line = _positive_line(details.get(key))
            if def_line is not None:
                break
        def_part = f" (definition at L{def_line})" if def_line is not None else ""
        desc = f"Operative clause affected by modified defined term{def_part}"
    else:
        desc = _rule_short_description(rule_id).rstrip(".")

    return f"[{rule_id}] {desc} at {loc_str} ({_REDACTION_HINT})"


def _build_redacted_redline_message(rule_id: str, start_line: int) -> str:
    desc = _rule_short_description(rule_id).rstrip(".")
    return f"[{rule_id}] {desc} at L{start_line} ({_REDACTION_HINT})"


def _assemble_sarif_document(
    *,
    results: list[dict[str, Any]],
    rule_levels: dict[str, str],
    run_properties: dict[str, Any],
) -> dict[str, Any]:
    ordered_rule_ids = list(rule_levels.keys())
    rule_index = {rid: idx for idx, rid in enumerate(ordered_rule_ids)}
    rules = [
        {
            "id": rid,
            "shortDescription": {"text": _rule_short_description(rid)},
            "defaultConfiguration": {"level": rule_levels[rid]},
        }
        for rid in ordered_rule_ids
    ]
    for item in results:
        rid = item["ruleId"]
        item["ruleIndex"] = rule_index[rid]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "informationUri": TOOL_INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": run_properties,
            }
        ],
    }


def build_diff_sarif(
    report: dict[str, Any],
    *,
    artifact_uri: str | Path | None = None,
    include_excerpts: bool = False,
) -> dict[str, Any]:
    """Convert a ``frontier diff`` report dictionary into a SARIF 2.1.0 document."""
    uri = normalize_artifact_uri(
        artifact_uri or report.get("rel_file") or report.get("after_name"),
        fallback="after.md",
    )
    after_sha = str(report.get("after_sha256") or "")
    before_sha = str(report.get("before_sha256") or "")
    results: list[dict[str, Any]] = []
    rule_levels: dict[str, str] = {}

    for change in report.get("changes") or ():
        if not isinstance(change, dict):
            continue
        rule_id = str(change.get("category") or "DIFF_FINDING")
        severity = str(change.get("severity") or "medium")
        level = map_sarif_level(severity)
        rule_levels.setdefault(rule_id, level)

        v1_line = _positive_line(change.get("v1_line"))
        v2_line = _positive_line(change.get("v2_line"))
        start_line = v2_line or v1_line or 1

        if include_excerpts:
            raw_summary = redact_secrets(str(change.get("summary") or "")).strip()
            msg_text = f"[{rule_id}] {raw_summary}" if raw_summary else _build_redacted_diff_message(
                rule_id, change, v1_line, v2_line
            )
        else:
            msg_text = _build_redacted_diff_message(rule_id, change, v1_line, v2_line)

        details = change.get("details") if isinstance(change.get("details"), dict) else {}
        props: dict[str, Any] = {
            "artifact_sha256": after_sha,
            "before_sha256": before_sha,
            "after_sha256": after_sha,
            "command": "diff",
            "category": rule_id,
            "severity": severity,
            "v1_line": v1_line,
            "v2_line": v2_line,
            "excerpt_redacted": not include_excerpts,
        }
        if details.get("learned_hard_block"):
            props["learned_hard_block"] = True
        if report.get("git_range"):
            props["git_range"] = str(report["git_range"])
        if include_excerpts:
            props["summary"] = redact_secrets(str(change.get("summary") or ""))
            props["v1_clause"] = redact_secrets(str(change.get("v1_clause") or ""))
            props["v2_clause"] = redact_secrets(str(change.get("v2_clause") or ""))
            props["details"] = _redact_obj_secrets(details)

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    }
                }
            ],
            "properties": props,
        })

    run_props: dict[str, Any] = {
        "command": "diff",
        "artifact_sha256": after_sha,
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "excerpt_redacted": not include_excerpts,
        "ok": bool(report.get("ok", True)),
        "silent_issue_count": int(report.get("silent_issue_count", 0) or 0),
    }
    if report.get("git_range"):
        run_props["git_range"] = str(report["git_range"])
    safe_cov = _safe_coverage_summary(report.get("coverage"))
    if safe_cov is not None:
        run_props["coverage"] = safe_cov
    return _assemble_sarif_document(results=results, rule_levels=rule_levels, run_properties=run_props)


def build_redline_sarif(
    report: dict[str, Any],
    *,
    artifact_uri: str | Path | None = None,
    command: str = "redline",
    include_excerpts: bool = False,
) -> dict[str, Any]:
    """Convert a ``frontier redline`` or ``frontier spike`` report dict into SARIF 2.1.0."""
    uri = normalize_artifact_uri(
        artifact_uri or report.get("draft_name"),
        fallback="draft.md",
    )
    draft_sha = str(report.get("draft_sha256") or "")
    lock_seal = str(report.get("lock_seal_sha256") or "")
    tier = report.get("tier")
    results: list[dict[str, Any]] = []
    rule_levels: dict[str, str] = {}

    findings_list = [f for f in (report.get("findings") or ()) if isinstance(f, dict)]
    seen_finding_keys = {
        (str(f.get("kind") or "REDLINE_FINDING"), _positive_line(f.get("line_no")) or 1, str(f.get("excerpt") or ""))
        for f in findings_list
    }
    advisories_list = [
        a
        for a in (report.get("advisories") or ())
        if isinstance(a, dict)
        and (str(a.get("kind") or "REDLINE_FINDING"), _positive_line(a.get("line_no")) or 1, str(a.get("excerpt") or ""))
        not in seen_finding_keys
    ]

    for is_advisory, finding in (
        *((False, f) for f in findings_list),
        *((True, a) for a in advisories_list),
    ):
        rule_id = str(finding.get("kind") or "REDLINE_FINDING")
        severity = str(finding.get("severity") or ("info" if is_advisory else "medium"))
        level = "note" if is_advisory else map_sarif_level(severity)
        rule_levels.setdefault(rule_id, level)

        start_line = _positive_line(finding.get("line_no")) or 1
        if include_excerpts:
            raw_msg = redact_secrets(str(finding.get("message") or "")).strip()
            msg_text = f"[{rule_id}] {raw_msg}" if raw_msg else _build_redacted_redline_message(rule_id, start_line)
        else:
            msg_text = _build_redacted_redline_message(rule_id, start_line)

        details = finding.get("details") if isinstance(finding.get("details"), dict) else {}
        props: dict[str, Any] = {
            "artifact_sha256": draft_sha,
            "command": command,
            "kind": rule_id,
            "severity": severity,
            "line_no": start_line,
            "excerpt_redacted": not include_excerpts,
        }
        if is_advisory:
            props["advisory"] = True
        if tier is not None:
            props["tier"] = tier
        if lock_seal:
            props["lock_seal_sha256"] = lock_seal
        if details.get("learned_hard_block"):
            props["learned_hard_block"] = True
        if include_excerpts:
            props["message"] = redact_secrets(str(finding.get("message") or ""))
            props["excerpt"] = redact_secrets(str(finding.get("excerpt") or ""))
            if finding.get("suggestion"):
                props["suggestion"] = redact_secrets(str(finding.get("suggestion") or ""))
            props["details"] = _redact_obj_secrets(details)

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    }
                }
            ],
            "properties": props,
        })

    run_props: dict[str, Any] = {
        "command": command,
        "artifact_sha256": draft_sha,
        "excerpt_redacted": not include_excerpts,
        "ok": bool(report.get("ok", True)),
        "finding_count": len(results),
    }
    if tier is not None:
        run_props["tier"] = tier
    if lock_seal:
        run_props["lock_seal_sha256"] = lock_seal
    safe_cov = _safe_coverage_summary(report.get("coverage"))
    if safe_cov is not None:
        run_props["coverage"] = safe_cov
    return _assemble_sarif_document(results=results, rule_levels=rule_levels, run_properties=run_props)


def build_recheck_sarif(
    report: dict[str, Any],
    *,
    artifact_uri: str | Path | None = None,
    include_excerpts: bool = False,
) -> dict[str, Any]:
    """Convert a ``frontier redline --recheck`` report dict into SARIF 2.1.0."""
    uri = normalize_artifact_uri(
        artifact_uri or report.get("draft_name"),
        fallback="draft.md",
    )
    draft_sha = str(report.get("draft_sha256") or "")
    lock_seal = str(report.get("lock_seal_sha256") or "")
    results: list[dict[str, Any]] = []
    rule_levels: dict[str, str] = {}

    for item in report.get("stale_claims") or ():
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("status") or "UNVERIFIABLE")
        severity = "high" if rule_id in {"SIGN_FLIP", "MAGNITUDE_DRIFT", "QUOTE_DRIFTED", "SOURCE_QUARANTINED"} else "medium"
        level = map_sarif_level(severity)
        rule_levels.setdefault(rule_id, level)

        start_line = _positive_line(item.get("line_no")) or _positive_line(item.get("line_start")) or 1
        claim_id = str(item.get("claim_id") or "")
        if include_excerpts:
            raw_detail = redact_secrets(str(item.get("detail") or "")).strip()
            prefix = f"[{rule_id}] {claim_id}: " if claim_id else f"[{rule_id}] "
            msg_text = f"{prefix}{raw_detail}" if raw_detail else _build_redacted_redline_message(rule_id, start_line)
        else:
            desc = _rule_short_description(rule_id).rstrip(".")
            cid_part = f" ({claim_id})" if claim_id else ""
            msg_text = f"[{rule_id}]{cid_part} {desc} at L{start_line} ({_REDACTION_HINT})"

        props: dict[str, Any] = {
            "artifact_sha256": draft_sha,
            "command": "redline-recheck",
            "status": rule_id,
            "severity": severity,
            "claim_id": claim_id,
            "line_no": start_line,
            "excerpt_redacted": not include_excerpts,
        }
        if lock_seal:
            props["lock_seal_sha256"] = lock_seal
        if include_excerpts:
            props["detail"] = redact_secrets(str(item.get("detail") or ""))
            props["sentence"] = redact_secrets(str(item.get("sentence") or ""))
            if item.get("new_quote"):
                props["new_quote"] = redact_secrets(str(item.get("new_quote") or ""))

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    }
                }
            ],
            "properties": props,
        })

    run_props: dict[str, Any] = {
        "command": "redline-recheck",
        "artifact_sha256": draft_sha,
        "excerpt_redacted": not include_excerpts,
        "ok": bool(report.get("ok", True)),
        "stale_count": int(report.get("stale_count", len(results)) or 0),
    }
    if lock_seal:
        run_props["lock_seal_sha256"] = lock_seal
    safe_cov = _safe_coverage_summary(report.get("coverage"))
    if safe_cov is not None:
        run_props["coverage"] = safe_cov
    return _assemble_sarif_document(results=results, rule_levels=rule_levels, run_properties=run_props)


def serialize_sarif(sarif_doc: dict[str, Any]) -> str:
    """Serialize a SARIF 2.1.0 dictionary to formatted UTF-8 JSON."""
    return json.dumps(sarif_doc, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def write_sarif(path: Path, sarif_doc: dict[str, Any]) -> None:
    """Atomically write a SARIF 2.1.0 document to ``path``."""
    atomic_write(Path(path), serialize_sarif(sarif_doc).encode("utf-8"))
