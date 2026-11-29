#!/usr/bin/env python3
"""Offline $0.00 verifier for Milestone 16 Slice 1 (typed falsifiers, counterfactual matrix, December 4 bet).

Runs under ``python3 -I scripts/verify_m16_s1.py --offline --json`` from any working directory with no API keys
and no network calls. Verification is read-only and creates no files, temporary or otherwise. Only
``--generate-matrix`` writes, and it writes the two matrix files into the repository checkout.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path
from types import ModuleType

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier._files import strict_json  # noqa: E402
from frontier.falsifier import (  # noqa: E402
    CompositeFalsifier,
    EvidenceRecord,
    FalsifierPredicate,
    decimal_str,
    evaluate_counterfactual_grid,
    evaluate_falsifier,
    lint_draft_arithmetic,
    parse_bls_employment_situation,
    parse_utc_timestamp,
)
from frontier.lint_arithmetic import extract_delta_claims  # noqa: E402
from frontier.safety.audit import has_secret_text, redact_secrets  # noqa: E402

CORPUS_REL = "examples/showcase/06-bls-dissent-correction/corpus"
SEP_RELEASE_REL = f"{CORPUS_REL}/01_employment_situation_september_2026_usdl_26_1549.txt"
OCT_RELEASE_REL = f"{CORPUS_REL}/03_employment_situation_october_2026_usdl_26_1632.txt"
DISSENT_REL = f"{CORPUS_REL}/04_standing_dissent_flagship_05_oct02_2026.md"
F6B_REL = "examples/showcase/06b-bls-dissent-self-learned"
DRAFT_REL = f"{F6B_REL}/draft.md"
MATRIX_JSON_REL = f"{F6B_REL}/falsifier_matrix.json"
MATRIX_MD_REL = f"{F6B_REL}/COUNTERFACTUAL_MATRIX.md"
BET_REL = "examples/showcase/08-dec4-live-bls-bet"
BET_JSON_REL = f"{BET_REL}/bet_falsifier.json"
BET_MD_REL = f"{BET_REL}/PRE_REGISTERED_BET.md"
VERIFY_BET_REL = f"{BET_REL}/verify_bet.py"

HYGIENE_ARTIFACTS = (
    "frontier/falsifier.py",
    "frontier/lint_arithmetic.py",
    BET_JSON_REL,
    BET_MD_REL,
    VERIFY_BET_REL,
    MATRIX_JSON_REL,
    MATRIX_MD_REL,
    "scripts/verify_m16_s1.py",
    "tests/test_falsifier.py",
)

# Digests pinned by the sealed corpus manifest and by the Edition 2 source list.
EXPECTED_SOURCE_SHA256 = {
    SEP_RELEASE_REL: "fe453ca98eff19c8c4abeb72a4ccb4a03077364ee769ae5ed8368fbaa7c2dd56",
    OCT_RELEASE_REL: "66ca72bf6a150aae3b3905f974d566f160a560b15a13cfad26f3876ec62ac47b",
    DISSENT_REL: "b006737e25d43dcc3aa8be24b8e9d17660f995716b385f83c75e0b62deac7237",
}
EXPECTED_BET_PREDICATE_SHA256 = "24edc6a527af9d294439889dc18e4d7c685607287e927d317c6a1a256be00f03"

# Fixed replay instant (the same as_of_utc as the M15-1 replay), so recomputation is identical on any date.
EVALUATED_AT_UTC = "2026-11-06T18:00:00Z"
PRE_EMBARGO_SCENARIO_UTC = "2026-10-02T12:29:59Z"
DECLARED_SOURCE_URL = "https://www.bls.gov/news.release/empsit.nr0.htm"
SPOOFED_SOURCE_URL = "https://www.bls.gov.release-mirror.example/news.release/empsit.nr0.htm"

AUG_METRIC = "bls_ces_aug2026_final_level"
SEP_METRIC = "bls_ces_sep2026_first_revision_delta"
SEP_SWEEP_VALUES = ("-10000", "0", "20000", "28000", "29000", "30000", "31000", "32000", "40000")
AUG_SWEEP_VALUES = ("100000", "120000", "121000", "122000", "123000", "186000")
DISSENT_QUOTE = (
    "If the next Employment Situation release holds August at or above +122,000 on its second and final monthly "
    "sample pass while revising September upward by at least 30,000, the case for systematic late-reporting "
    "erosion collapses"
)
EXPECTED_INTEGRITY = {
    "withhold_usdl_26_1632": ("DATA_INVALID", "PRIMARY_EVIDENCE_MISSING"),
    "tampered_sha256_evidence": ("DATA_INVALID", "EVIDENCE_HASH_MISMATCH"),
    "spoofed_source_domain": ("DATA_INVALID", "SOURCE_AUTHORITY_MISMATCH"),
    "pre_embargo_timestamp": ("PRE_EMBARGO_PENDING", "PRE_EMBARGO"),
}
EXPECTED_AUDIT_CODES = ["SCOPE_FINALIZED_PERIOD_MISMATCH", "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET"]
# Grid-aligned: the next publishable move that lands strictly below +48,000 is -118,000, not -117,000.
EXPECTED_EDITION_2_SHORTFALL = "33000"

PRE_EMBARGO_BET_UTC = "2026-12-04T13:29:59Z"
POST_EMBARGO_BET_UTC = "2026-12-04T13:35:00Z"
REGISTRATION_REPLAY_UTC = "2026-11-29T20:00:00Z"

_FILE_URI_RE = re.compile(r"file://[^\s'\"]*")
_QUOTED_PATH_RE = re.compile(r"""(['"])/[^'"\n]*\1""")
_BARE_PATH_RE = re.compile(r"(?<![\w.\->/])/(?!/)[^\s'\",:;()\[\]{}<>]+")


def _require(condition: object, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _sanitize_error(message: str) -> str:
    """Strip absolute filesystem paths and recognized secrets from an error message."""
    text = _FILE_URI_RE.sub("<path>", message)
    text = text.replace(str(REPO_ROOT), "<repo>")
    text = _QUOTED_PATH_RE.sub(r"\1<path>\1", text)
    return redact_secrets(_BARE_PATH_RE.sub("<path>", text))


def _read_bytes(repo_root: Path, rel: str) -> bytes:
    path = repo_root / rel
    _require(path.is_file() and not path.is_symlink(), f"Expected non-symlink regular file: {rel}")
    return path.read_bytes()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dissent_falsifier() -> CompositeFalsifier:
    window = {"start_utc": "2026-10-02T12:30:00Z", "end_utc": "2026-11-30T23:59:59Z"}
    return CompositeFalsifier(
        falsifier_id="flagship-05-oct02-2026-standing-dissent-closing-test",
        logic="AND",
        description="Closing test of the October 2 standing dissent: both bars must clear for its case to collapse.",
        clauses=(
            FalsifierPredicate(
                metric_id=AUG_METRIC,
                comparator=">=",
                threshold="122000",
                baseline_value="133000",
                window_utc=dict(window),
                source_authority_domain="bls.gov",
                unit="jobs",
                description="August 2026 monthly change on its second and final monthly sample pass.",
                required_pass="second_final_pass",
            ),
            FalsifierPredicate(
                metric_id=SEP_METRIC,
                comparator=">=",
                threshold="30000",
                baseline_value="29000",
                window_utc=dict(window),
                source_authority_domain="bls.gov",
                unit="jobs",
                description="First monthly revision to the September 2026 change.",
                required_pass="first_revision_pass",
            ),
        ),
    )


def _record(metric_id: str, value: Decimal, raw: bytes, rel: str, observed_at: str, stage: str) -> EvidenceRecord:
    return EvidenceRecord(
        metric_id=metric_id,
        observed_value=value,
        sha256_evidence=_sha256(raw),
        source_url=DECLARED_SOURCE_URL,
        observed_at_utc=observed_at,
        observed_pass=stage,
        evidence_bytes=raw,
        evidence_path=rel,
    )


def _parity_check(
    spec: CompositeFalsifier, name: str, records: list[EvidenceRecord], expected: str, note: str
) -> dict:
    evaluation = evaluate_falsifier(spec, records, now_utc=EVALUATED_AT_UTC).to_dict()
    return {
        "name": name,
        "expected_verdict": expected,
        "verdict": evaluation["verdict"],
        "matches_expected": evaluation["verdict"] == expected,
        "margins": {item["metric_id"]: item["margin"] for item in evaluation["clause_results"]},
        "note": note,
        "evidence": [record.to_dict() for record in records],
        "evaluation": evaluation,
    }


def build_06b_counterfactual_matrix(repo_root: Path) -> dict:
    """Recompute the Flagship #6 Edition 2 counterfactual matrix from the sealed files.

    Args:
        repo_root: Repository checkout containing the sealed corpus and the Edition 2 draft.

    Returns:
        A deterministic JSON-serializable mapping with repository-relative paths only.
    """
    repo_root = Path(repo_root)
    raw = {rel: _read_bytes(repo_root, rel) for rel in (SEP_RELEASE_REL, OCT_RELEASE_REL, DISSENT_REL, DRAFT_REL)}
    sep_raw, oct_raw = raw[SEP_RELEASE_REL], raw[OCT_RELEASE_REL]
    sep_release = parse_bls_employment_situation(sep_raw.decode("utf-8"), expected_release_month=("SEPTEMBER", 2026))
    oct_release = parse_bls_employment_situation(oct_raw.decode("utf-8"), expected_release_month=("OCTOBER", 2026))
    august_first = sep_release.revisions[1]
    august_final, september_first = oct_release.revisions
    _require(august_first.month == "AUGUST" and august_final.month == "AUGUST", "August revision positions drifted")
    _require(september_first.month == "SEPTEMBER", "September revision position drifted")
    _require(august_final.previous == august_first.revised, "August revision chain is broken across releases")
    _require(september_first.previous == sep_release.headline_change, "September revision chain is broken")
    dissent_text = " ".join(raw[DISSENT_REL].decode("utf-8").split())
    _require(DISSENT_QUOTE in dissent_text, "Standing dissent no longer contains its closing test verbatim")

    spec = _dissent_falsifier()
    oct02_records = [
        _record(
            AUG_METRIC, august_first.revised, sep_raw, SEP_RELEASE_REL,
            sep_release.release_datetime_utc, "first_revision_pass",
        ),
        _record(SEP_METRIC, Decimal("0"), sep_raw, SEP_RELEASE_REL, sep_release.release_datetime_utc, "initial_print"),
    ]
    nov06_records = [
        _record(
            AUG_METRIC, august_final.revised, oct_raw, OCT_RELEASE_REL,
            oct_release.release_datetime_utc, "second_final_pass",
        ),
        _record(
            SEP_METRIC, september_first.delta, oct_raw, OCT_RELEASE_REL,
            oct_release.release_datetime_utc, "first_revision_pass",
        ),
    ]
    as_of = parse_utc_timestamp(EVALUATED_AT_UTC)
    corpus = {rel: raw[rel] for rel in (SEP_RELEASE_REL, OCT_RELEASE_REL)}
    for record in oct02_records + nov06_records:
        _require(
            record.evidence_bytes and record.evidence_bytes == corpus.get(record.evidence_path),
            f"Evidence record is not bound to sealed corpus bytes: {record.metric_id}",
        )
        _require(
            record.observed_at_utc is not None and parse_utc_timestamp(record.observed_at_utc) <= as_of,
            f"Evidence record has no observation time at or before the evaluation instant: {record.metric_id}",
        )

    parity = [
        _parity_check(
            spec, "oct02_control", oct02_records, "NO_NEW_EDITION_HELD",
            "August is only on its first revision. The October 2 release has no September revision, so its delta "
            "is recorded as 0 on the initial_print pass. Neither clause is on its required pass.",
        ),
        _parity_check(
            spec, "nov06_actual", nov06_records, "FALSIFIER_MET",
            "August is on its second and final pass and September on its first revision.",
        ),
    ]

    integrity_grid = evaluate_counterfactual_grid(
        spec,
        nov06_records,
        scenarios=(
            {"name": "withhold_usdl_26_1632", "withhold": True},
            {"name": "tampered_sha256_evidence", "overrides": {"*": {"sha256_evidence": "0" * 64}}},
            {"name": "spoofed_source_domain", "overrides": {"*": {"source_url": SPOOFED_SOURCE_URL}}},
            {"name": "pre_embargo_timestamp", "now_utc": PRE_EMBARGO_SCENARIO_UTC},
        ),
        now_utc=EVALUATED_AT_UTC,
    )

    draft_text = raw[DRAFT_REL].decode("utf-8")
    return {
        "schema_version": "m16s1.counterfactual_matrix.v1",
        "title": "Flagship #6 counterfactual matrix: the October 2 standing dissent's closing test",
        "evaluated_at_utc": EVALUATED_AT_UTC,
        "cost_usd": 0.0,
        "notices": {
            "sweeps": "Sweep rows are synthetic. They replace one observed value and keep the real evidence digest.",
            "provenance": "SHA-256 identifies the judged bytes. The source URL is declared, not proven.",
        },
        "sources": [{"path": rel, "sha256": _sha256(data)} for rel, data in raw.items()],
        "dissent_quote": DISSENT_QUOTE,
        "predicate_sha256": spec.predicate_sha256(),
        "falsifier": spec.to_dict(),
        "releases": {"oct02": sep_release.to_dict(), "nov06": oct_release.to_dict()},
        "parity_checks": parity,
        "sep_revision_sweep": evaluate_counterfactual_grid(
            spec, nov06_records, metric_id=SEP_METRIC, values=SEP_SWEEP_VALUES, now_utc=EVALUATED_AT_UTC
        ),
        "aug_final_level_sweep": evaluate_counterfactual_grid(
            spec, nov06_records, metric_id=AUG_METRIC, values=AUG_SWEEP_VALUES, now_utc=EVALUATED_AT_UTC
        ),
        "integrity_counterfactuals": {
            item["name"]: {key: item[key] for key in ("verdict", "reason_codes", "evaluation")}
            for item in integrity_grid["scenarios"]
        },
        "edition_2_closing_arithmetic_audit": {
            "draft_path": DRAFT_REL,
            "draft_sha256": _sha256(raw[DRAFT_REL]),
            "claims": [claim.to_dict() for claim in extract_delta_claims(draft_text)],
            "findings": [finding.to_dict() for finding in lint_draft_arithmetic(draft_text)],
        },
    }


def _matrix_json_text(matrix: dict) -> str:
    return json.dumps(matrix, indent=2, sort_keys=True, allow_nan=False) + "\n"


def _sweep_lines(title: str, sweep: dict) -> list[str]:
    lines = [
        f"## {title}",
        "",
        f"Swept metric: `{sweep['target_metric_id']}`. The other clause keeps its November 6 value.",
        "",
        "| Value | Composite verdict | Swept clause verdict | Margin |",
        "| ---: | --- | --- | ---: |",
    ]
    for row in sweep["sweep"]:
        lines.append(f"| {row['value']} | `{row['verdict']}` | `{row['clause_verdict']}` | {row['margin']} |")
    lines.append("")
    for boundary in sweep["flip_boundaries"]:
        lines.append(
            f"Flip boundary: `{boundary['held_value']}` holds and `{boundary['met_value']}` meets "
            f"(threshold `{boundary['threshold']}`)."
        )
    lines.append("")
    return lines


def render_06b_counterfactual_markdown(matrix: dict) -> str:
    """Render the counterfactual matrix as deterministic Markdown."""
    lines = [
        "# Counterfactual Matrix: Flagship #6",
        "",
        "Generated by `scripts/verify_m16_s1.py --generate-matrix`. Do not edit by hand.",
        "",
        f"- Fixed evaluation time: `{matrix['evaluated_at_utc']}`",
        f"- `predicate_sha256`: `{matrix['predicate_sha256']}`",
        f"- Logic: `{matrix['falsifier']['logic']}`",
        f"- {matrix['notices']['sweeps']}",
        f"- {matrix['notices']['provenance']}",
        "",
        "`FALSIFIER_MET` means the October 2 standing dissent's own test for abandoning its case was satisfied.",
        "",
        "## The test",
        "",
        f"> {matrix['dissent_quote']}",
        "",
        "| Metric | Comparator | Threshold | Required pass |",
        "| --- | --- | ---: | --- |",
    ]
    for clause in matrix["falsifier"]["clauses"]:
        lines.append(
            f"| `{clause['metric_id']}` | `{clause['comparator']}` | {clause['threshold']} | "
            f"`{clause['required_pass']}` |"
        )
    lines += ["", "## Sealed sources", "", "| Path | SHA-256 |", "| --- | --- |"]
    lines += [f"| `{item['path']}` | `{item['sha256']}` |" for item in matrix["sources"]]
    lines += [
        "",
        "## Parity checks",
        "",
        "| Check | Metric | Observed | Pass | Margin | Reason | Composite verdict |",
        "| --- | --- | ---: | --- | ---: | --- | --- |",
    ]
    for check in matrix["parity_checks"]:
        for record, clause in zip(check["evidence"], check["evaluation"]["clause_results"]):
            margin = "n/a" if clause["margin"] is None else clause["margin"]
            lines.append(
                f"| `{check['name']}` | `{record['metric_id']}` | {record['observed_value']} | "
                f"`{record['observed_pass']}` | {margin} | `{', '.join(clause['reason_codes'])}` | "
                f"`{check['verdict']}` |"
            )
    lines.append("")
    lines += [f"- `{check['name']}`: {check['note']}" for check in matrix["parity_checks"]]
    lines.append("")
    lines += _sweep_lines("September revision sweep", matrix["sep_revision_sweep"])
    lines += _sweep_lines("August final-level sweep", matrix["aug_final_level_sweep"])
    lines += [
        "## Integrity counterfactuals",
        "",
        "| Scenario | Verdict | Reason codes |",
        "| --- | --- | --- |",
    ]
    for name, outcome in sorted(matrix["integrity_counterfactuals"].items()):
        lines.append(f"| `{name}` | `{outcome['verdict']}` | `{', '.join(outcome['reason_codes'])}` |")
    audit = matrix["edition_2_closing_arithmetic_audit"]
    shortfalls = [
        item["shortfall"] for item in audit["findings"] if item["code"] == "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET"
    ]
    _require(shortfalls == [EXPECTED_EDITION_2_SHORTFALL], f"Refusing to render a drifted shortfall: {shortfalls}")
    lines += [
        "",
        "## Edition 2 closing arithmetic audit",
        "",
        "This audits the new falsifier that closes Edition 2, which is separate from the October 2 test above.",
        "The sealed draft is unchanged.",
        "",
        f"Draft: `{audit['draft_path']}` (SHA-256 `{audit['draft_sha256']}`)",
        "",
        "| Code | Severity | Finding |",
        "| --- | --- | --- |",
    ]
    lines += [f"| `{item['code']}` | {item['severity']} | {item['message']} |" for item in audit["findings"]]
    return "\n".join(lines) + "\n"


def generate_matrix(repo_root: Path = REPO_ROOT) -> dict:
    """Write the JSON matrix and its Markdown rendering into the checkout."""
    matrix = build_06b_counterfactual_matrix(repo_root)
    outputs = {
        MATRIX_JSON_REL: _matrix_json_text(matrix),
        MATRIX_MD_REL: render_06b_counterfactual_markdown(matrix),
    }
    for rel, text in outputs.items():
        path = repo_root / rel
        _require(not path.is_symlink(), f"Refusing to write through a symlink: {rel}")
        path.write_bytes(text.encode("utf-8"))
    return {rel: _sha256(text.encode("utf-8")) for rel, text in outputs.items()}


def verify_falsifier_parity(matrix: dict) -> dict:
    """Check that the typed evaluator reaches the decisions in the sealed editorial record."""
    digests = {item["path"]: item["sha256"] for item in matrix["sources"]}
    for rel, expected in EXPECTED_SOURCE_SHA256.items():
        _require(digests.get(rel) == expected, f"Sealed source drifted: {rel}")
    checks = {item["name"]: item for item in matrix["parity_checks"]}
    _require(checks["oct02_control"]["verdict"] == "NO_NEW_EDITION_HELD", "October 2 control did not hold")
    _require(checks["nov06_actual"]["verdict"] == "FALSIFIER_MET", "November 6 evidence did not meet the test")
    margins = checks["nov06_actual"]["margins"]
    _require(margins == {AUG_METRIC: "64000", SEP_METRIC: "1000"}, f"November 6 margins drifted: {margins}")
    draft = _read_bytes(REPO_ROOT, DRAFT_REL).decode("utf-8")
    for phrase in ("I retract that thesis", "by 64,000 payroll jobs", "revision hurdle by 1,000"):
        _require(phrase in draft, f"Edition 2 record is missing: {phrase}")
    return {
        "oct02_control": checks["oct02_control"]["verdict"],
        "nov06_actual": checks["nov06_actual"]["verdict"],
        "nov06_margins": margins,
        "predicate_sha256": matrix["predicate_sha256"],
    }


def verify_counterfactual_matrix(matrix: dict) -> dict:
    """Check flip boundaries and that both committed matrix files equal a fresh recomputation."""
    flips = {}
    for key, held, met in (("sep_revision_sweep", "29000", "30000"), ("aug_final_level_sweep", "121000", "122000")):
        boundaries = matrix[key]["flip_boundaries"]
        found = [(item["held_value"], item["met_value"]) for item in boundaries]
        _require(found == [(held, met)], f"{key} flip boundary drifted: {found}")
        flips[key] = {"held_value": held, "met_value": met}
    for key, actual in (("sep_revision_sweep", "31000"), ("aug_final_level_sweep", "186000")):
        verdicts = {row["value"]: row["verdict"] for row in matrix[key]["sweep"]}
        _require(verdicts.get(actual) == "FALSIFIER_MET", f"{key} actual value did not meet the test")
    outcomes = matrix["integrity_counterfactuals"]
    _require(set(outcomes) == set(EXPECTED_INTEGRITY), f"Integrity scenarios drifted: {sorted(outcomes)}")
    for name, (verdict, reason) in EXPECTED_INTEGRITY.items():
        got = (outcomes[name]["verdict"], outcomes[name]["reason_codes"])
        _require(got == (verdict, [reason]), f"Integrity scenario {name} drifted: {got}")

    for rel in (MATRIX_JSON_REL, MATRIX_MD_REL):
        _require((REPO_ROOT / rel).is_file(), f"Missing {rel}; run scripts/verify_m16_s1.py --generate-matrix")
    committed_json = _read_bytes(REPO_ROOT, MATRIX_JSON_REL)
    _require(strict_json(committed_json) == matrix, f"{MATRIX_JSON_REL} differs from a fresh recomputation")
    _require(committed_json == _matrix_json_text(matrix).encode("utf-8"), f"{MATRIX_JSON_REL} is not canonical")
    committed_md = _read_bytes(REPO_ROOT, MATRIX_MD_REL)
    _require(
        committed_md == render_06b_counterfactual_markdown(matrix).encode("utf-8"),
        f"{MATRIX_MD_REL} differs from a fresh render",
    )
    return {
        "exact_recompute_match": True,
        "flip_boundaries": flips,
        "integrity_verdicts": {name: outcomes[name]["verdict"] for name in sorted(outcomes)},
        "matrix_json_sha256": _sha256(committed_json),
        "matrix_markdown_sha256": _sha256(committed_md),
    }


def verify_arithmetic_lint(matrix: dict) -> dict:
    """Check that the linter catches the Edition 2 defects and verifies the new bet brief's claims."""
    findings = matrix["edition_2_closing_arithmetic_audit"]["findings"]
    codes = sorted(item["code"] for item in findings)
    _require(codes == EXPECTED_AUDIT_CODES, f"Edition 2 arithmetic findings drifted: {codes}")
    insufficient = next(item for item in findings if item["code"] == "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET")
    expected = {
        "baseline_value": "165000", "claimed_delta": "-85000", "post_delta_value": "80000",
        "target_threshold": "48000", "required_delta": "-118000", "shortfall": EXPECTED_EDITION_2_SHORTFALL,
    }
    got = {key: insufficient[key] for key in expected}
    _require(got == expected, f"Edition 2 shortfall arithmetic drifted: {got}")

    brief = _read_bytes(REPO_ROOT, BET_MD_REL).decode("utf-8")
    bet_findings = lint_draft_arithmetic(brief)
    _require(not bet_findings, f"Bet brief has arithmetic findings: {[item.code for item in bet_findings]}")
    # An empty finding list proves nothing unless the claims were actually read and checked.
    claims = extract_delta_claims(brief)
    _require(all(claim.checked for claim in claims), "Bet brief has an unchecked arithmetic claim")
    read = sorted(
        (claim.target_period, decimal_str(claim.claimed_delta), claim.target_comparator,
         decimal_str(claim.target_threshold), decimal_str(claim.baseline_value))
        for claim in claims
    )
    wanted = [
        ("2026-09", "-31000", "<=", "29000", "60000"),
        ("2026-10", "-118000", "<=", "47000", "165000"),
    ]
    _require(read == wanted, f"Bet brief claims drifted: {read}")
    return {"edition_2_finding_codes": codes, "bet_brief_findings": 0, "bet_brief_checked_claims": len(claims)}


def load_verify_bet(repo_root: Path = REPO_ROOT) -> ModuleType:
    """Import the standalone bet verifier from its showcase directory."""
    spec = importlib.util.spec_from_file_location("m16_dec4_verify_bet", repo_root / VERIFY_BET_REL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _synthetic_revision(previous: int, delta: int) -> str:
    if delta == 0:
        return f"was unrevised at {previous:+,}"
    direction = "up" if delta > 0 else "down"
    return f"was revised {direction} by {abs(delta):,}, from {previous:+,} to {previous + delta:+,}"


def synthetic_november_release(september_delta: int, october_delta: int) -> str:
    """Build a clearly labeled synthetic November 2026 release for offline branch testing.

    It carries the identity fields the bet verifier requires. The USDL number, headline, and revisions are
    invented, and the first line says so.
    """
    combined = september_delta + october_delta
    if combined == 0:
        comparison = "the same as"
    else:
        comparison = f"{abs(combined):,} {'higher' if combined > 0 else 'lower'} than"
    return (
        "SYNTHETIC TEST FIXTURE - NOT A BLS RELEASE\n\n"
        "Transmission of material in this news release is embargoed until\n"
        "8:30 a.m. (ET) Friday, December 4, 2026\n\n"
        "USDL-26-0000\n\n"
        "THE EMPLOYMENT SITUATION — NOVEMBER 2026\n"
        "Total nonfarm payroll employment rose by 50,000 in November, the U.S. Bureau of Labor Statistics\n"
        "reported today.\n\n"
        "The change in total nonfarm payroll employment for September "
        f"{_synthetic_revision(60000, september_delta)}, and the change for October "
        f"{_synthetic_revision(165000, october_delta)}. With these revisions, employment in September and "
        f"October combined is {comparison} previously reported.\n"
    )


def _verify_bet_document() -> None:
    document = strict_json(_read_bytes(REPO_ROOT, BET_JSON_REL))
    computed = CompositeFalsifier.from_dict(document).predicate_sha256()
    _require(computed == EXPECTED_BET_PREDICATE_SHA256, f"Bet predicate drifted: {computed}")
    _require(document.get("predicate_sha256") == computed, "bet_falsifier.json stored hash does not match")
    oct_raw = _read_bytes(REPO_ROOT, OCT_RELEASE_REL)
    baseline = EXPECTED_SOURCE_SHA256[OCT_RELEASE_REL]
    _require(_sha256(oct_raw) == baseline, "Prior baseline release drifted")
    _require(document["prior_baseline_evidence_sha256"] == baseline, "Bet prior baseline digest mismatch")
    citation = document["schedule_citation"]
    _require(citation["source_path"] == OCT_RELEASE_REL and citation["sha256"] == baseline, "Citation drifted")
    # Split on newlines only: str.splitlines() also breaks on form feeds, which would shift line numbers.
    cited = " ".join(" ".join(oct_raw.decode("utf-8").split("\n")[152:154]).split())
    _require(citation["lines"] == "153-154" and cited == citation["quote"], f"Schedule citation mismatch: {cited}")
    brief = _read_bytes(REPO_ROOT, BET_MD_REL).decode("utf-8")
    _require(computed in brief and baseline in brief, "Bet brief does not pin both digests")


def verify_dec4_live_bet() -> dict:
    """Check the bet's hash lock and exercise every verdict offline, in memory."""
    _verify_bet_document()
    module = load_verify_bet()
    _require(
        module.REGISTERED_BET_PREDICATE_SHA256 == EXPECTED_BET_PREDICATE_SHA256,
        "verify_bet.py pins a different predicate digest",
    )
    network_calls: list[str] = []

    def forbidden(*args: object) -> None:
        network_calls.append("called")
        raise AssertionError("Network access attempted during offline verification")

    # Pin this freshly loaded module's clock, so the check stays offline and deterministic after December 4.
    module._real_utc_now = lambda: parse_utc_timestamp(PRE_EMBARGO_BET_UTC)
    pending = module.verify_bet(live=True, use_gather=True, fetcher=forbidden, gatherer=forbidden)
    _require(pending["verdict"] == "PRE_EMBARGO_PENDING", f"Pre-embargo verdict: {pending['verdict']}")
    _require(pending["network_fetch_attempted"] is False, "Pre-embargo network attempt")
    overridden = module.verify_bet(
        as_of=POST_EMBARGO_BET_UTC, live=True, use_gather=True, fetcher=forbidden, gatherer=forbidden
    )
    _require(
        overridden["reason_codes"] == ["AS_OF_FORBIDDEN_WITH_LIVE"]
        and overridden["network_fetch_attempted"] is False,
        f"--as-of was not refused in live mode: {overridden['reason_codes']}",
    )
    _require(not network_calls, "Network access attempted during offline verification")

    # No --live here: after December 4 that would reach the real network.
    completed = subprocess.run(
        [
            sys.executable, "-I", "-B", str(REPO_ROOT / VERIFY_BET_REL),
            "--as-of", REGISTRATION_REPLAY_UTC, "--json",
        ],
        cwd=REPO_ROOT.anchor, capture_output=True, text=True, timeout=60, check=False,
    )
    _require(completed.returncode == 0, f"verify_bet.py exited {completed.returncode}: {completed.stderr}")
    receipt = json.loads(completed.stdout)
    _require(
        receipt["verdict"] == "PRE_EMBARGO_PENDING"
        and receipt["predicate_sha256"] == EXPECTED_BET_PREDICATE_SHA256
        and receipt["network_fetch_attempted"] is False
        and receipt["cost_usd"] == 0.0,
        f"Isolated pre-embargo receipt drifted: {receipt['verdict']}",
    )

    outcomes = {"pre_embargo": pending["verdict"]}
    cases = (
        ("post_embargo_hold", synthetic_november_release(-30000, -117000).encode("utf-8"), "NO_NEW_EDITION_HELD"),
        ("clause_1_trigger", synthetic_november_release(-31000, 0).encode("utf-8"), "FALSIFIER_MET"),
        ("clause_2_trigger", synthetic_november_release(0, -118000).encode("utf-8"), "FALSIFIER_MET"),
        ("wrong_month_october", _read_bytes(REPO_ROOT, OCT_RELEASE_REL), "DATA_INVALID"),
    )
    for name, data, expected in cases:
        result = module.evaluate_bet_release_bytes(data, as_of_utc=POST_EMBARGO_BET_UTC, simulate=True)
        _require(result["verdict"] == expected, f"{name}: {result['verdict']} {result['reason_codes']}")
        _require(
            result["provenance_mode"] == "offline_simulation"
            and result["definitive_judgment"] is False
            and result["evidence_authenticated"] is False,
            f"{name}: a simulation was not marked as non-definitive",
        )
        if name == "wrong_month_october":
            _require(result["reason_codes"] == ["RELEASE_MONTH_MISMATCH"], f"{name}: {result['reason_codes']}")
        outcomes[name] = result["verdict"]

    fixture = cases[0][1]
    refusals = {
        "UNAUTHENTICATED_LOCAL_FILE": {},
        "EXPECTED_SHA256_MISMATCH": {"expected_sha256": "0" * 64},
        "REGISTERED_PREDICATE_HASH_MISMATCH": {"simulate": True, "expected_predicate_sha256": "0" * 64},
    }
    for reason, options in refusals.items():
        result = module.evaluate_bet_release_bytes(fixture, as_of_utc=POST_EMBARGO_BET_UTC, **options)
        _require(
            result["verdict"] == "DATA_INVALID"
            and result["reason_codes"] == [reason]
            and result["definitive_judgment"] is False,
            f"Fail-closed check drifted for {reason}: {result['verdict']} {result['reason_codes']}",
        )
    return {
        "predicate_sha256": EXPECTED_BET_PREDICATE_SHA256,
        "hash_lock_verified": True,
        "synthetic_fixtures_only": True,
        "outcomes": outcomes,
        "fail_closed_checks": ["AS_OF_FORBIDDEN_WITH_LIVE", *refusals],
    }


def verify_hygiene() -> dict:
    """Check every M16-S1 artifact for temporary-directory paths and secret-shaped text."""
    needle = "/" + "tmp" + "/"
    for rel in HYGIENE_ARTIFACTS:
        text = _read_bytes(REPO_ROOT, rel).decode("utf-8")
        _require(needle not in text, f"Temporary-directory path leaked in {rel}")
        _require(not has_secret_text(text), f"Potential secret token in {rel}")
    return {"artifacts_scanned": len(HYGIENE_ARTIFACTS), "tmp_path_leaks": 0, "secret_hits": 0}


def run_verification() -> dict:
    """Run every check without writing into the checkout."""
    matrix = build_06b_counterfactual_matrix(REPO_ROOT)
    return {
        "falsifier_parity": verify_falsifier_parity(matrix),
        "counterfactual_matrix": verify_counterfactual_matrix(matrix),
        "arithmetic_lint": verify_arithmetic_lint(matrix),
        "dec4_live_bet": verify_dec4_live_bet(),
        "hygiene": verify_hygiene(),
    }


def main(argv: list[str] | None = None) -> int:
    """Run the command-line verifier."""
    parser = argparse.ArgumentParser(description="Offline $0.00 verifier for Milestone 16 Slice 1.")
    parser.add_argument("--offline", action="store_true", help="Run strictly offline at $0.00 (the only mode).")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout.")
    parser.add_argument("--generate-matrix", action="store_true", help="Rewrite the committed matrix files.")
    args = parser.parse_args(argv)

    started = time.monotonic()
    summary: dict = {"ok": True, "milestone": "M16-S1", "offline": True, "cost_usd": 0.0}
    try:
        if args.generate_matrix:
            summary["generated"] = generate_matrix(REPO_ROOT)
        else:
            summary.update(run_verification())
    except Exception as exc:  # An unexpected traceback would print host paths, so every failure is reported here.
        summary.update(ok=False, error=_sanitize_error(f"{type(exc).__name__}: {exc}"))
    summary["elapsed_seconds"] = round(time.monotonic() - started, 3)

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif not summary["ok"]:
        print(f"M16-S1 VERIFY FAIL: {summary['error']}")
    elif args.generate_matrix:
        print("M16-S1 MATRIX GENERATED: " + ", ".join(sorted(summary["generated"])))
    else:
        print(
            "M16-S1 VERIFY PASS · parity held->met · exact matrix recompute · 2/2 Edition 2 arithmetic defects · "
            f"December 4 bet hash locked · $0.00 · {summary['elapsed_seconds']}s"
        )
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
