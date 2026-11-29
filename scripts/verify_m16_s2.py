#!/usr/bin/env python3
"""Offline $0.00 cryptographic & replay verifier for Milestone 16 Slice 2
(Flagship #7: USDA-2025-0008 docket reversal in 07-usda-docket-reversal).

Runs under `python3 -I scripts/verify_m16_s2.py --offline --json` from ANY working
directory with zero API keys, zero network calls, and zero writes into the repository checkout.
Every check fails closed with AssertionError.

Trust boundary: all hashes and hash chains here are unkeyed and committed beside the artifacts
they cover. They detect drift and partial edits, not a coordinated rewrite of the whole showcase;
anchoring against that comes from version control.

This script's own reads of showcase files go through an O_NOFOLLOW descriptor walk that checks the
file type on the opened descriptor, and files staged into temp directories are copied from those
reads. Where a check both hashes and parses a file, it uses the bytes from one read. The library
checks it calls (packet verification, redline, publish, replay) open their inputs themselves, so
``main`` runs every check against a private snapshot written from the bytes that passed the manifest
check. No library check is handed a path into the live showcase. The one live read after that check,
apart from the closing re-verification, is the 06b lessons ledger: it sits outside this showcase and
is read once, through the same no-follow reader, only to compare bytes.
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import hashlib
import json
import math
import os
import re
import sys
import tempfile
import time
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier._brand_assets import ZC_SEAL_DATA_URI, zc_seal_png_bytes  # noqa: E402
from frontier._files import canonical_json, directory_fd, read_file, safe_component, strict_json  # noqa: E402
from frontier.config import FrontierConfig  # noqa: E402
from frontier.freshness import check_packet_freshness  # noqa: E402
from frontier.learning import verify_lessons_chain  # noqa: E402
from frontier.memory import EditorialMemory  # noqa: E402
from frontier.pipeline import FrontierPipeline, verify_packet  # noqa: E402
from frontier.publish import publish_packets  # noqa: E402
from frontier.redline import run_redline, verify_claims_lock  # noqa: E402
from frontier.research.docket import (  # noqa: E402
    RECEIPT_SCHEMA_VERSION,
    SOURCE_BACKEND,
    VERDICT_HOLD,
    VERDICT_INSUFFICIENT,
    VERDICT_MET,
    DocketCommitment,
    evaluate_docket_falsifier,
    evaluation_to_dict,
    parse_federal_register_filing,
    validate_pinned_fr_url,
)
from frontier.safety.audit import has_secret_text, verify_audit_log  # noqa: E402
from frontier.voice import scaffold_leak_spans  # noqa: E402

SHOWCASE_DIR = REPO_ROOT / "examples" / "showcase"
F7_DIR = SHOWCASE_DIR / "07-usda-docket-reversal"
F6B_LESSONS = SHOWCASE_DIR / "06b-bls-dissent-self-learned" / "editorial_lessons.jsonl"
F7_RUN_ID = "flagship-07-usda-docket-reversal"
F7_AS_OF_UTC = "2025-07-21T23:59:59Z"
F7_BUDGET_CAP_USD = 1.50
SNAPSHOT_SHOWCASE_PARENT = "examples/showcase"
SNAPSHOT_MARKER = b'[project]\nname = "verify-m16-s2-snapshot"\n'

MANIFEST_NAME = "MANIFEST.sha256"
SOURCE_MANIFEST_NAME = "SOURCE_MANIFEST.sha256"
# Files each source directory may hold beyond its own SOURCE_MANIFEST (still covered by MANIFEST.sha256).
SOURCE_DIR_EXTRAS = {
    "corpus": frozenset(),
    "controls": frozenset({"baseline_advisory_2025_07_03.md"}),
    "gather_fedreg": frozenset(),
}
# VERIFY.json (section, key) -> showcase file whose SHA-256 it pins.
VERIFY_FILE_PINS = {
    ("blind_cold_read", "cold_read_md_sha256"): "COLD_READ_REVIEW.md",
    ("broadsheet_publish", "claim_diff_sha256"): "claim_diff.json",
    ("broadsheet_publish", "claims_lock_sha256"): "draft.claims.lock",
    ("broadsheet_publish", "redline_html_sha256"): "redline.html",
    ("broadsheet_publish", "redline_report_sha256"): "redline_report.json",
    ("cross_domain_learning_transfer", "lessons_sha256"): "editorial_lessons.jsonl",
    ("pipeline_and_spend", "article_html_sha256"): "article.html",
    ("pipeline_and_spend", "article_md_sha256"): "article.md",
    ("pipeline_and_spend", "neutral_brief_sha256"): "NEUTRAL_BRIEF.txt",
    ("pipeline_and_spend", "replay_sha256"): "replay.jsonl",
    ("pipeline_and_spend", "site_index_html_sha256"): "site/index.html",
    ("pipeline_and_spend", "spend_ledger_sha256"): "spend_ledger.jsonl",
    ("stock_frontier_gather", "manifest_sha256"): "gather_fedreg/SOURCE_MANIFEST.sha256",
    ("stock_frontier_gather", "receipt_sha256"): "gather_fedreg/GATHER_RECEIPT.json",
}

FILING_PATHS = {
    "2025-12326": "corpus/01_fr_2025_12326_usda_2025_0008_interim_final_rule.md",
    "2025-13505": "corpus/02_fr_2025_13505_usda_2025_0008_technical_correction.md",
    "2025-13664": "corpus/03_fr_2025_13664_usda_2025_0008_deadline_correction.md",
    "2025-13677": "controls/01_fr_2025_13677_epa_wrong_docket_correction.md",
}
# (directory holding the receipt's Markdown files, receipt path), in VERIFY.json document order.
PINNED_RECEIPTS = (
    ("corpus", "GATHER_RECEIPT.json"),
    ("controls", "controls/GATHER_RECEIPT.json"),
)
# case key -> (summary label, as_of_date, filing numbers, require_candidate_filing, expected verdict)
MATRIX_CASES = {
    "control_1_same_docket_technical_correction_2025_07_18": (
        "control_1", "2025-07-18", ("2025-12326", "2025-13505", "2025-13664"), False, VERDICT_HOLD,
    ),
    "control_2_same_day_wrong_docket_epa_2025_07_21": (
        "control_2", "2025-07-21", ("2025-12326", "2025-13677"), False, VERDICT_HOLD,
    ),
    "counterfactual_3_withheld_primary_filing": (
        "counterfactual_3", "2025-07-21", ("2025-12326",), True, VERDICT_INSUFFICIENT,
    ),
    "post_action_4_same_docket_deadline_correction_2025_07_21": (
        "post_action_4", "2025-07-21", ("2025-12326", "2025-13505", "2025-13664"), False, VERDICT_MET,
    ),
}

PULITZER_REDLINE_KINDS = frozenset(
    {
        "PHANTOM_ACTOR_ATTRIBUTION",
        "SPLICED_SOURCE_ATTRIBUTION",
        "OMITTED_INTERMEDIATE_EDITION",
        "SCOPE_OR_WINDOW_MISMATCH",
        "OVERLOADED_OPENING_CADENCE",
    }
)
# frontier.redline currently emits UNSOURCED_NUMERIC_ASSERTION, QUOTE_UNSOURCED, and QUOTE_DRIFTED for
# unsupported material; the other names are also banned so they cannot appear unnoticed later.
EVIDENCE_REDLINE_KINDS = frozenset(
    {
        "SELF_CITATION_NUMERIC_EVIDENCE",
        "UNSUPPORTED_CLAIM",
        "UNSOURCED_NUMBER",
        "CITATION_NOT_FOUND",
        "UNSOURCED_NUMERIC_ASSERTION",
        "QUOTE_UNSOURCED",
        "QUOTE_DRIFTED",
    }
)

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_COLD_READ_VERDICT_RE = re.compile(r"^\*\*Verdict:?[ \t]+`([A-Z][A-Z_]*)`\*\*[ \t]*$", re.MULTILINE)
_COLD_READ_OVERALL_RE = re.compile(
    r"^\|[ \t]*\*\*Overall\b[^|\n]*\*\*[ \t]*\|[ \t]*\*\*(\d{1,2}(?:\.\d+)?)/10\*\*[ \t]*\|[ \t]*$",
    re.MULTILINE,
)


def _fail_closed(check):
    """Surface any unexpected error inside a check as AssertionError."""
    @functools.wraps(check)
    def wrapper(*args, **kwargs):
        try:
            return check(*args, **kwargs)
        except AssertionError:
            raise
        except Exception as exc:
            raise AssertionError(f"{check.__name__} failed closed: {type(exc).__name__}: {exc}") from exc

    return wrapper


def _require(condition: object, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _read_optional_bytes(path: Path) -> bytes | None:
    """Read a regular file without following any symlink in its path; None when it does not exist."""
    try:
        with read_file(Path(path)) as handle:
            return handle.read()
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise AssertionError(f"Expected non-symlink regular file: {path} ({type(exc).__name__})") from exc


def _read_bytes(path: Path) -> bytes:
    data = _read_optional_bytes(path)
    _require(data is not None, f"Expected non-symlink regular file: {path} (missing)")
    return data


def _read_text(path: Path) -> str:
    return _read_bytes(path).decode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _copy_file(source: Path, destination: Path) -> None:
    """Stage a showcase file into a private temp directory through the no-follow reader."""
    destination.write_bytes(_read_bytes(source))


def _assert_no_tmp_or_secrets(text: str, label: str) -> None:
    if "/tmp/" in text:
        raise AssertionError(f"Leaked /tmp/ path found in {label}")
    if has_secret_text(text):
        raise AssertionError(f"Potential secret token found in {label}")


def _load_json(path: Path) -> dict:
    loaded = strict_json(_read_bytes(path))
    _require(isinstance(loaded, dict), f"{path.name} must be a JSON object")
    return loaded


def _list_regular_files(root: Path) -> dict[str, Path]:
    """Map relative POSIX path to file, rejecting symlinks and special files anywhere under root.

    Each directory is listed through a descriptor opened relative to its parent with O_NOFOLLOW.
    """
    found: dict[str, Path] = {}

    def walk(fd: int, prefix: str) -> None:
        with os.scandir(fd) as entries:
            listing = sorted(
                (e.name, e.is_symlink(), e.is_dir(follow_symlinks=False), e.is_file(follow_symlinks=False))
                for e in entries
            )
        for name, is_link, is_dir, is_file in listing:
            rel = f"{prefix}{name}"
            _require(not is_link, f"Symlink prohibited in showcase: {rel}")
            if is_dir:
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    walk(child, f"{rel}/")
                finally:
                    os.close(child)
            else:
                _require(is_file, f"Special file prohibited in showcase: {rel}")
                found[rel] = root / rel

    try:
        with directory_fd(root) as root_fd:
            walk(root_fd, "")
    except (OSError, ValueError) as exc:
        raise AssertionError(f"Expected non-symlink directory: {root} ({type(exc).__name__})") from exc
    return found


def _copy_tree(source: Path, destination: Path) -> None:
    destination.mkdir()
    for rel, path in _list_regular_files(source).items():
        target = destination / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        _copy_file(path, target)


def _parse_manifest(data: bytes, name: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line_no, line in enumerate(data.decode("utf-8").splitlines(), 1):
        digest, separator, rel = line.partition("  ")
        _require(separator and _SHA256_RE.fullmatch(digest), f"Malformed {name} line {line_no}")
        pure = PurePosixPath(rel)
        _require(
            rel not in ("", ".") and "\\" not in rel and not pure.is_absolute()
            and ".." not in pure.parts and pure.as_posix() == rel,
            f"Unsafe path in {name} line {line_no}: {rel!r}",
        )
        _require(rel not in entries, f"Duplicate path in {name}: {rel}")
        entries[rel] = digest
    _require(entries, f"{name} is empty")
    return entries


def _verify_listed_files(entries: dict[str, str], digests: dict[str, str], label: str) -> None:
    for rel, digest in sorted(entries.items()):
        _require(rel in digests, f"{label} lists a missing file: {rel}")
        _require(digests[rel] == digest, f"{label} SHA-256 mismatch: {rel}")


def _parse_header_block(text: str, label: str) -> tuple[str, dict[str, str]]:
    """Return the title and the contiguous ``Key: value`` block of a rendered filing."""
    lines = text.split("\n")
    _require(len(lines) > 2 and lines[0].startswith("# ") and lines[1] == "", f"{label} lacks a title block")
    headers: dict[str, str] = {}
    for line in lines[2:]:
        if not line:
            break
        key, separator, value = line.partition(": ")
        _require(separator and key not in headers, f"{label} has a malformed or duplicate header: {line!r}")
        headers[key] = value
    return lines[0].removeprefix("# "), headers


def _reconcile_provenance(showcase_dir: Path, verify_doc: dict) -> dict[str, tuple[str, str]]:
    """Reconcile VERIFY.json, both gather receipts, and each filing's headers and bytes.

    Returns ``{document_number: (markdown_text, verified_sha256)}``, where the text is decoded from
    the same bytes that were hashed.
    """
    receipted: list[tuple[str, dict]] = []
    receipt_records: dict[str, list[dict]] = {}
    for subdir, receipt_rel in PINNED_RECEIPTS:
        receipt = _load_json(showcase_dir / receipt_rel)
        records = receipt["documents"]
        _require(
            receipt["schema_version"] == RECEIPT_SCHEMA_VERSION and receipt["backend"] == SOURCE_BACKEND,
            f"{receipt_rel} has an unexpected schema or backend",
        )
        _require(
            type(receipt["admitted_count"]) is int and receipt["admitted_count"] == len(records),
            f"{receipt_rel} admitted_count does not match its documents",
        )
        receipted.extend((subdir, record) for record in records)
        receipt_records[receipt_rel] = records

    documents = verify_doc["federal_register_documents"]
    # Canonical bytes compare every field exactly, including types such as 200 against 200.0.
    _require(
        canonical_json([record for _, record in receipted]) == canonical_json(documents),
        "VERIFY.json federal_register_documents differs from the two GATHER_RECEIPT.json files",
    )
    _require(
        sorted(record["document_number"] for record in documents) == sorted(FILING_PATHS),
        "VERIFY.json federal_register_documents must name exactly the 4 pinned filings",
    )
    for source, records in (
        *((receipt_rel, receipt_records[receipt_rel]) for _, receipt_rel in PINNED_RECEIPTS),
        ("VERIFY.json federal_register_documents", documents),
    ):
        for record in records:
            number = record["document_number"]
            try:
                validate_pinned_fr_url(record.get("body_html_url"), number, label="body_html_url")
            except ValueError as exc:
                raise AssertionError(f"{source} filing {number}: {exc}") from None

    source_manifests = {
        subdir: _parse_manifest(
            _read_bytes(showcase_dir / subdir / SOURCE_MANIFEST_NAME), f"{subdir}/{SOURCE_MANIFEST_NAME}",
        )
        for subdir, _ in PINNED_RECEIPTS
    }
    verified: dict[str, tuple[str, str]] = {}
    for subdir, record in receipted:
        number = record["document_number"]
        filename = safe_component(record["rel_path"])
        rel = f"{subdir}/{filename}"
        _require(rel == FILING_PATHS[number], f"Filing {number} receipt path {rel} is not the pinned path")
        data = _read_bytes(showcase_dir / rel)
        digest = _sha256(data)
        _require(record["sha256"] == digest, f"Filing {number} sha256 differs from the file on disk")
        _require(
            source_manifests[subdir].get(filename) == digest,
            f"Filing {number} sha256 differs from {subdir}/{SOURCE_MANIFEST_NAME}",
        )
        _require(
            type(record["http_status"]) is int and record["http_status"] == 200,
            f"Filing {number} http_status is not 200",
        )
        for key in ("raw_api_sha256", "raw_body_html_sha256"):
            _require(_SHA256_RE.fullmatch(record[key]), f"Filing {number} {key} is not a SHA-256 digest")
        _require(
            record["api_url"] == f"https://www.federalregister.gov/api/v1/documents/{number}.json",
            f"Filing {number} api_url is not the pinned API URL",
        )
        _require(record["source_backend"] == SOURCE_BACKEND, f"Filing {number} has an unexpected backend")
        _require(record["taint"] == "external_web_untrusted", f"Filing {number} lost its taint label")

        text = data.decode("utf-8")
        title, headers = _parse_header_block(text, rel)
        expected = {
            "Published": f"{record['publication_date']}T00:00:00Z",
            "Source-URL": record["html_url"],
            "Source-Backend": record["source_backend"],
            "Acquired-At": record["acquired_at"],
            "Origin-ID": record["origin_id"],
            "Document-Number": number,
            "Docket-ID": record["docket_ids"][0],
            "Docket-IDs": ", ".join(record["docket_ids"]),
            "FR-Citation": record["citation"],
            "FR-Action": record["action"],
            "FR-Dates": record["dates_caption"],
            "RIN": record["rin"],
            "HTTP-Status": str(record["http_status"]),
            "Raw-API-SHA256": record["raw_api_sha256"],
            "Raw-Body-HTML-SHA256": record["raw_body_html_sha256"],
            "Taint": record["taint"],
        }
        drift = sorted(key for key in set(headers) | set(expected) if headers.get(key) != expected.get(key))
        _require(not drift, f"Filing {number} Markdown header drift: {drift}")
        _require(title == record["title"], f"Filing {number} title drift")
        verified[number] = (text, digest)
    return verified


def _verify_cold_read(review: str, cold_read: dict) -> tuple[str, float]:
    """Require VERIFY.json to report the verdict and overall score the review itself states."""
    verdicts = _COLD_READ_VERDICT_RE.findall(review)
    _require(len(verdicts) == 1, f"COLD_READ_REVIEW.md must state exactly one verdict, found {verdicts}")
    _require(
        verdicts[0] == cold_read["verdict"],
        f"cold-read verdict mismatch: review {verdicts[0]!r} != VERIFY.json {cold_read['verdict']!r}",
    )
    scores = _COLD_READ_OVERALL_RE.findall(review)
    _require(len(scores) == 1, f"COLD_READ_REVIEW.md must state exactly one overall score, found {scores}")
    recorded = cold_read["overall_score"]
    _require(
        type(recorded) in (int, float) and float(scores[0]) == recorded,
        f"cold-read overall score mismatch: review {scores[0]} != VERIFY.json {recorded!r}",
    )
    return verdicts[0], float(scores[0])


@_fail_closed
def verify_manifest_and_hygiene(showcase_dir: Path = F7_DIR) -> dict:
    """Check hashes and hygiene; ``verified_bytes`` maps each relative path to the bytes checked."""
    showcase_dir = Path(showcase_dir).absolute()
    files = _list_regular_files(showcase_dir)
    # One snapshot: hashing, manifest parsing, VERIFY.json, and the hygiene scan see the same bytes.
    contents = {rel: _read_bytes(path) for rel, path in sorted(files.items())}
    digests = {rel: _sha256(data) for rel, data in contents.items()}
    _require(MANIFEST_NAME in contents, f"Missing or symlinked manifest: {MANIFEST_NAME}")
    manifest = _parse_manifest(contents[MANIFEST_NAME], MANIFEST_NAME)
    _require(MANIFEST_NAME not in manifest, f"{MANIFEST_NAME} must not list itself")
    unlisted = sorted(set(files) - set(manifest) - {MANIFEST_NAME})
    _require(not unlisted, f"Unlisted file(s) in showcase: {unlisted}")
    _verify_listed_files(manifest, digests, MANIFEST_NAME)

    for subdir, extras in SOURCE_DIR_EXTRAS.items():
        label = f"{subdir}/{SOURCE_MANIFEST_NAME}"
        prefix = f"{subdir}/"
        sub_digests = {rel.removeprefix(prefix): digest for rel, digest in digests.items() if rel.startswith(prefix)}
        _require(SOURCE_MANIFEST_NAME in sub_digests, f"Missing or symlinked manifest: {label}")
        sub_manifest = _parse_manifest(contents[prefix + SOURCE_MANIFEST_NAME], label)
        _verify_listed_files(sub_manifest, sub_digests, label)
        stray = sorted(set(sub_digests) - set(sub_manifest) - {SOURCE_MANIFEST_NAME} - extras)
        _require(not stray, f"{label} does not cover: {stray}")
        for number, rel in FILING_PATHS.items():
            if rel.startswith(f"{subdir}/"):
                _require(rel.removeprefix(f"{subdir}/") in sub_manifest, f"{label} omits filing {number}")

    _require("VERIFY.json" in contents, "Missing VERIFY.json")
    verify_doc = strict_json(contents["VERIFY.json"])
    for (section, key), rel in VERIFY_FILE_PINS.items():
        _require(verify_doc[section][key] == manifest.get(rel), f"VERIFY.json pin {section}.{key} != {rel}")
    for name, digest in verify_doc["pipeline_and_spend"]["packet_artifact_hashes"].items():
        _require(manifest.get(f"packet/{F7_RUN_ID}/{name}") == digest, f"VERIFY.json pin for packet/{name} drifted")
    documents = verify_doc["federal_register_documents"]
    _require(
        sorted(doc["document_number"] for doc in documents) == sorted(FILING_PATHS),
        "VERIFY.json federal_register_documents must name exactly the 4 pinned filings",
    )
    for doc in documents:
        rel = FILING_PATHS[doc["document_number"]]
        _require(
            PurePosixPath(rel).name == doc["rel_path"] and manifest.get(rel) == doc["sha256"],
            f"VERIFY.json pin for filing {doc['document_number']} drifted",
        )

    for rel, data in contents.items():
        _assert_no_tmp_or_secrets(data.decode("utf-8", errors="replace"), rel)

    return {
        "manifest_entries": len(manifest),
        "files_scanned": len(files),
        "source_manifests_verified": len(SOURCE_DIR_EXTRAS),
        "tmp_leaks": 0,
        "secret_hits": 0,
        # Raw bytes: callers must remove this entry before serializing the summary.
        "verified_bytes": contents,
    }


def _write_snapshot_file(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as handle:
        handle.write(data)


def _stage_cited_sources(snap_root: Path, verified_bytes: dict[str, bytes]) -> None:
    """Place each corpus file the sealed packet cites at its recorded ``source_path`` under ``snap_root``.

    The sealed packet recorded those paths relative to the directory above its authoring checkout,
    so each carries that checkout's directory name in front of the repository-relative path. Only
    that one optional leading component is accepted, and only verified corpus bytes are written.
    """
    packet_bytes = verified_bytes.get(f"packet/{F7_RUN_ID}/evidence_packet.json")
    if packet_bytes is None:
        return
    for source in strict_json(packet_bytes)["clean_sources"]:
        filename = safe_component(source["rel_path"])
        recorded = source["source_path"]
        repo_rel = f"{SNAPSHOT_SHOWCASE_PARENT}/{F7_DIR.name}/corpus/{filename}"
        _require(recorded.endswith(repo_rel), f"Packet source_path is not the cited corpus file: {recorded!r}")
        prefix = recorded.removesuffix(repo_rel)
        _require(
            not prefix or (
                prefix.endswith("/")
                and safe_component(prefix[:-1]) not in {"examples", "pyproject.toml"}
            ),
            f"Packet source_path has an unexpected prefix: {recorded!r}",
        )
        data = verified_bytes.get(f"corpus/{filename}")
        _require(data is not None, f"Packet cites an unverified corpus file: {filename}")
        target = snap_root / recorded
        if not target.exists():
            _write_snapshot_file(target, data)


@contextlib.contextmanager
def private_verified_snapshot(verified_bytes: dict[str, bytes], name: str = F7_DIR.name):
    """Yield a private copy of the showcase written only from already-verified bytes.

    The copy sits at ``<root>/examples/showcase/<name>`` beside a marker ``pyproject.toml``, so
    ``<root>`` is the project root that packet freshness checks resolve cited sources against.
    """
    with tempfile.TemporaryDirectory(prefix="verify-m16-s2-snap-") as tmp:
        snap_root = Path(tmp).resolve()
        snapshot = snap_root / SNAPSHOT_SHOWCASE_PARENT / name
        snapshot.mkdir(parents=True)
        _write_snapshot_file(snap_root / "pyproject.toml", SNAPSHOT_MARKER)
        for rel, data in sorted(verified_bytes.items()):
            _write_snapshot_file(snapshot / rel, data)
        _stage_cited_sources(snap_root, verified_bytes)
        yield snapshot


def _snapshot_root(showcase_dir: Path) -> Path:
    """Return the project root of a showcase staged by ``private_verified_snapshot``."""
    parent = PurePosixPath(SNAPSHOT_SHOWCASE_PARENT)
    snap_root = showcase_dir.parents[len(parent.parts)]
    _require(
        showcase_dir.parent == snap_root / parent
        and _read_optional_bytes(snap_root / "pyproject.toml") == SNAPSHOT_MARKER,
        "Publish verification requires a showcase staged by private_verified_snapshot",
    )
    return snap_root


@_fail_closed
def verify_provenance_and_cold_read(showcase_dir: Path = F7_DIR) -> dict:
    """Check what the receipts and the review say, independently of the hash manifests."""
    showcase_dir = Path(showcase_dir).absolute()
    verify_doc = _load_json(showcase_dir / "VERIFY.json")
    filings = _reconcile_provenance(showcase_dir, verify_doc)
    review = _read_text(showcase_dir / "COLD_READ_REVIEW.md")
    verdict, score = _verify_cold_read(review, verify_doc["blind_cold_read"])
    return {
        "filings_reconciled": len(filings),
        "receipts_match_verify_json": True,
        "cold_read_verdict": verdict,
        "cold_read_overall_score": score,
    }


@_fail_closed
def verify_opposite_decisions_matrix(showcase_dir: Path = F7_DIR) -> dict:
    showcase_dir = Path(showcase_dir).absolute()
    verify_doc = _load_json(showcase_dir / "VERIFY.json")
    commitment = DocketCommitment(**verify_doc["commitment"])
    for name, expected in (
        ("docket_id", "USDA-2025-0008"),
        ("baseline_doc_number", "2025-12326"),
        ("watched_comment_deadline", "2025-07-30"),
        ("watched_effective_date", "2025-07-03"),
    ):
        actual = getattr(commitment, name)
        _require(actual == expected, f"Commitment {name} is {actual!r}, expected {expected!r}")

    verified = _reconcile_provenance(showcase_dir, verify_doc)
    filings = {}
    for number, rel in FILING_PATHS.items():
        text, digest = verified[number]
        filing = parse_federal_register_filing(text, source_path=rel, source_sha256=digest)
        _require(filing.document_number == number, f"{rel} parsed as {filing.document_number!r}")
        _require(filing.is_primary_gov is True, f"Filing {number} is not primary government evidence")
        _require(
            filing.provenance_verified is True and filing.source_sha256 == digest,
            f"Filing {number} did not carry its verified source digest",
        )
        filings[number] = filing

    recorded = verify_doc["opposite_decisions_matrix"]
    _require(set(recorded) == set(MATRIX_CASES), f"Unexpected matrix cases: {sorted(recorded)}")

    fresh = {}
    verdicts = {}
    for key, (label, as_of, numbers, require_candidate, expected_verdict) in MATRIX_CASES.items():
        result = evaluate_docket_falsifier(
            commitment,
            [filings[number] for number in numbers],
            as_of_date=as_of,
            require_candidate_filing=require_candidate,
            require_verified_provenance=True,
        )
        _require(result.verdict == expected_verdict, f"{key}: verdict {result.verdict} != {expected_verdict}")
        _require(result.falsifier_met is (expected_verdict == VERDICT_MET), f"{key}: wrong falsifier_met")
        _require(result.llm_tokens_spent == 0, f"{key}: spent LLM tokens")
        _require(result.redundant_drafts_generated == 0, f"{key}: generated redundant drafts")
        fresh[key] = evaluation_to_dict(result)
        # Canonical bytes also distinguish false from 0, which plain dict equality would not.
        _require(
            canonical_json(fresh[key]) == canonical_json(recorded[key]),
            f"{key}: fresh evaluation differs from VERIFY.json",
        )
        verdicts[label] = result.verdict

    trigger = fresh["post_action_4_same_docket_deadline_correction_2025_07_21"]
    _require(trigger["decisive_doc_number"] == "2025-13664", "Wrong decisive filing")
    _require(trigger["new_comment_deadline"] == "2025-08-04", "Wrong corrected comment deadline")
    _require(trigger["comment_deadline_delta_days"] == 5, "Wrong comment deadline delta")
    _require(trigger["effective_date_preserved"] is True, "Effective date must be preserved")
    return verdicts


def _verify_chain_copy(log_path: Path, tmp_dir: Path, label: str, *, data: bytes | None = None) -> list[dict]:
    """Verify an audit chain on a temp copy, since verification creates a lock file beside the log."""
    data = _read_bytes(log_path) if data is None else data
    tmp_log = tmp_dir / log_path.name
    tmp_log.write_bytes(data)
    head = log_path.with_name(log_path.name + ".head")
    tmp_head = tmp_dir / head.name
    head_bytes = _read_optional_bytes(head)
    if head_bytes is not None and not tmp_head.exists():
        tmp_head.write_bytes(head_bytes)
    audit = verify_audit_log(tmp_log)
    _require(audit.ok and audit.entries > 0, f"{label} audit chain invalid: {audit.errors}")
    return [strict_json(line) for line in data.split(b"\n") if line]


def _verify_spend(pipe: dict, showcase_dir: Path) -> dict:
    ledger = showcase_dir / "spend_ledger.jsonl"
    ledger_bytes = _read_bytes(ledger)
    _require(_sha256(ledger_bytes) == pipe["spend_ledger_sha256"], "spend_ledger.jsonl SHA-256 drifted")
    with tempfile.TemporaryDirectory(prefix="verify-m16s2-spend-") as tmp:
        tmp_dir = Path(tmp)
        checkpoint = "committed"
        if _read_optional_bytes(ledger.with_name(ledger.name + ".head")) is None:
            # No .head sidecar is committed for this ledger. Derive one in the temp copy from the
            # SHA-256-pinned bytes: per-row chaining is still checked here, while truncation is
            # caught by the file pin, the paid event count, and the cost total, not by the sidecar.
            lines = [line for line in ledger_bytes.split(b"\n") if line]
            _require(lines, "spend_ledger.jsonl is empty")
            marker = {"entries": len(lines), "head_hash": strict_json(lines[-1])["entry_hash"]}
            (tmp_dir / (ledger.name + ".head")).write_bytes(canonical_json(marker))
            checkpoint = "derived_from_sha256_pinned_ledger"
        rows = _verify_chain_copy(ledger, tmp_dir, "spend_ledger.jsonl", data=ledger_bytes)

    costs = [row["data"]["cost_usd"] for row in rows if row["event"] == "paid_usage"]
    _require(
        all(type(cost) in (int, float) and math.isfinite(cost) and cost >= 0 for cost in costs),
        "spend_ledger.jsonl has an invalid paid_usage cost_usd",
    )
    _require(len(costs) == pipe["paid_usage_events"], f"paid_usage event count drifted: {len(costs)}")
    total = math.fsum(costs)
    recorded = pipe["cumulative_cost_usd"]
    _require(abs(total - recorded) <= 1e-6, f"Ledger spend {total:.6f} != recorded {recorded}")
    _require(total < F7_BUDGET_CAP_USD and recorded < F7_BUDGET_CAP_USD, f"Spend breaches cap: {total:.6f}")
    return {"cumulative_cost_usd": round(total, 6), "paid_usage_events": len(costs), "checkpoint": checkpoint}


@_fail_closed
def verify_packet_redline_and_learning(showcase_dir: Path = F7_DIR) -> dict:
    showcase_dir = Path(showcase_dir).absolute()
    verify_doc = _load_json(showcase_dir / "VERIFY.json")
    pipe = verify_doc["pipeline_and_spend"]
    transfer = verify_doc["cross_domain_learning_transfer"]
    sealed_sha = pipe["sealed_draft_sha256"]
    pkt_dir = showcase_dir / "packet" / F7_RUN_ID
    trace_path = showcase_dir / "traces" / f"{F7_RUN_ID}.jsonl"
    # Pin the trace to this showcase; the receipt's recorded relative path names the authoring directory.
    verify_packet(pkt_dir, audit_path=trace_path)

    draft_paths = [showcase_dir / "article.md", showcase_dir / "draft.md", pkt_dir / "draft.md"]
    drafts = {path: _read_bytes(path) for path in draft_paths}
    for path, data in drafts.items():
        _require(_sha256(data) == sealed_sha, f"{path.relative_to(showcase_dir)} does not match the sealed draft")
    _require(len(set(drafts.values())) == 1, "Sealed draft copies are not byte-identical")
    article_text = drafts[showcase_dir / "article.md"].decode("utf-8")
    spans = [span for span in scaffold_leak_spans(article_text, {}) if span.severity == "HARD"]
    _require(not spans, f"article.md has HARD scaffold leaks: {[span.label for span in spans]}")

    with tempfile.TemporaryDirectory(prefix="verify-m16s2-trace-") as tmp:
        events = _verify_chain_copy(trace_path, Path(tmp), "pipeline trace")
    event_names = {event["event"] for event in events}
    for required in ("learned_guardrails_loaded", "pulitzer_revision_pass", "stage_completed"):
        _require(required in event_names, f"Trace missing required event: {required}")

    lessons_src = showcase_dir / "editorial_lessons.jsonl"
    lessons_bytes = _read_bytes(lessons_src)
    _require(
        lessons_bytes == _read_bytes(F6B_LESSONS),
        "editorial_lessons.jsonl differs from the 06b ledger (cross-domain transfer must be unmodified)",
    )
    with tempfile.TemporaryDirectory(prefix="verify-m16s2-lessons-") as tmp:
        lessons_copy = Path(tmp) / lessons_src.name
        lessons_copy.write_bytes(lessons_bytes)
        _copy_file(lessons_src.with_name(lessons_src.name + ".head"), Path(tmp) / (lessons_src.name + ".head"))
        ok, errors, entries = verify_lessons_chain(lessons_copy)
        _require(ok and entries, f"editorial_lessons.jsonl chain invalid: {errors}")
        lessons_head = entries[-1]["entry_hash"]
        head_meta = _load_json(Path(tmp) / (lessons_src.name + ".head"))
        _require(head_meta["head_hash"] == lessons_head, "editorial_lessons.jsonl.head mismatch")
        _require(transfer["lessons_head_sha256"] == lessons_head, "VERIFY.json lessons head mismatch")
        fresh = run_redline(
            showcase_dir / "draft.md", receipts_dir=showcase_dir / "corpus", lessons_path=lessons_copy,
        )

    counts = fresh["finding_counts"]
    _require(fresh["ok"] is True, "Fresh redline is not ok")
    _require(fresh["draft_sha256"] == sealed_sha, "Fresh redline audited a different draft")
    repeated = sorted(PULITZER_REDLINE_KINDS & set(counts))
    _require(not repeated, f"Pulitzer defect kinds remain: {repeated}")
    _require(not fresh["learned_hard_blocks"], f"Learned hard blocks tripped: {fresh['learned_hard_blocks']}")
    unsupported = sorted(kind for kind in EVIDENCE_REDLINE_KINDS if counts.get(kind, 0) != 0)
    _require(not unsupported, f"Evidence-support findings present: {unsupported}")
    report = _load_json(showcase_dir / "redline_report.json")
    _require(report["draft_sha256"] == sealed_sha, "redline_report.json draft_sha256 mismatch")
    _require(counts == report["finding_counts"], f"redline_report.json drifted: {counts}")
    _require(counts == transfer["redline_finding_counts"], f"VERIFY.json finding counts drifted: {counts}")

    lock = _load_json(showcase_dir / "draft.claims.lock")
    lock_ok, lock_errors = verify_claims_lock(lock, expect_seal=report["lock_seal_sha256"])
    _require(lock_ok, f"draft.claims.lock invalid: {lock_errors}")
    _require(lock["draft_sha256"] == sealed_sha, "draft.claims.lock draft_sha256 mismatch")
    claim_count = len(lock["claims"])
    _require(
        claim_count >= 1 and claim_count == transfer["locked_claims_count"] == fresh["locked_claims_count"],
        f"Locked claim count drifted: lock={claim_count}, fresh={fresh['locked_claims_count']}",
    )

    spend = _verify_spend(pipe, showcase_dir)

    cold_read = verify_doc["blind_cold_read"]
    review = _read_text(showcase_dir / "COLD_READ_REVIEW.md")
    cold_read_verdict, _ = _verify_cold_read(review, cold_read)
    for label, digest in (
        ("Draft SHA-256", sealed_sha),
        ("Prompt SHA-256", cold_read["prompt_sha256"]),
        ("Stdout SHA-256", cold_read["stdout_sha256"]),
        ("Transcript SHA-256", cold_read["transcript_sha256"]),
    ):
        _require(_SHA256_RE.fullmatch(digest), f"VERIFY.json {label} is not a SHA-256 digest")
        _require(f"**{label}:** `{digest}`" in review, f"COLD_READ_REVIEW.md does not pin {label}")

    return {
        "sealed_draft_sha256": sealed_sha,
        "packet_verified": True,
        "trace_verified": True,
        "lessons_head_sha256": lessons_head,
        "unmodified_lessons_transfer": True,
        "redline_finding_counts": dict(counts),
        "learned_hard_blocks": 0,
        "locked_claims": claim_count,
        "spend": spend,
        # Integrity of the review is checked, not approval: the verdict it states is reported as is.
        "cold_read_verdict": cold_read_verdict,
    }


@_fail_closed
def verify_broadsheet_publish(showcase_dir: Path = F7_DIR) -> dict:
    showcase_dir = Path(showcase_dir).absolute()
    article = showcase_dir / "article.html"
    site_article = showcase_dir / "site" / "articles" / f"01-{F7_RUN_ID}.html"
    article_bytes = _read_bytes(article)
    _require(article_bytes == _read_bytes(site_article), "article.html differs from the site article")
    zc_seal_png_bytes()
    pages = {
        "article.html": article_bytes.decode("utf-8"),
        "site/index.html": _read_text(showcase_dir / "site" / "index.html"),
    }
    for label, page in pages.items():
        _require('class="zc-seal-img"' in page, f"{label} lacks the masthead seal")
        _require("data:image/png;base64," in page and ZC_SEAL_DATA_URI in page, f"{label} lacks the ZC_Logo_4 PNG")
        _require("<script" not in page.lower(), f"{label} contains a script tag")
        _require("/tmp/" not in page, f"{label} leaks a /tmp/ path")
    page = pages["article.html"]
    _require('<details class="xray-diff-drawer' in page, "article.html lacks the X-Ray diff drawer")
    _require("PRIVATE DRAFT" in page, "article.html lacks the PRIVATE DRAFT marker")

    verify_doc = _load_json(showcase_dir / "VERIFY.json")
    changes = len(_load_json(showcase_dir / "claim_diff.json")["changes"])
    _require(changes == verify_doc["broadsheet_publish"]["claim_diff_changes"], f"claim_diff drifted: {changes}")

    snap_root = _snapshot_root(showcase_dir)
    # The freshness check inside publish resolves relative source paths against the working directory
    # as a last resort, so publish from the empty temp directory to keep that away from any checkout.
    with tempfile.TemporaryDirectory(prefix="verify-m16s2-site-") as tmp, contextlib.chdir(tmp):
        published = publish_packets(
            showcase_dir / "packet" / F7_RUN_ID,
            Path(tmp) / "site",
            claim_diff=showcase_dir / "claim_diff.json",
            claims_lock=showcase_dir / "draft.claims.lock",
            as_of_utc=F7_AS_OF_UTC,
            workspace_root=snap_root,
            source_root=showcase_dir / "corpus",
        )
        _require(published["articles_published"] == 1, f"Expected 1 published article: {published}")
        _require(published["skipped_unverified"] == [], f"Publish skipped: {published['skipped_unverified']}")
        regenerated = _read_text(Path(published["articles"][0]["html_path"]))
        # Publish swallows freshness errors, so the counts are also checked directly.
        counts = check_packet_freshness(
            showcase_dir / "packet" / F7_RUN_ID,
            as_of_utc=F7_AS_OF_UTC,
            workspace_root=snap_root,
            source_root=showcase_dir / "corpus",
        )["summary"]
    _require(
        counts["current"] == 3 and counts["missing"] == 0 and counts["total"] == 3,
        f"Expected all 3 cited sources current and none missing: {counts}",
    )
    _require("zc-seal-img" in regenerated, "Regenerated HTML lacks the masthead seal")
    _require('<details class="xray-diff-drawer' in regenerated, "Regenerated HTML lacks the X-Ray diff drawer")
    _require("<script" not in regenerated.lower(), "Regenerated HTML contains a script tag")
    badges = re.findall(r"Freshness: [^<]*", regenerated)
    _require(
        len(badges) == 1 and badges[0].startswith("Freshness: 3 Current · 0 Stale") and "Missing" not in badges[0],
        f"Regenerated HTML freshness badge does not show 3 current sources: {badges}",
    )

    return {
        "site_article_identical": True,
        "articles_republished": 1,
        "claim_diff_changes": changes,
        "sources_current": counts["current"],
        "sources_missing": counts["missing"],
        "republished_freshness_badge": badges[0],
    }


@_fail_closed
def verify_offline_replay(showcase_dir: Path = F7_DIR) -> dict:
    showcase_dir = Path(showcase_dir).absolute()
    sealed_bytes = _read_bytes(showcase_dir / "article.md")
    sealed_sha = _sha256(sealed_bytes)
    brief = _read_text(showcase_dir / "NEUTRAL_BRIEF.txt").strip()

    with tempfile.TemporaryDirectory(prefix="verify-m16s2-replay-") as tmp:
        t = Path(tmp)
        mem_dir = t / "memory"
        out_dir = t / "out"
        traces_dir = t / "traces"
        state_dir = t / "state"
        _copy_tree(showcase_dir / "memory_seed", mem_dir)
        out_dir.mkdir()
        traces_dir.mkdir()
        state_dir.mkdir()
        lessons_copy = t / "editorial_lessons.jsonl"
        _copy_file(showcase_dir / "editorial_lessons.jsonl", lessons_copy)
        _copy_file(showcase_dir / "editorial_lessons.jsonl.head", t / "editorial_lessons.jsonl.head")

        cfg = FrontierConfig(
            workspace_root=t,
            backend="replay",
            model="gemini-4-carbon",
            thinking_level="low",
            voice="explainer",
            beat="law",
            mode="evolving",
            memory_dir=mem_dir,
            max_run_tokens=400_000,
            max_llm_calls=30,
            state_dir=state_dir,
            output_dir=out_dir,
            traces_dir=traces_dir,
        )
        res = FrontierPipeline(cfg).run(
            showcase_dir / "corpus",
            run_id=F7_RUN_ID,
            replay_file=showcase_dir / "replay.jsonl",
            as_of_utc=F7_AS_OF_UTC,
            brief=brief,
            lessons_path=lessons_copy,
        )
        _require(
            res.status == "COMPLETED" and res.cost_usd == 0.0,
            f"Offline replay failed with status={res.status}, cost={res.cost_usd}",
        )
        _require(res.voice_score == 48, f"Offline replay voice_score {res.voice_score} != 48")
        replay_draft = Path(res.output_dir) / "draft.md"
        replay_bytes = _read_bytes(replay_draft)
        replay_sha = _sha256(replay_bytes)
        _require(
            replay_sha == sealed_sha and replay_bytes == sealed_bytes,
            f"Offline replay draft SHA-256 mismatch: {replay_sha} != {sealed_sha}",
        )
        verify_packet(Path(res.output_dir))
        mem_status = EditorialMemory(mem_dir).status()
        reversals = mem_status["shifts"]["reversed"]
        _require(reversals == 1, f"Expected exactly 1 memory reversal on replay, got {mem_status['shifts']}")

    return {
        "exact_draft_sha256_match": True,
        "replay_draft_sha256": replay_sha,
        "voice_score": 48,
        "memory_reversals": reversals,
        "cost_usd": 0.0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline $0.00 verifier for Milestone 16 Slice 2.")
    parser.add_argument("--offline", action="store_true", help="Run strictly offline at $0.00.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout.")
    args = parser.parse_args(argv)

    t0 = time.monotonic()
    hygiene = verify_manifest_and_hygiene()
    verified_bytes = hygiene.pop("verified_bytes")
    with private_verified_snapshot(verified_bytes) as snapshot_dir:
        summary = {
            "ok": True,
            "milestone": "M16-S2",
            "offline": bool(args.offline),
            "cost_usd": 0.0,
            "manifest_and_hygiene": hygiene,
            "provenance_and_cold_read": verify_provenance_and_cold_read(showcase_dir=snapshot_dir),
            "opposite_decisions": verify_opposite_decisions_matrix(showcase_dir=snapshot_dir),
            "packet_redline_and_learning": verify_packet_redline_and_learning(showcase_dir=snapshot_dir),
            "broadsheet_publish": verify_broadsheet_publish(showcase_dir=snapshot_dir),
            "offline_replay": verify_offline_replay(showcase_dir=snapshot_dir),
        }
    # Post-condition: no file in the live showcase was added, removed, or changed during the run.
    _require(
        verify_manifest_and_hygiene()["verified_bytes"] == verified_bytes,
        "Live showcase changed while it was being verified",
    )
    summary["elapsed_seconds"] = round(time.monotonic() - t0, 3)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"M16-S2 VERIFY PASS · 4/4 docket decisions · exact $0.00 replay SHA "
            f"{summary['offline_replay']['replay_draft_sha256'][:12]} · {summary['elapsed_seconds']}s"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
