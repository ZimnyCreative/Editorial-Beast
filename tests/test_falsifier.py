"""Offline tests for typed falsifiers, the arithmetic linter, the December 4 bet, and the M16-S1 verifier."""

from __future__ import annotations

import contextlib
import email.message
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import time
import unittest
import urllib.request
import urllib.response
from decimal import Decimal, localcontext
from fractions import Fraction
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier.falsifier import (
    BLSReleaseError,
    CompositeFalsifier,
    EvidenceRecord,
    FalsifierPredicate,
    FalsifierVerdict,
    check_signed_delta_consistency,
    decimal_str,
    evaluate_counterfactual_grid,
    evaluate_falsifier,
    is_authorized_domain,
    lint_draft_arithmetic,
    parse_bls_employment_situation,
    parse_utc_timestamp,
)
from frontier.lint_arithmetic import extract_delta_claims
SHOWCASE = REPO_ROOT / "examples" / "showcase"
CORPUS = SHOWCASE / "06-bls-dissent-correction" / "corpus"
SEP_RELEASE = CORPUS / "01_employment_situation_september_2026_usdl_26_1549.txt"
OCT_RELEASE = CORPUS / "03_employment_situation_october_2026_usdl_26_1632.txt"
DRAFT_06B = SHOWCASE / "06b-bls-dissent-self-learned" / "draft.md"
BET_DIR = SHOWCASE / "08-dec4-live-bls-bet"
BET_JSON = BET_DIR / "bet_falsifier.json"
BET_MD = BET_DIR / "PRE_REGISTERED_BET.md"
VERIFY_SCRIPT = REPO_ROOT / "scripts" / "verify_m16_s1.py"

ORACLE = "24edc6a527af9d294439889dc18e4d7c685607287e927d317c6a1a256be00f03"
SEP_METRIC = "bls_ces_sep2026_second_revision_delta"
OCT_METRIC = "bls_ces_oct2026_first_revision_delta"
PRE = "2026-11-29T20:00:00Z"
JUST_BEFORE = "2026-12-04T13:29:59Z"
POST = "2026-12-04T13:35:00Z"
WINDOW = {"start_utc": "2026-12-04T13:30:00Z", "end_utc": "2026-12-15T23:59:59Z"}
NR0 = "https://www.bls.gov/news.release/empsit.nr0.htm"
ARCHIVE = "https://www.bls.gov/news.release/archives/empsit_12042026.htm"
RAW = b"evidence"
HEADLINE = "Total nonfarm payroll employment rose by 50,000 in November"
# Never created. File-argument tests serve its contents from memory, so they need no writable directory.
VIRTUAL_DIR = Path("/virtual-m16-s1-fixtures")
EARLY_EMBARGO = "2026-11-01T00:00:00Z"

# Fake credential parts. They are assembled at run time so that no credential-shaped literal is committed.
FAKE_USER = "sentinel-user"
FAKE_PASS = "sentinel-pass-value"
FAKE_QUERY = "sentinel-query-value"
FAKE_FRAGMENT = "sentinel-fragment-value"
FAKE_PARTS = (FAKE_USER, FAKE_PASS, FAKE_QUERY, FAKE_FRAGMENT)

# Runs the milestone verifier under an audit hook that rejects every filesystem mutation in that process.
READ_ONLY_HARNESS = """
import os, runpy, sys
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
MUTATORS = {
    "os.mkdir", "os.rmdir", "os.remove", "os.rename", "os.truncate", "os.chmod", "os.link", "os.symlink",
    "tempfile.mkdtemp", "tempfile.mkstemp", "shutil.rmtree",
}
violations = []

def hook(event, args):
    if event == "open":
        path, mode, flags = args
        if isinstance(path, int) or path == os.devnull:
            return
        writes = isinstance(mode, str) and bool(set(mode) & set("wax+"))
        if writes or (isinstance(flags, int) and flags & WRITE_FLAGS):
            violations.append("open")
            raise PermissionError("filesystem write attempted")
    elif event in MUTATORS:
        violations.append(event)
        raise PermissionError("filesystem write attempted")

sys.addaudithook(hook)
sys.argv = [sys.argv[1], "--offline", "--json"]
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
finally:
    sys.stderr.write("VIOLATIONS=" + repr(violations))
"""


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def _bet_document() -> dict:
    return json.loads(BET_JSON.read_text(encoding="utf-8"))


def _bet_spec() -> CompositeFalsifier:
    return CompositeFalsifier.from_dict(_bet_document())


def _predicate(metric="m", comparator=">=", threshold="10", **overrides) -> FalsifierPredicate:
    values = {
        "metric_id": metric,
        "comparator": comparator,
        "threshold": threshold,
        "baseline_value": None,
        "window_utc": dict(WINDOW),
        "source_authority_domain": "bls.gov",
    }
    values.update(overrides)
    return FalsifierPredicate(**values)


def _evidence(value="10", metric="m", **overrides) -> EvidenceRecord:
    values = {
        "metric_id": metric,
        "observed_value": Decimal(value),
        "sha256_evidence": hashlib.sha256(RAW).hexdigest(),
        "source_url": NR0,
        "observed_at_utc": "2026-12-04T13:30:00Z",
        "evidence_bytes": RAW,
    }
    values.update(overrides)
    return EvidenceRecord(**values)


def _release(
    sep_delta=-30000,
    oct_delta=-117000,
    *,
    sep_previous=60000,
    oct_previous=165000,
    day=4,
    flat_word="unrevised",
    headline=HEADLINE,
) -> str:
    def clause(previous, delta):
        if delta == 0:
            return f"was {flat_word} at {previous:+,}"
        direction = "up" if delta > 0 else "down"
        return f"was revised {direction} by {abs(delta):,}, from {previous:+,} to {previous + delta:+,}"

    return (
        "SYNTHETIC TEST FIXTURE - NOT A BLS RELEASE\n"
        f"Transmission is embargoed until 8:30 a.m. (ET) Friday, December {day}, 2026\n"
        "USDL-26-0000\n"
        "THE EMPLOYMENT SITUATION -- NOVEMBER 2026\n"
        f"{headline}, the U.S. Bureau of Labor Statistics reported today.\n"
        f"The change in total nonfarm payroll employment for September {clause(sep_previous, sep_delta)}, "
        f"and the change for October {clause(oct_previous, oct_delta)}.\n"
    )


def _release_bytes(*args, **kwargs) -> bytes:
    return _release(*args, **kwargs).encode("utf-8")


def _credential_url(host="evil.com") -> str:
    return f"https://{FAKE_USER}:{FAKE_PASS}@{host}/x?token={FAKE_QUERY}#{FAKE_FRAGMENT}"


class _OfflineTestCase(unittest.TestCase):
    """Fail any test that reaches the real HTTPS transport."""

    def setUp(self):
        def refuse(*args, **kwargs):
            raise AssertionError("A test attempted a real network request")

        patcher = mock.patch.object(urllib.request.HTTPSHandler, "https_open", refuse)
        patcher.start()
        self.addCleanup(patcher.stop)

    @contextlib.contextmanager
    def _virtual_files(self, files: dict[str, bytes]):
        """Serve in-memory bytes at paths under ``VIRTUAL_DIR``; every other path behaves normally."""
        table = {VIRTUAL_DIR / name: data for name, data in files.items()}
        real_is_file, real_open, real_read_bytes = Path.is_file, Path.open, Path.read_bytes

        def lookup(path):
            if path not in table:
                raise FileNotFoundError(path.name)
            return table[path]

        def is_file(path, *args, **kwargs):
            return path in table if path.parent == VIRTUAL_DIR else real_is_file(path, *args, **kwargs)

        def read_bytes(path):
            return lookup(path) if path.parent == VIRTUAL_DIR else real_read_bytes(path)

        def open_path(path, mode="r", *args, **kwargs):
            if path.parent != VIRTUAL_DIR:
                return real_open(path, mode, *args, **kwargs)
            if mode != "rb":
                raise PermissionError("Virtual fixtures are read-only")
            return io.BytesIO(lookup(path))

        with mock.patch.object(Path, "is_file", is_file), mock.patch.object(Path, "read_bytes", read_bytes):
            with mock.patch.object(Path, "open", open_path):
                yield {name: VIRTUAL_DIR / name for name in files}


class _BetVerifierTestCase(_OfflineTestCase):
    """Load the bet verifier script once per test class."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.vb = _load("test_dec4_verify_bet", BET_DIR / "verify_bet.py")

    def _clock(self, instant: str):
        return mock.patch.object(self.vb, "_real_utc_now", return_value=parse_utc_timestamp(instant))

    def _live(self, instant: str = POST, **kwargs) -> dict:
        kwargs.setdefault("live", True)
        with self._clock(instant):
            return self.vb.verify_bet(**kwargs)

    def _simulate(self, data, **kwargs) -> dict:
        if isinstance(data, str):
            data = data.encode("utf-8")
        return self.vb.evaluate_bet_release_bytes(data, as_of_utc=POST, simulate=True, **kwargs)

    @contextlib.contextmanager
    def _virtual_bet(self, document: dict):
        with self._virtual_files({"bet.json": json.dumps(document).encode("utf-8")}) as paths:
            yield paths["bet.json"]

    def _early_embargo_bet(self) -> tuple[dict, str]:
        """Return a self-consistent, resealed bet whose embargo precedes the registered one, and its digest."""
        document = _bet_document()
        for clause in document["clauses"]:
            clause["window_utc"].update(start_utc=EARLY_EMBARGO, embargo_utc=EARLY_EMBARGO)
        digest = CompositeFalsifier.from_dict(document).predicate_sha256()
        document["predicate_sha256"] = digest
        return document, digest

    def _spy(self):
        calls = []

        def spy(*args):
            calls.append(args)
            raise AssertionError("Network access was attempted")

        return calls, spy


# --- Evaluator -------------------------------------------------------------


class EvaluatorTests(_OfflineTestCase):
    def test_all_comparators(self):
        cases = [
            (">=", "10", True, "0"),
            (">=", "9", False, "-1"),
            ("<=", "10", True, "0"),
            ("<=", "11", False, "-1"),
            (">", "10", False, "0"),
            (">", "11", True, "1"),
            ("<", "10", False, "0"),
            ("<", "9", True, "1"),
            ("==", "10.0", True, "0"),
            ("==", "12", False, "-2"),
            ("!=", "12", True, "2"),
            ("!=", "10", False, "0"),
        ]
        for comparator, value, met, margin in cases:
            with self.subTest(comparator=comparator, value=value):
                result = evaluate_falsifier(_predicate(comparator=comparator), _evidence(value), now_utc=POST)
                expected = FalsifierVerdict.FALSIFIER_MET if met else FalsifierVerdict.NO_NEW_EDITION_HELD
                self.assertEqual(result.verdict, expected)
                self.assertEqual(decimal_str(result.margin), margin)

    def test_all_four_verdicts(self):
        spec = _predicate()
        self.assertEqual(evaluate_falsifier(spec, _evidence("11"), now_utc=POST).verdict.value, "FALSIFIER_MET")
        self.assertEqual(evaluate_falsifier(spec, _evidence("9"), now_utc=POST).verdict.value, "NO_NEW_EDITION_HELD")
        self.assertEqual(evaluate_falsifier(spec, _evidence("11"), now_utc=PRE).verdict.value, "PRE_EMBARGO_PENDING")
        missing = evaluate_falsifier(spec, None, now_utc=POST)
        self.assertEqual(missing.verdict.value, "DATA_INVALID")
        self.assertEqual(missing.reason_codes, ("PRIMARY_EVIDENCE_MISSING",))

    def test_decimal_precision_and_float_refusal(self):
        exact = _predicate(comparator="==", threshold="0.3")
        observed = _evidence(str(Decimal("0.1") + Decimal("0.2")))
        self.assertEqual(evaluate_falsifier(exact, observed, now_utc=POST).verdict, FalsifierVerdict.FALSIFIER_MET)
        fine = _predicate(threshold="122000.0000000000000001")
        self.assertEqual(
            evaluate_falsifier(fine, _evidence("122000"), now_utc=POST).verdict.value, "NO_NEW_EDITION_HELD"
        )
        with self.assertRaises(ValueError):
            _predicate(threshold=0.3)
        record = EvidenceRecord.from_dict(
            {
                "metric_id": "m",
                "observed_value": 11.0,
                "sha256_evidence": hashlib.sha256(RAW).hexdigest(),
                "source_domain": "bls.gov",
                "observed_at_utc": "2026-12-04T13:30:00Z",
                "evidence_bytes": RAW,
            }
        )
        self.assertEqual(
            evaluate_falsifier(_predicate(), record, now_utc=POST).reason_codes, ("OBSERVED_VALUE_INVALID",)
        )

    def test_non_finite_values_fail_closed(self):
        for bad in ["NaN", "Infinity", "-Infinity"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    _predicate(threshold=bad)
                result = evaluate_falsifier(_predicate(), _evidence(bad), now_utc=POST)
                self.assertEqual(result.verdict, FalsifierVerdict.DATA_INVALID)
                self.assertEqual(result.reason_codes, ("OBSERVED_VALUE_INVALID",))

    def test_hash_and_window_failures(self):
        tampered = _evidence(evidence_bytes=b"other")
        self.assertEqual(
            evaluate_falsifier(_predicate(), tampered, now_utc=POST).reason_codes, ("EVIDENCE_HASH_MISMATCH",)
        )
        pinned = _predicate(sha256_evidence="b" * 64)
        self.assertEqual(
            evaluate_falsifier(pinned, _evidence(), now_utc=POST).reason_codes, ("EVIDENCE_HASH_MISMATCH",)
        )
        late = _evidence(observed_at_utc="2027-01-01T00:00:00Z")
        self.assertEqual(
            evaluate_falsifier(_predicate(), late, now_utc=POST).reason_codes, ("EVIDENCE_OUTSIDE_WINDOW",)
        )

    def test_evidence_must_carry_bytes_and_a_past_observation_time(self):
        cases = [
            ({"evidence_bytes": None}, "EVIDENCE_BYTES_MISSING"),
            ({"evidence_bytes": b""}, "EVIDENCE_BYTES_MISSING"),
            ({"observed_at_utc": None}, "OBSERVED_TIMESTAMP_MISSING"),
            ({"observed_at_utc": "2026-12-04T13:35:01Z"}, "EVIDENCE_FUTURE_TIMESTAMP"),
        ]
        for overrides, reason in cases:
            with self.subTest(overrides=overrides):
                result = evaluate_falsifier(_predicate(), _evidence("11", **overrides), now_utc=POST)
                self.assertEqual(result.verdict, FalsifierVerdict.DATA_INVALID)
                self.assertEqual(result.reason_codes, (reason,))

    def test_unhashable_metric_id_fails_closed(self):
        bad = _evidence("11", ["m"])
        as_mapping = {
            "metric_id": ["m"],
            "observed_value": "11",
            "sha256_evidence": hashlib.sha256(RAW).hexdigest(),
        }
        composite = CompositeFalsifier("c", "OR", (_predicate("m"),))
        for spec, evidence in [(_predicate(), bad), (_predicate(), [bad]), (composite, [bad]), (composite, as_mapping)]:
            with self.subTest(spec=type(spec).__name__, evidence=type(evidence).__name__):
                result = evaluate_falsifier(spec, evidence, now_utc=POST)
                self.assertEqual(result.verdict, FalsifierVerdict.DATA_INVALID)
                self.assertEqual(result.reason_codes, ("EVIDENCE_MALFORMED",))

    def test_mutating_a_returned_window_leaves_the_predicate_alone(self):
        source = dict(WINDOW)
        clause = _predicate(window_utc=source)
        for spec in (clause, CompositeFalsifier("c", "OR", (clause,))):
            with self.subTest(spec=type(spec).__name__):
                before = spec.predicate_sha256()
                result = evaluate_falsifier(spec, _evidence("11"), now_utc=POST)
                result.window_utc["end_utc"] = "2099-01-01T00:00:00Z"
                source["end_utc"] = "2099-01-01T00:00:00Z"
                self.assertEqual(clause.window_utc["end_utc"], WINDOW["end_utc"])
                self.assertEqual(spec.predicate_sha256(), before)
        with self.assertRaises(TypeError):
            clause.window_utc["end_utc"] = "2099-01-01T00:00:00Z"

    def test_equivalent_utc_spellings_hash_identically(self):
        offset = {key: value.replace("Z", "+00:00") for key, value in WINDOW.items()}
        self.assertEqual(_predicate(window_utc=offset).predicate_sha256(), _predicate().predicate_sha256())
        document = _bet_document()
        for clause in document["clauses"]:
            clause["window_utc"] = {k: v.replace("Z", "+00:00") for k, v in clause["window_utc"].items()}
        self.assertEqual(CompositeFalsifier.from_dict(document).predicate_sha256(), ORACLE)

    def test_composite_logic(self):
        for logic, expected in [("AND", "NO_NEW_EDITION_HELD"), ("OR", "FALSIFIER_MET")]:
            with self.subTest(logic=logic):
                spec = CompositeFalsifier("c", logic, (_predicate("a"), _predicate("b")))
                evidence = [_evidence("11", "a"), _evidence("9", "b")]
                self.assertEqual(evaluate_falsifier(spec, evidence, now_utc=POST).verdict.value, expected)

    def test_composite_invalid_and_pending_take_precedence(self):
        spec = CompositeFalsifier("c", "OR", (_predicate("a"), _predicate("b")))
        result = evaluate_falsifier(spec, [_evidence("11", "a")], now_utc=POST)
        self.assertEqual(result.verdict, FalsifierVerdict.DATA_INVALID)
        later = _predicate("b", window_utc={**WINDOW, "embargo_utc": "2026-12-10T00:00:00Z"})
        mixed = CompositeFalsifier("c", "OR", (_predicate("a"), later))
        self.assertEqual(
            evaluate_falsifier(mixed, [_evidence("11", "a")], now_utc=POST).verdict.value, "PRE_EMBARGO_PENDING"
        )
        self.assertEqual(evaluate_falsifier(mixed, None, now_utc=POST).verdict.value, "DATA_INVALID")

    def test_authorized_domains(self):
        cases = [
            "bls.gov",
            "BLS.GOV",
            "bls.gov.",
            "www.bls.gov",
            "https://www.bls.gov/news.release/empsit.nr0.htm",
            "https://data.bls.gov:443/x",
        ]
        for good in cases:
            with self.subTest(good=good):
                self.assertTrue(is_authorized_domain(good, "bls.gov"))

    def test_spoofed_domains(self):
        cases = [
            "",
            None,
            " bls.gov",
            "evilbls.gov",
            "bls.gov.evil.com",
            "bls.gov/path",
            "https://evil.com/?u=bls.gov",
            "https://bls.gov@evil.com/",
            "https://evil.com\\@bls.gov",
            "https://bls.gov:99999/",
            "https://bls․gov/",
            "ftp://bls.gov/x",
        ]
        for bad in cases:
            with self.subTest(bad=bad):
                self.assertFalse(is_authorized_domain(bad, "bls.gov"))

    def test_ip_literals_are_never_authorized(self):
        for literal in ["127.0.0.1", "https://127.0.0.1/x", "::1", "[::1]", "https://[2001:db8::1]/x"]:
            with self.subTest(literal=literal):
                self.assertFalse(is_authorized_domain(literal, "bls.gov"))
                self.assertFalse(is_authorized_domain(literal, literal))

    def test_predicate_hash_determinism(self):
        document = _bet_document()
        self.assertEqual(document["predicate_sha256"], ORACLE)
        self.assertEqual(_bet_spec().predicate_sha256(), ORACLE)
        reordered = dict(reversed(list(document.items())))
        reordered["title"] = "A different envelope title"
        self.assertEqual(CompositeFalsifier.from_dict(reordered).predicate_sha256(), ORACLE)
        document["clauses"][0]["threshold"] = "-31000.0"
        self.assertEqual(CompositeFalsifier.from_dict(document).predicate_sha256(), ORACLE)
        document["clauses"][0]["threshold"] = "-30000"
        self.assertNotEqual(CompositeFalsifier.from_dict(document).predicate_sha256(), ORACLE)
        plain = _predicate()
        observed = _predicate(observed_value="99", sha256_evidence="c" * 64)
        self.assertEqual(plain.predicate_sha256(), observed.predicate_sha256())

    def test_counterfactual_grid_flip_boundaries(self):
        spec = _predicate(threshold="30000")
        grid = evaluate_counterfactual_grid(spec, _evidence("0"), values=[31000, 29000, 30000], now_utc=POST)
        self.assertEqual(
            [(b["below_value"], b["above_value"]) for b in grid["flip_boundaries"]], [("29000", "30000")]
        )
        base = [
            _evidence("0", SEP_METRIC, observed_pass="second_final_pass"),
            _evidence("-5000", OCT_METRIC, observed_pass="first_revision_pass"),
        ]
        grid = evaluate_counterfactual_grid(
            _bet_spec(), base, metric_id=SEP_METRIC, values=[-32000, -31000, -30000], now_utc=POST
        )
        [boundary] = grid["flip_boundaries"]
        self.assertEqual((boundary["met_value"], boundary["held_value"]), ("-31000", "-30000"))
        with self.assertRaises(ValueError):
            evaluate_counterfactual_grid(spec, None, values=[1], now_utc=POST)

    def test_counterfactual_grid_catches_a_skipped_equality_boundary(self):
        grid = evaluate_counterfactual_grid(
            _predicate(comparator="=="), _evidence("0"), values=[9, 11], now_utc=POST
        )
        self.assertEqual([row["value"] for row in grid["sweep"]], ["9", "11"])
        self.assertEqual(
            [(b["below_value"], b["above_value"], b["met_value"]) for b in grid["flip_boundaries"]],
            [("9", "10", "10"), ("10", "11", "10")],
        )


class AmbientDecimalContextTests(_OfflineTestCase):
    def test_low_ambient_precision_changes_nothing(self):
        draft = DRAFT_06B.read_text(encoding="utf-8")
        release = _release(-31000, -118000)

        def snapshot():
            spec = _predicate(threshold="1000000")
            [finding] = _check("165432", "-85001", "48007", "<")
            grid = evaluate_counterfactual_grid(
                _predicate(comparator="==", threshold="1000001"), _evidence("0"),
                values=[1000000, 1234567], now_utc=POST,
            )
            return (
                evaluate_falsifier(spec, _evidence("2234567"), now_utc=POST).to_dict(),
                finding.to_dict(),
                [item.to_dict() for item in lint_draft_arithmetic(draft)],
                parse_bls_employment_situation(release, grid_step=Decimal("1000")).to_dict(),
                grid,
            )

        normal = snapshot()
        with localcontext() as context:
            context.prec = 3
            constrained = snapshot()
        self.assertEqual(constrained, normal)
        self.assertEqual(normal[0]["margin"], "1234567")
        self.assertEqual(
            (normal[1]["post_delta_value"], normal[1]["required_delta"], normal[1]["shortfall"]),
            ("80431", "-118000", "32999"),
        )


# --- BLS parser ------------------------------------------------------------


class BLSParserTests(_OfflineTestCase):
    def _assert_code(self, code: str, text: str, **kwargs):
        with self.assertRaises(BLSReleaseError) as error:
            parse_bls_employment_situation(text, **kwargs)
        self.assertEqual(error.exception.code, code)

    def test_parse_real_corpus_releases(self):
        september = parse_bls_employment_situation(
            SEP_RELEASE.read_text(encoding="utf-8"), expected_release_month=("SEPTEMBER", 2026)
        )
        october = parse_bls_employment_situation(
            OCT_RELEASE.read_text(encoding="utf-8"), expected_release_month=(10, 2026)
        )
        self.assertEqual((september.usdl_id, october.usdl_id), ("USDL-26-1549", "USDL-26-1632"))
        self.assertEqual(september.headline_change, Decimal("29000"))
        self.assertEqual(
            [(r.month, r.delta) for r in october.revisions],
            [("AUGUST", Decimal("53000")), ("SEPTEMBER", Decimal("31000"))],
        )
        self.assertEqual(october.combined_revision, Decimal("84000"))
        self.assertEqual(october.release_datetime_utc, "2026-11-06T13:30:00Z")

    def test_parse_strips_html(self):
        page = (
            "<html><head><script>var x = 'THE EMPLOYMENT SITUATION -- MAY 2020';</script></head><body>"
            "<h2>THE EMPLOYMENT SITUATION -- NOVEMBER 2026</h2>"
            "<p>The change in total nonfarm payroll employment for <span>September</span> was revised down by "
            "31,000, from +60,000 to&nbsp;+29,000, and the change for October was revised up by 1,000, "
            "from +165,000 to +166,000.</p></body></html>"
        )
        parsed = parse_bls_employment_situation(page, expected_release_month=("NOVEMBER", 2026))
        self.assertEqual([r.delta for r in parsed.revisions], [Decimal("-31000"), Decimal("1000")])

    def test_parse_bare_entities_and_parenthetical_decline(self):
        text = _release(headline="Total nonfarm payroll employment fell in November (12,000)").replace(
            "THE EMPLOYMENT SITUATION -- NOVEMBER 2026", "THE EMPLOYMENT SITUATION &mdash; NOVEMBER&nbsp;2026"
        )
        parsed = parse_bls_employment_situation(text, expected_release_month=("NOVEMBER", 2026))
        self.assertEqual(parsed.headline_change, Decimal("-12000"))

    def test_parse_flat_revision(self):
        for word in ["unrevised", "unchanged"]:
            with self.subTest(word=word):
                parsed = parse_bls_employment_situation(_release(0, 0, flat_word=word))
                self.assertEqual([r.delta for r in parsed.revisions], [0, 0])
                self.assertEqual(parsed.revisions[0].previous, Decimal("60000"))

    def test_parse_fails_closed_on_mismatch_and_wrong_month(self):
        broken = _release(-31000, -5000).replace("to +29,000", "to +28,000")
        self._assert_code("REVISION_ARITHMETIC_MISMATCH", broken)
        self._assert_code(
            "RELEASE_MONTH_MISMATCH", OCT_RELEASE.read_text(encoding="utf-8"),
            expected_release_month=("NOVEMBER", 2026),
        )

    def test_parse_rejects_wrong_revision_year(self):
        original = OCT_RELEASE.read_text(encoding="utf-8")
        altered = original.replace("employment for August was revised", "employment for August 2025 was revised")
        self.assertNotEqual(altered, original)
        self._assert_code("REVISION_YEAR_MISMATCH", altered)

    def test_parse_rejects_trailing_digits_and_bad_or_missing_times(self):
        self._assert_code("RELEASE_TITLE_MISSING", _release().replace("NOVEMBER 2026", "NOVEMBER 20260"))
        for altered in [
            _release().replace("December 4, 2026", "December 4, 20260"),
            _release().replace("Transmission is embargoed until", "Transmission follows at"),
        ]:
            with self.subTest(altered=altered[:80]):
                self.assertIsNone(parse_bls_employment_situation(altered).release_datetime_utc)
        self._assert_code("RELEASE_DATETIME_INVALID", _release().replace("8:30 a.m.", "20:30 a.m."))

    def test_parse_rejects_off_grid_figures_when_a_grid_is_required(self):
        text = _release(-31001, 0)
        self.assertEqual(parse_bls_employment_situation(text).revisions[0].delta, Decimal("-31001"))
        self._assert_code("OFF_PUBLICATION_GRID", text, grid_step=Decimal("1000"))

    def test_parse_rejects_contradictory_second_combined_statement(self):
        first = " With these revisions, employment in September and October combined is 147,000 lower than previously."
        parsed = parse_bls_employment_situation(_release() + first)
        self.assertEqual(parsed.combined_revision, Decimal("-147000"))
        cases = [
            (
                " Employment in September and October combined is 1,000 higher than previously.",
                "CONFLICTING_REVISION_STATEMENTS",
            ),
            (" Employment in September and October combined was 1,000 higher.", "COMBINED_SENTENCE_UNPARSED"),
        ]
        for second, code in cases:
            with self.subTest(code=code):
                self._assert_code(code, _release() + first + second)

    def test_parse_rejects_competing_single_month_revision_clauses(self):
        lead = " The change in total nonfarm payroll employment for "
        july = " The change for July was revised up by 2,000, from +10,000 to +12,000."
        conflict = "CONFLICTING_REVISION_STATEMENTS"
        cases = [
            (lead + "September was revised down by 35,000, from +60,000 to +25,000.", conflict),
            (lead + "September was unrevised at +60,000.", conflict),
            (lead + "September was unrevised.", conflict),
            (" Employment for October was revised downward by 118,000.", conflict),
            (" The estimate for October was revised down by 117,000 to +47,000.", conflict),
            (july + " The change for July was revised up by 3,000, from +10,000 to +13,000.", conflict),
            (july + " Hiring for July was revised up by 2,000 to +13,000.", conflict),
            (lead + "September was revised down by 30,000, from +60,000 to +25,000.", "REVISION_ARITHMETIC_MISMATCH"),
            (lead + "September 2025 was revised down by 30,000, from +60,000 to +30,000.", "REVISION_YEAR_MISMATCH"),
        ]
        for extra, code in cases:
            with self.subTest(extra=extra):
                self._assert_code(code, _release() + extra)

    def test_parse_accepts_agreeing_restatements_and_other_units(self):
        baseline = parse_bls_employment_situation(_release())
        for extra in [
            " The change for September 2026 was revised down by 30,000, from +60,000 to +30,000.",
            " The change for July was revised up by 2,000, from +10,000 to +12,000.",
            " The average workweek for September was unchanged at 34.3 hours.",
            " Average hourly earnings for September was revised up by 2 cents.",
        ]:
            with self.subTest(extra=extra):
                self.assertEqual(parse_bls_employment_situation(_release() + extra), baseline)

    def test_parse_rejects_conflicting_release_ids_and_timestamps(self):
        notice = " Transmission is embargoed until 8:30 a.m. (ET) Friday, December {}, 2026"
        cases = [
            (" USDL-26-9999", "CONFLICTING_USDL_IDS"),
            (notice.format(11), "CONFLICTING_RELEASE_TIMESTAMPS"),
            (notice.format(4).replace("8:30", "10:00"), "CONFLICTING_RELEASE_TIMESTAMPS"),
            (" For release 10:00 a.m. (ET) Friday, December 4, 2026", "CONFLICTING_RELEASE_TIMESTAMPS"),
        ]
        for extra, code in cases:
            with self.subTest(extra=extra):
                self._assert_code(code, _release() + extra)
        repeated = _release() + " USDL-26-0000" + notice.format(4)
        self.assertEqual(parse_bls_employment_situation(repeated), parse_bls_employment_situation(_release()))
        # Announcing the next release is not a second timestamp for this one.
        for schedule in [
            " The next report is scheduled to be published on Friday, January 8, 2027, at 8:30 a.m. (ET).",
            " The next report is scheduled for release at 8:30 a.m. (ET) Friday, January 8, 2027.",
        ]:
            with self.subTest(schedule=schedule):
                parsed = parse_bls_employment_situation(_release() + schedule)
                self.assertEqual(parsed.release_datetime_utc, "2026-12-04T13:30:00Z")


# --- Arithmetic linter -----------------------------------------------------


def _check(baseline, delta, threshold, comparator, **kwargs):
    return check_signed_delta_consistency(
        baseline_value=baseline,
        claimed_delta=delta,
        target_threshold=threshold,
        target_comparator=comparator,
        precision_step="1000",
        **kwargs,
    )


def _october_claim(verb_phrase="subtracts at least 118,000", period="October 2026", threshold="+48,000") -> str:
    return (
        "The initial October 2026 estimate of +165,000 stands. "
        f"If the next release {verb_phrase} jobs from {period}, "
        f"pulling October's revised print below {threshold}, the thesis collapses."
    )


class ArithmeticLinterTests(_OfflineTestCase):
    def test_insufficient_cut(self):
        [finding] = _check("165000", "-85000", "48000", "<")
        self.assertEqual(finding.code, "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET")
        self.assertEqual(
            (finding.post_delta_value, finding.required_delta, finding.shortfall), (80000, -118000, 33000)
        )

    def test_direction_mismatch(self):
        codes = [item.code for item in _check("165000", "5000", "48000", "<")]
        self.assertEqual(codes, ["SIGNED_DELTA_DIRECTION_MISMATCH", "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET"])

    def test_upward_case(self):
        [finding] = _check("29000", "10000", "60000", ">=")
        self.assertEqual((finding.required_delta, finding.shortfall), (31000, 21000))
        self.assertEqual(_check("29000", "31000", "60000", ">="), [])

    def test_exact_boundary(self):
        [finding] = _check("165000", "-117000", "48000", "<")
        self.assertEqual(finding.shortfall, 1000)
        self.assertEqual(_check("165000", "-118000", "48000", "<"), [])
        self.assertEqual(_check("165000", "-118000", "47000", "<="), [])

    def test_off_grid_baseline_and_threshold(self):
        for delta, shortfall in [("-301", 699), ("-300", 700)]:
            with self.subTest(delta=delta):
                [finding] = _check("-2000", delta, "-2300", "<")
                self.assertEqual(finding.code, "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET")
                self.assertEqual((finding.required_delta, finding.shortfall), (-1000, shortfall))
        self.assertEqual(_check("-2000", "-1000", "-2300", "<"), [])

    def test_extreme_precision_spread_is_never_rounded(self):
        def check(delta):
            return check_signed_delta_consistency(
                baseline_value=Decimal("1e40"),
                claimed_delta=delta,
                target_threshold=Decimal("1e40"),
                target_comparator="<",
                precision_step=Decimal("1e-40"),
            )

        self.assertEqual(check(Decimal("-1e-40")), [])
        findings = {item.code: item for item in check(Decimal("0"))}
        self.assertEqual(
            sorted(findings), ["SIGNED_DELTA_DIRECTION_MISMATCH", "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET"]
        )
        short = findings["SIGNED_DELTA_INSUFFICIENT_FOR_TARGET"]
        self.assertEqual(short.shortfall, Decimal("1e-40"))
        self.assertEqual(short.required_delta, Decimal("-1e-40"))
        self.assertEqual(short.post_delta_value, Decimal("1e40"))
        with self.assertRaises(ValueError):
            _check("1." + "1" * 10_001, "0", "0", "<")

    def test_non_terminating_grid_quotient_is_exact(self):
        [finding] = check_signed_delta_consistency(
            baseline_value="1e40", claimed_delta="0", target_threshold="0", target_comparator="<",
            precision_step="3e-40",
        )[1:]
        required = Fraction(finding.required_delta)
        step = Fraction(Decimal("3e-40"))
        self.assertEqual((required / step).denominator, 1)
        self.assertTrue(required < -(10**40) <= required + step)

    def test_falsifier_margin_and_boundary_gap_are_never_rounded(self):
        exact = Fraction(10**40) - Fraction(1, 10**40)
        result = evaluate_falsifier(
            _predicate(comparator="<", threshold="1e40"), _evidence("1e-40"), now_utc=POST
        )
        self.assertEqual(Fraction(Decimal(decimal_str(result.margin))), exact)
        grid = evaluate_counterfactual_grid(
            _predicate(threshold="1e40"), _evidence("0"), values=["1e-40", "1e40"], now_utc=POST
        )
        [boundary] = grid["flip_boundaries"]
        self.assertEqual(Fraction(Decimal(boundary["gap_between_points"])), exact)

    def test_finalized_period_scope_mismatch(self):
        [finding] = _check(
            "165000",
            "-118000",
            "48000",
            "<",
            delta_scope_periods=("2026-09", "2026-10"),
            prior_pulse_scope_periods=("2026-08", "2026-09"),
            finalized_periods=("2026-08",),
        )
        self.assertEqual(finding.code, "SCOPE_FINALIZED_PERIOD_MISMATCH")
        self.assertIn("2026-08", finding.message)

    def test_lint_catches_both_edition_2_defects(self):
        findings = lint_draft_arithmetic(DRAFT_06B.read_text(encoding="utf-8"))
        self.assertEqual(
            sorted(item.code for item in findings),
            ["SCOPE_FINALIZED_PERIOD_MISMATCH", "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET"],
        )
        short = next(item for item in findings if item.code == "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET")
        self.assertEqual((short.baseline_value, short.claimed_delta, short.shortfall), (165000, -85000, 33000))

    def test_lint_corrected_negative_control(self):
        for magnitude, codes in [("118,000", []), ("85,000", ["SIGNED_DELTA_INSUFFICIENT_FOR_TARGET"])]:
            with self.subTest(magnitude=magnitude):
                draft = _october_claim(f"subtracts at least {magnitude}")
                [claim] = extract_delta_claims(draft)
                self.assertTrue(claim.checked)
                self.assertEqual([item.code for item in lint_draft_arithmetic(draft)], codes)

    def test_lint_september_only_scope_cannot_move_october(self):
        draft = _october_claim(period="September 2026")
        self.assertEqual([item.code for item in lint_draft_arithmetic(draft)], ["SCOPE_TARGET_PERIOD_MISMATCH"])

    def test_lint_double_negative(self):
        draft = _october_claim("subtracts at least -118,000")
        self.assertEqual([item.code for item in lint_draft_arithmetic(draft)], ["SIGNED_DELTA_DIRECTION_MISMATCH"])

    def test_lint_finalized_month_without_a_pulse(self):
        draft = (
            "August 2026 is now final. "
            "If the next release subtracts at least 31,000 jobs from August 2026, the thesis collapses."
        )
        self.assertEqual([item.code for item in lint_draft_arithmetic(draft)], ["SCOPE_FINALIZED_PERIOD_MISMATCH"])

    def test_lint_reads_a_bare_threshold(self):
        draft = _october_claim("subtracts at least 85,000", threshold="48000")
        [claim] = extract_delta_claims(draft)
        self.assertEqual((claim.target_threshold, claim.checked), (48000, True))
        self.assertEqual(
            [item.code for item in lint_draft_arithmetic(draft)], ["SIGNED_DELTA_INSUFFICIENT_FOR_TARGET"]
        )

    def test_lint_ignores_a_negated_claim(self):
        draft = (
            "The initial October 2026 estimate of +165,000 stands. "
            "The next release cannot subtract 85,000 jobs from October 2026, "
            "pulling October's revised print below +48,000."
        )
        self.assertEqual(extract_delta_claims(draft), [])
        self.assertEqual(lint_draft_arithmetic(draft), [])

    def test_lint_long_space_run_is_fast(self):
        draft = "If the next release subtracts" + " " * 16000 + "nothing is claimed."
        started = time.perf_counter()
        self.assertEqual(lint_draft_arithmetic(draft), [])
        self.assertLess(time.perf_counter() - started, 0.1)

    def test_bet_brief_is_checked_and_clean(self):
        brief = BET_MD.read_text(encoding="utf-8")
        self.assertEqual(lint_draft_arithmetic(brief), [])
        claims = extract_delta_claims(brief)
        self.assertTrue(all(claim.checked for claim in claims))
        self.assertEqual(
            sorted((c.target_period, c.claimed_delta, c.target_threshold, c.baseline_value) for c in claims),
            [("2026-09", -31000, 29000, 60000), ("2026-10", -118000, 47000, 165000)],
        )
        self.assertIn(ORACLE, brief)
        self.assertIn(f"REGISTERED_BET_PREDICATE_SHA256 = {ORACLE}", brief)


# --- December 4 bet verifier -------------------------------------------------


class BetGateTests(_BetVerifierTestCase):
    def test_pre_embargo_offline(self):
        result = self.vb.verify_bet(as_of=PRE)
        self.assertEqual(result["verdict"], "PRE_EMBARGO_PENDING")
        self.assertEqual(result["seconds_until_embargo"], 408600)
        self.assertEqual(result["predicate_sha256"], ORACLE)
        self.assertEqual(result["embargo_utc"], "2026-12-04T13:30:00Z")
        self.assertEqual(result["cost_usd"], 0.0)
        self.assertIs(result["definitive_judgment"], False)
        self.assertEqual(self.vb.exit_code_for(result), 0)

    def test_live_before_the_real_embargo_never_touches_network_or_evidence(self):
        for modes in [{"live": True}, {"live": True, "use_gather": True}, {"live": False, "use_gather": True}]:
            with self.subTest(modes=modes):
                calls, spy = self._spy()
                result = self._live(JUST_BEFORE, fetcher=spy, gatherer=spy, **modes)
                self.assertEqual(result["verdict"], "PRE_EMBARGO_PENDING")
                self.assertEqual(result["seconds_until_embargo"], 1)
                self.assertIs(result["network_fetch_attempted"], False)
                self.assertEqual(calls, [])
        # A missing release file proves that nothing is read before the embargo.
        unread = self.vb.verify_bet(as_of=PRE, release_file=VIRTUAL_DIR / "absent.txt")
        self.assertEqual(unread["verdict"], "PRE_EMBARGO_PENDING")

    def test_as_of_is_forbidden_with_network_modes(self):
        for modes in [{"live": True}, {"use_gather": True}, {"live": True, "use_gather": True}]:
            for as_of in [POST, PRE]:
                with self.subTest(modes=modes, as_of=as_of):
                    calls, spy = self._spy()
                    # The real clock is still before the embargo, so --as-of is the only thing claiming otherwise.
                    with self._clock(PRE):
                        result = self.vb.verify_bet(as_of=as_of, fetcher=spy, gatherer=spy, **modes)
                    self.assertEqual(result["verdict"], "DATA_INVALID")
                    self.assertEqual(result["reason_codes"], ["AS_OF_FORBIDDEN_WITH_LIVE"])
                    self.assertIs(result["network_fetch_attempted"], False)
                    self.assertEqual(calls, [])

    def test_resealed_bet_fails_the_registered_pin(self):
        document = _bet_document()
        document["clauses"][0]["threshold"] = "-1000"
        resealed = CompositeFalsifier.from_dict(document).predicate_sha256()
        document["predicate_sha256"] = resealed
        with self._virtual_bet(document) as path:
            calls, spy = self._spy()
            live = self._live(bet_file=path, fetcher=spy, gatherer=spy)
            results = [
                self.vb.verify_bet(bet_file=path, as_of=PRE),
                self._simulate(_release_bytes(), bet_path=path),
            ]
            overridden = self._simulate(_release_bytes(), bet_path=path, expected_predicate_sha256=resealed)
            pinned = _release_bytes(-31000, 0)
            overridden_pinned = self.vb.evaluate_bet_release_bytes(
                pinned, bet_path=path, as_of_utc=POST, expected_sha256=hashlib.sha256(pinned).hexdigest(),
                expected_predicate_sha256=resealed,
            )
        for result in results:
            self.assertEqual(result["verdict"], "DATA_INVALID")
            self.assertEqual(result["reason_codes"], ["REGISTERED_PREDICATE_HASH_MISMATCH"])
        self.assertEqual(live["reason_codes"], ["PREDICATE_OVERRIDE_FORBIDDEN_WITH_LIVE"])
        self.assertEqual(calls, [])
        self.assertIs(overridden["predicate_pin_overridden"], True)
        self.assertEqual(overridden_pinned["verdict"], "FALSIFIER_MET")
        self.assertIs(overridden_pinned["definitive_judgment"], False)

    def test_tampered_predicate(self):
        for tamper in ["threshold", "stored_hash"]:
            with self.subTest(tamper=tamper):
                document = _bet_document()
                if tamper == "threshold":
                    document["clauses"][0]["threshold"] = "-1000"
                else:
                    document["predicate_sha256"] = "UNSEALED"
                result = self._simulate_pre_embargo(document)
                self.assertEqual(result["verdict"], "DATA_INVALID")
                self.assertEqual(result["reason_codes"], ["PREDICATE_HASH_MISMATCH"])
                self.assertEqual(self.vb.exit_code_for(result), 2)

    def test_pin_is_the_registered_digest(self):
        self.assertEqual(self.vb.REGISTERED_BET_PREDICATE_SHA256, ORACLE)
        wrong = self.vb.verify_bet(as_of=PRE, expected_predicate_sha256="")
        self.assertEqual(wrong["reason_codes"], ["REGISTERED_PREDICATE_HASH_MISMATCH"])
        self.assertEqual(self.vb.REGISTERED_BET_EMBARGO_UTC, "2026-12-04T13:30:00Z")
        self.assertEqual({clause.embargo_utc for clause in _bet_spec().clauses}, {self.vb.REGISTERED_BET_EMBARGO_UTC})

    def _simulate_pre_embargo(self, document: dict) -> dict:
        with self._virtual_bet(document) as path:
            return self.vb.evaluate_bet_release_bytes(b"", bet_path=path, as_of_utc=PRE, simulate=True)

    def test_network_modes_refuse_any_predicate_override(self):
        document, early = self._early_embargo_bet()
        wrong = "0" * 64
        cases = [
            ("early bet, matching override", True, early),
            ("early bet, no override", True, None),
            ("early bet, registered override", True, self.vb.REGISTERED_BET_PREDICATE_SHA256),
            ("registered bet, wrong override", False, wrong),
            ("registered bet, empty override", False, ""),
        ]
        modes = [{"live": True}, {"live": False, "use_gather": True}, {"live": True, "use_gather": True}]
        for name, use_early_bet, expected in cases:
            for mode in modes:
                for instant in (PRE, JUST_BEFORE, POST):
                    with self.subTest(name=name, mode=mode, instant=instant):
                        calls, spy = self._spy()
                        with self._virtual_bet(document if use_early_bet else _bet_document()) as path:
                            result = self._live(
                                instant, bet_file=path, expected_predicate_sha256=expected,
                                fetcher=spy, gatherer=spy, **mode,
                            )
                        self.assertEqual(result["verdict"], "DATA_INVALID")
                        self.assertEqual(result["reason_codes"], ["PREDICATE_OVERRIDE_FORBIDDEN_WITH_LIVE"])
                        self.assertIs(result["network_fetch_attempted"], False)
                        self.assertIs(result["definitive_judgment"], False)
                        self.assertEqual(result["fetch_attempts"], [])
                        self.assertEqual(calls, [])
                        self.assertEqual(self.vb.exit_code_for(result), 2)

    def test_cli_override_with_an_earlier_embargo_bet_never_reaches_the_network(self):
        document, early = self._early_embargo_bet()
        for flag in ("--live", "--use-gather"):
            with self.subTest(flag=flag):
                calls, spy = self._spy()
                argv = ["--expected-predicate-sha256", early, flag, "--json"]
                with self._virtual_bet(document) as path, self._clock(PRE):
                    with mock.patch.object(self.vb, "fetch_authorized_https", spy):
                        with mock.patch.object(self.vb, "gather_bls_candidates", spy):
                            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                                code = self.vb.main(["--bet-file", str(path), *argv])
                receipt = json.loads(stdout.getvalue())
                self.assertEqual(code, 2)
                self.assertEqual(receipt["reason_codes"], ["PREDICATE_OVERRIDE_FORBIDDEN_WITH_LIVE"])
                self.assertIs(receipt["network_fetch_attempted"], False)
                self.assertEqual(calls, [])

    def test_registered_embargo_floors_network_modes_even_if_the_pin_check_passes(self):
        document, early = self._early_embargo_bet()
        for mode in [{"live": True}, {"live": False, "use_gather": True}]:
            with self.subTest(mode=mode):
                calls, spy = self._spy()
                # Moving the pin isolates the embargo floor, which must hold without help from the pin check.
                with mock.patch.object(self.vb, "REGISTERED_BET_PREDICATE_SHA256", early):
                    with self._virtual_bet(document) as path:
                        result = self._live(JUST_BEFORE, bet_file=path, fetcher=spy, gatherer=spy, **mode)
                self.assertEqual(result["verdict"], "PRE_EMBARGO_PENDING", result["reason_codes"])
                self.assertEqual(result["reason_codes"], ["PRE_EMBARGO"])
                self.assertEqual(result["embargo_utc"], "2026-12-04T13:30:00Z")
                self.assertEqual(result["seconds_until_embargo"], 1)
                self.assertIs(result["network_fetch_attempted"], False)
                self.assertEqual(calls, [])


class BetEvidenceTests(_BetVerifierTestCase):
    def test_local_release_requires_a_pin_or_simulation(self):
        data = _release_bytes(-31000, 0)
        with self._virtual_files({"release.txt": data}) as paths:
            path = paths["release.txt"]
            bare = self.vb.verify_bet(release_file=path, as_of=POST)
            wrong = self.vb.verify_bet(release_file=path, as_of=POST, expected_sha256="0" * 64)
            malformed = self.vb.verify_bet(release_file=path, as_of=POST, expected_sha256="abc")
            both = self.vb.verify_bet(release_file=path, as_of=POST, expected_sha256="0" * 64, simulate=True)
            simulated = self.vb.verify_bet(release_file=path, as_of=POST, simulate=True)
            pinned = self.vb.verify_bet(
                release_file=path, as_of=POST, expected_sha256=hashlib.sha256(data).hexdigest()
            )
        refusals = [
            (bare, "UNAUTHENTICATED_LOCAL_FILE"),
            (wrong, "EXPECTED_SHA256_MISMATCH"),
            (malformed, "EXPECTED_SHA256_INVALID"),
            (both, "CONFLICTING_EVIDENCE_MODES"),
        ]
        for result, reason in refusals:
            with self.subTest(reason=reason):
                self.assertEqual(result["verdict"], "DATA_INVALID")
                self.assertEqual(result["reason_codes"], [reason])
                self.assertIs(result["definitive_judgment"], False)
                self.assertIs(result["evidence_authenticated"], False)
        self.assertIn("--expected-sha256", bare["message"])
        self.assertIn("--simulate", bare["message"])
        for result, mode, definitive in [
            (simulated, "offline_simulation", False),
            (pinned, "offline_pinned_release_file", True),
        ]:
            with self.subTest(mode=mode):
                self.assertEqual(result["verdict"], "FALSIFIER_MET")
                self.assertEqual(result["provenance_mode"], mode)
                self.assertEqual(result["evidence"]["provenance"], mode)
                self.assertIs(result["definitive_judgment"], definitive)
                self.assertIs(result["evidence_authenticated"], definitive)

    def test_in_memory_helper_has_the_same_gates(self):
        data = _release_bytes()
        bare = self.vb.evaluate_bet_release_bytes(data, as_of_utc=POST)
        self.assertEqual(bare["reason_codes"], ["UNAUTHENTICATED_LOCAL_FILE"])
        early = self.vb.evaluate_bet_release_bytes(data, as_of_utc=PRE, simulate=True)
        self.assertEqual(early["verdict"], "PRE_EMBARGO_PENDING")
        pinned = self.vb.evaluate_bet_release_bytes(
            data, as_of_utc=POST, expected_sha256=hashlib.sha256(data).hexdigest()
        )
        self.assertEqual((pinned["verdict"], pinned["definitive_judgment"]), ("NO_NEW_EDITION_HELD", True))

    def test_post_embargo_boundaries(self):
        cases = [
            (-30000, -117000, "NO_NEW_EDITION_HELD"),
            (-31000, 0, "FALSIFIER_MET"),
            (-30000, 0, "NO_NEW_EDITION_HELD"),
            (0, -118000, "FALSIFIER_MET"),
            (0, -117000, "NO_NEW_EDITION_HELD"),
            (0, 0, "NO_NEW_EDITION_HELD"),
            (12000, 4000, "NO_NEW_EDITION_HELD"),
        ]
        for sep_delta, oct_delta, expected in cases:
            with self.subTest(sep_delta=sep_delta, oct_delta=oct_delta):
                result = self._simulate(_release(sep_delta, oct_delta))
                self.assertEqual(result["verdict"], expected, result["reason_codes"])
                self.assertEqual(
                    [item["observed_value"] for item in result["clause_results"]], [str(sep_delta), str(oct_delta)]
                )
                self.assertEqual(self.vb.exit_code_for(result), 0)

    def test_release_identity_grid_and_baselines(self):
        cases = [
            (_release().replace("USDL-26-0000\n", ""), "USDL_ID_MISSING"),
            (_release().replace("Transmission is embargoed until", "Released at"), "RELEASE_TIMESTAMP_MISSING"),
            (_release().replace("December 4, 2026", "December 4, 20260"), "RELEASE_TIMESTAMP_MISSING"),
            (_release().replace("Bureau of Labor Statistics", "Bureau of Estimates"), "BLS_AUTHORITY_MARKER_MISSING"),
            (_release(-31001, 0), "OFF_PUBLICATION_GRID"),
            (_release(headline=HEADLINE.replace("50,000", "50,001")), "OFF_PUBLICATION_GRID"),
            (_release(-31000, -5000, sep_previous=61000), "BASELINE_MISMATCH"),
            (_release(-31000, -5000, oct_previous=164000), "BASELINE_MISMATCH"),
            (_release(-31000, -5000, day=18), "EVIDENCE_OUTSIDE_WINDOW"),
        ]
        for text, reason in cases:
            with self.subTest(reason=reason):
                data = text.encode("utf-8")
                pinned = self.vb.evaluate_bet_release_bytes(
                    data, as_of_utc=POST, expected_sha256=hashlib.sha256(data).hexdigest()
                )
                for result in (self._simulate(data), pinned, self._live(fetcher=lambda url, raw=data: (raw, url))):
                    self.assertEqual(result["verdict"], "DATA_INVALID")
                    self.assertIn(reason, result["reason_codes"])
                    self.assertIs(result["definitive_judgment"], False)
                    self.assertEqual(self.vb.exit_code_for(result), 2)

    def test_conflicting_release_statements_are_data_invalid(self):
        cases = [
            (
                " The change in total nonfarm payroll employment for September was revised down by 35,000, "
                "from +60,000 to +25,000.",
                "CONFLICTING_REVISION_STATEMENTS",
            ),
            (" USDL-26-9999", "CONFLICTING_USDL_IDS"),
            (
                " Transmission is embargoed until 8:30 a.m. (ET) Friday, December 11, 2026",
                "CONFLICTING_RELEASE_TIMESTAMPS",
            ),
        ]
        for extra, reason in cases:
            with self.subTest(reason=reason):
                data = (_release() + extra).encode("utf-8")
                pinned = self.vb.evaluate_bet_release_bytes(
                    data, as_of_utc=POST, expected_sha256=hashlib.sha256(data).hexdigest()
                )
                with self._virtual_files({"release.txt": data}) as paths:
                    from_file = self.vb.verify_bet(release_file=paths["release.txt"], as_of=POST, simulate=True)
                for result in (pinned, from_file):
                    self.assertEqual(result["verdict"], "DATA_INVALID")
                    self.assertEqual(result["reason_codes"], [reason])
                    self.assertIs(result["definitive_judgment"], False)
                live = self._live(fetcher=lambda url, raw=data: (raw, url))
                self.assertEqual(live["verdict"], "DATA_INVALID")
                self.assertEqual(live["reason_codes"], ["LIVE_FETCH_FAILED", reason])

    def test_release_timestamp_after_the_judging_instant_is_refused(self):
        result = self.vb.evaluate_bet_release_bytes(
            _release_bytes(), as_of_utc="2026-12-04T13:30:00Z", simulate=True
        )
        self.assertEqual(result["verdict"], "NO_NEW_EDITION_HELD")
        future = self._simulate(_release(day=5))
        self.assertEqual(future["reason_codes"], ["EVIDENCE_FUTURE_TIMESTAMP"])

    def test_wrong_month_release(self):
        result = self.vb.verify_bet(release_file=OCT_RELEASE, as_of=POST, simulate=True)
        self.assertEqual(result["verdict"], "DATA_INVALID")
        self.assertEqual(result["reason_codes"], ["RELEASE_MONTH_MISMATCH"])

    def test_spoofed_source_and_missing_inputs(self):
        spoofed = self._simulate(_release(), source_url="https://bls.gov.evil.example/x")
        self.assertEqual(spoofed["reason_codes"], ["SOURCE_AUTHORITY_MISMATCH"])
        absent = self.vb.verify_bet(release_file=VIRTUAL_DIR / "absent.txt", as_of=POST, simulate=True)
        self.assertEqual(absent["reason_codes"], ["RELEASE_FILE_UNREADABLE"])
        self.assertEqual(
            self.vb.verify_bet(bet_file=VIRTUAL_DIR / "absent.json")["reason_codes"], ["BET_FILE_INVALID"]
        )
        neither = self.vb.verify_bet(as_of=POST)
        self.assertEqual(neither["reason_codes"], ["LIVE_FETCH_OR_RELEASE_FILE_REQUIRED"])
        self.assertEqual(self.vb.exit_code_for(neither), 2)
        self.assertEqual(self.vb.verify_bet(as_of="tomorrow")["reason_codes"], ["AS_OF_INVALID"])


class BetLiveTests(_BetVerifierTestCase):
    def _failing_fetch(self, url):
        raise self.vb.FetchError("FETCH_TRANSPORT_ERROR")

    def test_live_all_urls_still_serving_october(self):
        raw = OCT_RELEASE.read_bytes()
        result = self._live(fetcher=lambda url: (raw, url))
        self.assertEqual(result["verdict"], "DATA_INVALID")
        self.assertEqual(result["reason_codes"], ["LIVE_FETCH_FAILED", "RELEASE_MONTH_MISMATCH"])
        self.assertEqual(len(result["fetch_attempts"]), 2)
        self.assertIsNone(result["evidence"])

    def test_live_uses_first_valid_release(self):
        urls = _bet_document()["official_urls"]

        def fetcher(url):
            if url == urls[0]:
                raise self.vb.FetchError("FETCH_HTTP_ERROR", "HTTP 403")
            return _release_bytes(-31000, 0), url

        result = self._live(fetcher=fetcher)
        self.assertEqual(result["verdict"], "FALSIFIER_MET")
        self.assertEqual(result["evidence"]["source_url"], urls[1])
        self.assertEqual(result["provenance_mode"], "direct_https_fetch")
        self.assertIs(result["definitive_judgment"], True)
        self.assertEqual(
            [item["status"] for item in result["fetch_attempts"]], ["FETCH_HTTP_ERROR", "NOVEMBER_2026_RELEASE"]
        )

    def test_live_falls_back_after_a_failed_evaluation(self):
        cases = [
            (_release_bytes(-31000, 0, sep_previous=61000), "BASELINE_MISMATCH"),
            (OCT_RELEASE.read_bytes(), "RELEASE_MONTH_MISMATCH"),
            (_release_bytes().replace(b"USDL-26-0000\n", b""), "USDL_ID_MISSING"),
            (_release_bytes(day=18), "EVIDENCE_OUTSIDE_WINDOW"),
            (b"not a release", "RELEASE_TITLE_MISSING"),
        ]
        for primary, status in cases:
            with self.subTest(status=status):
                pages = {NR0: primary, ARCHIVE: _release_bytes(-31000, 0)}
                result = self._live(fetcher=lambda url, served=pages: (served[url], url))
                self.assertEqual(result["verdict"], "FALSIFIER_MET")
                self.assertEqual(result["evidence"]["source_url"], ARCHIVE)
                self.assertEqual(
                    [item["status"] for item in result["fetch_attempts"]], [status, "NOVEMBER_2026_RELEASE"]
                )

    def test_live_rejects_off_domain_urls(self):
        # official_urls sit outside the predicate hash, so the fetch layer has to police them itself.
        document = _bet_document()
        document["official_urls"] = ["https://evil.example/x", "http://www.bls.gov/x"]
        calls = []
        with self._virtual_bet(document) as path:
            result = self._live(bet_file=path, fetcher=calls.append)
        self.assertEqual(calls, [])
        self.assertEqual(result["reason_codes"], ["LIVE_FETCH_FAILED", "FETCH_URL_UNAUTHORIZED"])
        moved = self._live(fetcher=lambda url: (_release_bytes(), "https://evil.example/x"))
        self.assertEqual(moved["reason_codes"], ["LIVE_FETCH_FAILED", "FETCH_REDIRECT_REJECTED"])

    def test_rejected_credential_urls_are_sanitized_everywhere(self):
        document = _bet_document()
        document["official_urls"] = [_credential_url()]
        with self._virtual_bet(document) as path:
            live = self._live(
                bet_file=path, use_gather=True, fetcher=self._failing_fetch, gatherer=lambda: [_credential_url()]
            )
            outputs = []
            for argv in (["--bet-file", str(path), "--live"], ["--bet-file", str(path), "--live", "--json"]):
                with self._clock(POST), contextlib.redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(self.vb.main(argv), 2)
                outputs.append(stdout.getvalue())
        local = self._simulate(_release(), source_url=_credential_url())
        self.assertEqual(local["reason_codes"], ["SOURCE_AUTHORITY_MISMATCH"])
        recorded = "https://evil.com/<redacted-path>"
        self.assertEqual(local["evidence"]["source_url"], recorded)
        self.assertEqual([item["url"] for item in live["fetch_attempts"] if item["url"]], [recorded] * 2)
        outputs += [json.dumps(live), self.vb.render_receipt(live), json.dumps(local), self.vb.render_receipt(local)]
        for output in outputs:
            self.assertIn(recorded, output)
            for part in FAKE_PARTS:
                self.assertNotIn(part, output)

    def test_path_credentials_are_redacted_in_json_and_human_receipts(self):
        short, long = "xyz123456789", "xyz12345678901234567890"
        marker = "-".join(("secret", "token", ""))
        cases = [
            (f"https://evil.example/{marker}{short}/empsit.txt", "https://evil.example/<redacted-path>"),
            (f"https://www.bls.gov/custom/token/{marker}{long}", "https://www.bls.gov/<redacted-path>"),
        ]
        for url, recorded in cases:
            with self.subTest(url=recorded):
                document = _bet_document()
                document["official_urls"] = [url]
                data = _release_bytes()
                local = self._simulate(data, source_url=url)
                with self._virtual_files({"bet.json": json.dumps(document).encode(), "release.txt": data}) as paths:
                    bet = ["--bet-file", str(paths["bet.json"])]
                    live = self._live(
                        bet_file=paths["bet.json"], use_gather=True,
                        fetcher=self._failing_fetch, gatherer=lambda found=url: [found],
                    )
                    outputs = []
                    replay = [
                        "--release-file", str(paths["release.txt"]), "--source-url", url,
                        "--simulate", "--as-of", POST,
                    ]
                    for argv in ([*bet, "--live"], [*bet, *replay]):
                        for extra in ([], ["--json"]):
                            # The post-embargo clock and failing fetcher keep the CLI live run offline.
                            with self._clock(POST), contextlib.redirect_stdout(io.StringIO()) as stdout:
                                with mock.patch.object(self.vb, "fetch_authorized_https", self._failing_fetch):
                                    self.vb.main([*argv, *extra])
                            outputs.append(stdout.getvalue())
                outputs += [
                    json.dumps(local), self.vb.render_receipt(local), json.dumps(live), self.vb.render_receipt(live),
                ]
                self.assertEqual(local["evidence"]["source_url"], recorded)
                self.assertEqual({item["url"] for item in live["fetch_attempts"] if item["url"]}, {recorded})
                for output in outputs:
                    self.assertIn(recorded, output)
                    for part in (marker, short, "custom/token"):
                        self.assertNotIn(part, output)

    def test_sanitize_url_keeps_only_standard_bls_paths(self):
        for url in [
            NR0, ARCHIVE, "https://www.bls.gov/schedule/news_release/empsit.htm",
        ]:
            with self.subTest(kept=url):
                self.assertEqual(self.vb._sanitize_url(url), url)
        opaque = "a1" * 12
        redacted = [
            "https://www.bls.gov/other/page.htm",
            "https://data.bls.gov/cps/a.txt",
            "https://www.bls.gov/news.release/opaque-secret.htm",
            "https://www.bls.gov/news.release/api-key.htm",
            "https://www.bls.gov/ces/Password/x",
            f"https://www.bls.gov/ces/{opaque}",
            f"https://www.bls.gov/news.release/{opaque}.htm",
            "https://www.bls.gov/news.release/%74oken.htm",
            "http://www.bls.gov/news.release/empsit.nr0.htm",
            "https://www.bls.gov.evil.example/news.release/empsit.nr0.htm",
        ]
        for url in redacted:
            with self.subTest(redacted=url):
                scheme, _, rest = url.partition("://")
                self.assertEqual(self.vb._sanitize_url(url), f"{scheme}://{rest.split('/')[0]}/<redacted-path>")
        for url in ["ftp://www.bls.gov/x", "https:///news.release/x.htm", "https://localhost/x", "/news.release/x"]:
            with self.subTest(withheld=url):
                self.assertEqual(self.vb._sanitize_url(url), "<redacted-url>")

    def test_round3_parser_conflict_and_grid_regressions(self):
        base = _release(sep_delta=0, oct_delta=0)
        in_conflict = (
            base
            + "\nNote: total nonfarm payroll employment in September was revised down by 35,000, "
            "from +60,000 to +25,000.\n"
        )
        with self.assertRaises(BLSReleaseError) as ctx:
            parse_bls_employment_situation(in_conflict, expected_release_month=("NOVEMBER", 2026))
        self.assertEqual(ctx.exception.code, "CONFLICTING_REVISION_STATEMENTS")

        tz_conflict = base + "\nFor release 8:30 a.m. (EDT) Friday, December 4, 2026\n"
        with self.assertRaises(BLSReleaseError) as ctx2:
            parse_bls_employment_situation(tz_conflict, expected_release_month=("NOVEMBER", 2026))
        self.assertEqual(ctx2.exception.code, "CONFLICTING_RELEASE_TIMESTAMPS")

        huge = _release(
            sep_delta=0,
            oct_delta=0,
            headline="Total nonfarm payroll employment rose by 10,000,000,000 in November",
        )
        parsed = parse_bls_employment_situation(
            huge, expected_release_month=("NOVEMBER", 2026), grid_step=Decimal("1e-40")
        )
        self.assertEqual(parsed.headline_change, Decimal("10000000000"))

    def test_sanitize_url_withholds_ambiguous_urls(self):
        for url in [
            f"https://{FAKE_USER}:{FAKE_PASS}/rest@evil.com/x",
            f"https://{FAKE_USER}:12?{FAKE_PASS}@evil.com/x",
            f"{FAKE_USER}:{FAKE_PASS}@evil.com/x",
            f"https://evil.com\\{FAKE_PASS}",
        ]:
            with self.subTest(url=url):
                self.assertEqual(self.vb._sanitize_url(url), self.vb.UNSAFE_URL_PLACEHOLDER)
        self.assertEqual(self.vb._sanitize_url(NR0 + "?a=1#b"), NR0)

    def test_gather_never_judges_indexed_text(self):
        indexed = [(ARCHIVE, _release_bytes(0, -118000))]
        result = self._live(use_gather=True, fetcher=self._failing_fetch, gatherer=lambda: indexed)
        self.assertEqual(result["verdict"], "DATA_INVALID")
        self.assertIn("GATHER_NO_DIRECT_GOV_BYTES", result["reason_codes"])
        self.assertIsNone(result["evidence"])
        self.assertIsNone(result["release"])

    def test_gather_discovery_is_fetched_directly(self):
        discovered = "https://www.bls.gov/news.release/discovered.htm"
        requested = []

        def fetcher(url):
            requested.append(url)
            if url != discovered:
                raise self.vb.FetchError("FETCH_HTTP_ERROR")
            return _release_bytes(0, -118000), url

        result = self._live(
            use_gather=True, fetcher=fetcher, gatherer=lambda: ["https://evil.example/x", discovered]
        )
        self.assertEqual(result["verdict"], "FALSIFIER_MET")
        self.assertEqual(result["provenance_mode"], "direct_https_fetch")
        self.assertEqual(result["evidence"]["discovered_by"], "keyless_gather")
        self.assertEqual(requested, [NR0, ARCHIVE, discovered])

    def test_gather_unavailable(self):
        def unavailable():
            raise RuntimeError("not configured")

        result = self._live(use_gather=True, fetcher=self._failing_fetch, gatherer=unavailable)
        self.assertEqual(result["verdict"], "DATA_INVALID")
        self.assertIn("GATHER_UNAVAILABLE", result["reason_codes"])
        self.assertIn("GATHER_NO_DIRECT_GOV_BYTES", result["reason_codes"])


class _ScriptedHTTPS(urllib.request.HTTPSHandler):
    """Serve scripted ``(status, location, body)`` replies without opening a socket."""

    def __init__(self, replies):
        super().__init__()
        self.replies = list(replies)
        self.requested = []

    def https_open(self, req):
        self.requested.append(req.full_url)
        status, location, body = self.replies.pop(0)
        headers = email.message.Message()
        if location:
            headers["Location"] = location
        stream = body if isinstance(body, io.BytesIO) else io.BytesIO(body)
        response = urllib.response.addinfourl(stream, headers, req.full_url, status)
        response.msg = "Scripted"
        return response


class _UndrainableBody(io.BytesIO):
    """A redirect body that records, and refuses, any attempt to read it."""

    def __init__(self, size: int):
        super().__init__(b"x" * size)
        self.reads = 0

    def read(self, *args):
        self.reads += 1
        raise AssertionError("A redirect body was read")


class BetFetchTests(_BetVerifierTestCase):
    def _opener(self, transport):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), self.vb._NoRedirectHandler(), transport)

    def _fetch_error(self, transport, url=NR0, **kwargs) -> str:
        with self.assertRaises(self.vb.FetchError) as error:
            self.vb.fetch_authorized_https(url, opener=self._opener(transport), **kwargs)
        for part in FAKE_PARTS:
            self.assertNotIn(part, str(error.exception))
        return error.exception.code

    def test_redirect_off_authority_is_rejected_before_following(self):
        targets = [
            "https://evil.example/x", "https://bls.gov.evil.example/x", "http://www.bls.gov/x",
            "//evil.example/x", _credential_url(), "",
        ]
        for status in (301, 302, 303, 307, 308):
            for target in targets:
                with self.subTest(status=status, target=target):
                    transport = _ScriptedHTTPS([(status, target, b"")])
                    self.assertEqual(self._fetch_error(transport), "FETCH_REDIRECT_REJECTED")
                    self.assertEqual(transport.requested, [NR0])

    def test_redirect_within_authority_is_followed(self):
        for location in [ARCHIVE, "/news.release/archives/empsit_12042026.htm", "archives/empsit_12042026.htm"]:
            with self.subTest(location=location):
                transport = _ScriptedHTTPS([(302, location, b""), (200, None, b"body")])
                self.assertEqual(
                    self.vb.fetch_authorized_https(NR0, opener=self._opener(transport)), (b"body", ARCHIVE)
                )
                self.assertEqual(transport.requested, [NR0, ARCHIVE])

    def test_oversized_redirect_body_is_closed_without_draining(self):
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                huge = _UndrainableBody(4096)
                transport = _ScriptedHTTPS([(status, ARCHIVE, huge), (200, None, b"body")])
                result = self.vb.fetch_authorized_https(NR0, opener=self._opener(transport), max_bytes=4)
                self.assertEqual(result, (b"body", ARCHIVE))
                self.assertEqual(huge.reads, 0)
                self.assertTrue(huge.closed)

    def test_redirects_are_bounded(self):
        transport = _ScriptedHTTPS([(302, NR0, b"")] * 6)
        self.assertEqual(self._fetch_error(transport), "FETCH_TOO_MANY_REDIRECTS")
        self.assertEqual(len(transport.requested), 6)
        allowed = _ScriptedHTTPS([(302, NR0, b"")] * 5 + [(200, None, b"body")])
        self.assertEqual(self.vb.fetch_authorized_https(NR0, opener=self._opener(allowed)), (b"body", NR0))

    def test_default_opener_never_uses_the_inherited_redirect_loop(self):
        handlers = urllib.request.build_opener(self.vb._NoRedirectHandler()).handlers
        redirectors = [item for item in handlers if isinstance(item, urllib.request.HTTPRedirectHandler)]
        self.assertEqual([type(item) for item in redirectors], [self.vb._NoRedirectHandler])

    def test_fetch_bounds(self):
        for body, limit, code in [(b"12345", 4, "FETCH_TOO_LARGE"), (b"", 4, "FETCH_EMPTY")]:
            with self.subTest(code=code):
                transport = _ScriptedHTTPS([(200, None, body)])
                self.assertEqual(self._fetch_error(transport, max_bytes=limit), code)

    def test_fetch_http_error_and_unauthorized_url(self):
        for status in (206, 403):
            with self.subTest(status=status):
                self.assertEqual(self._fetch_error(_ScriptedHTTPS([(status, None, b"x")])), "FETCH_HTTP_ERROR")
        for url in ("http://www.bls.gov/x", "https://evil.example/x", "www.bls.gov", _credential_url()):
            with self.subTest(url=url):
                self.assertEqual(self._fetch_error(_ScriptedHTTPS([]), url=url), "FETCH_URL_UNAUTHORIZED")


class BetCLITests(_BetVerifierTestCase):
    def _run_main(self, argv):
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            code = self.vb.main(argv)
        return code, stdout.getvalue()

    def test_cli_receipts_and_exit_codes(self):
        code, output = self._run_main(["--as-of", PRE, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["verdict"], "PRE_EMBARGO_PENDING")
        code, receipt = self._run_main(["--as-of", PRE])
        self.assertEqual(code, 0)
        for line in ("verdict=PRE_EMBARGO_PENDING", f"predicate_sha256={ORACLE}", "cost_usd=0.0"):
            self.assertIn(line, receipt)
        code, output = self._run_main(["--as-of", POST])
        self.assertEqual(code, 2)
        self.assertIn("verdict=DATA_INVALID", output)

    def test_cli_live_gates(self):
        with self._clock(PRE):
            code, output = self._run_main(["--live", "--as-of", POST, "--json"])
            self.assertEqual(code, 2)
            receipt = json.loads(output)
            self.assertEqual(receipt["reason_codes"], ["AS_OF_FORBIDDEN_WITH_LIVE"])
            self.assertIs(receipt["network_fetch_attempted"], False)
            code, output = self._run_main(["--live", "--json"])
        self.assertEqual(code, 0)
        receipt = json.loads(output)
        self.assertEqual(receipt["verdict"], "PRE_EMBARGO_PENDING")
        self.assertIs(receipt["network_fetch_attempted"], False)

    def test_cli_local_evidence_flags(self):
        base = ["--release-file", str(OCT_RELEASE), "--as-of", POST, "--json"]
        digest = hashlib.sha256(OCT_RELEASE.read_bytes()).hexdigest()
        cases = [
            ([], "UNAUTHENTICATED_LOCAL_FILE"),
            (["--simulate"], "RELEASE_MONTH_MISMATCH"),
            (["--expected-sha256", digest], "RELEASE_MONTH_MISMATCH"),
            (["--expected-sha256", "0" * 64], "EXPECTED_SHA256_MISMATCH"),
            (["--simulate", "--expected-predicate-sha256", "0" * 64], "REGISTERED_PREDICATE_HASH_MISMATCH"),
        ]
        for extra, reason in cases:
            with self.subTest(extra=extra):
                code, output = self._run_main(base + extra)
                self.assertEqual(code, 2)
                self.assertEqual(json.loads(output)["reason_codes"], [reason])


# --- Milestone verifier ------------------------------------------------------


class MilestoneVerifierTests(_OfflineTestCase):
    def _run_verifier(self, command):
        completed = subprocess.run(
            command,
            cwd="/",
            env={**os.environ, "TMPDIR": "/nonexistent-ro-dir"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        summary = json.loads(completed.stdout)
        self.assertIs(summary["ok"], True)
        self.assertEqual((summary["milestone"], summary["offline"], summary["cost_usd"]), ("M16-S1", True, 0.0))
        return completed

    def test_verify_m16_s1_offline_end_to_end(self):
        self._run_verifier([sys.executable, "-I", "-B", str(VERIFY_SCRIPT), "--offline", "--json"])

    def test_verify_m16_s1_attempts_no_filesystem_writes(self):
        # A bad TMPDIR alone proves little, because tempfile falls back to other directories. The hook is the proof.
        completed = self._run_verifier(
            [sys.executable, "-I", "-B", "-c", READ_ONLY_HARNESS, str(VERIFY_SCRIPT)]
        )
        self.assertIn("VIOLATIONS=[]", completed.stderr)

    def test_error_receipts_withhold_host_paths(self):
        verifier = _load("test_verify_m16_s1", VERIFY_SCRIPT)
        private = "/var/lib/private-host-dir/file.txt"
        failures = [
            FileNotFoundError(2, "No such file or directory", private),
            FileNotFoundError(2, "No such file or directory", str(REPO_ROOT / "missing.txt")),
            AssertionError(f"exited 1: File {private}, line 3 (file://{private}) in {REPO_ROOT}/x.py"),
            KeyError(private),
        ]
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                with mock.patch.object(verifier, "run_verification", side_effect=failure):
                    with contextlib.redirect_stdout(io.StringIO()) as stdout:
                        self.assertEqual(verifier.main(["--offline", "--json"]), 1)
                output = stdout.getvalue()
                self.assertIs(json.loads(output)["ok"], False)
                self.assertNotIn("private-host-dir", output)
                self.assertNotIn(str(REPO_ROOT), output)


if __name__ == "__main__":
    unittest.main()
