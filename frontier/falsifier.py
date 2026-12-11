"""Typed falsifier sidecar, deterministic evaluator, and counterfactual sweep (stdlib only).

A falsifier is a typed, hashable statement of what would change an editorial position: metric, comparator,
``Decimal`` threshold, evidence window, authority domain, and (optionally) the publication pass the figure must be on.
``evaluate_falsifier`` resolves it against hash-bound evidence and fails closed on anything it cannot verify.

The SHA-256 evidence check proves which bytes were judged. It does not prove who published them: ``source_url``
is provenance declared by the caller, and the domain check validates that declaration only.

By default a record must carry the bytes behind its digest and a UTC observation time that is inside the evidence
window and not later than the evaluation instant. All ``Decimal`` arithmetic runs in an isolated context; margins and
flip-boundary gaps use one sized from their operands, so they are never rounded.
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import operator
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from decimal import Context, Decimal, localcontext
from enum import Enum
from fractions import Fraction
from html.parser import HTMLParser
from types import MappingProxyType
from urllib.parse import urlsplit

from frontier._files import canonical_json
from frontier.lint_arithmetic import (
    ArithmeticFinding,
    _exact_decimal_context,
    check_signed_delta_consistency,
    decimal_str,
    lint_draft_arithmetic,
    to_decimal,
)

__all__ = [
    "ArithmeticFinding",
    "BLSEmploymentSituation",
    "BLSReleaseError",
    "COMPARATORS",
    "ClauseEvaluation",
    "CompositeFalsifier",
    "EvidenceRecord",
    "FalsifierEvaluation",
    "FalsifierPredicate",
    "FalsifierVerdict",
    "FlipDistance",
    "MonthRevision",
    "SealedConcession",
    "SealedConcessionEvaluation",
    "check_signed_delta_consistency",
    "compute_flip_distance",
    "decimal_str",
    "evaluate_counterfactual_grid",
    "evaluate_falsifier",
    "evaluate_sealed_concession",
    "format_utc",
    "is_authorized_domain",
    "lint_draft_arithmetic",
    "normalize_release_text",
    "parse_bls_employment_situation",
    "parse_utc_timestamp",
    "to_decimal",
]


class FalsifierVerdict(str, Enum):
    """Closed set of falsifier outcomes."""

    NO_NEW_EDITION_HELD = "NO_NEW_EDITION_HELD"
    FALSIFIER_MET = "FALSIFIER_MET"
    PRE_EMBARGO_PENDING = "PRE_EMBARGO_PENDING"
    DATA_INVALID = "DATA_INVALID"


COMPARATORS = {
    ">=": operator.ge,
    "<=": operator.le,
    ">": operator.gt,
    "<": operator.lt,
    "==": operator.eq,
    "!=": operator.ne,
}

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_UTC_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", re.ASCII)
_HOSTNAME_RE = re.compile(
    r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)
_PREDICATE_KEYS = frozenset(
    {
        "metric_id", "comparator", "threshold", "baseline_value", "window_utc", "source_authority_domain",
        "unit", "description", "required_pass", "observed_value", "sha256_evidence",
    }
)
_COMPOSITE_KEYS = frozenset({"falsifier_id", "logic", "clauses", "description", "prior_baseline_evidence_sha256"})
# Document metadata allowed beside a composite spec. These keys are not covered by ``predicate_sha256``.
_COMPOSITE_ENVELOPE_KEYS = frozenset(
    {
        "schema_version", "title", "target_event", "official_urls", "schedule_citation",
        "pre_registered_at_utc", "predicate_sha256",
    }
)


def _decimal_ctx():
    """Return a context manager for an isolated 50-digit ``Decimal`` context."""
    return localcontext(Context(prec=50))


def parse_utc_timestamp(value: str) -> datetime:
    """Parse a strict ISO-8601 UTC timestamp ending in ``Z`` or ``+00:00``."""
    if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
        raise ValueError(f"Not an ISO-8601 UTC timestamp: {value!r}")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def format_utc(value: datetime) -> str:
    """Format an aware datetime canonically as UTC with a ``Z`` suffix.

    A non-zero fraction of a second is kept with trailing zeros trimmed; a zero fraction is omitted.
    """
    moment = value.astimezone(timezone.utc).replace(tzinfo=None)
    text = moment.isoformat(timespec="seconds")
    if moment.microsecond:
        text += "." + f"{moment.microsecond:06d}".rstrip("0")
    return text + "Z"


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    except ValueError:
        return False
    return True


def _normalize_domain(host: object) -> str | None:
    """Return a lowercase DNS hostname with an alphabetic TLD, or ``None`` (IP literals are never accepted)."""
    if not isinstance(host, str) or not host.isascii():
        return None
    name = host.lower().removesuffix(".")
    if _is_ip_literal(name) or not _HOSTNAME_RE.fullmatch(name):
        return None
    if not re.fullmatch(r"[a-z]{2,}", name.rsplit(".", 1)[-1]):
        return None
    return name


def is_authorized_domain(observed_host_or_url: str, authority_domain: str) -> bool:
    """Whether a hostname or http(s) URL is the authority domain or a strict subdomain of it."""
    if not isinstance(observed_host_or_url, str) or not isinstance(authority_domain, str):
        return False
    raw = observed_host_or_url
    # Refuse characters that different URL parsers disagree about, and non-ASCII look-alike hosts.
    if not raw or not raw.isascii() or "\\" in raw or any(ord(char) <= 32 or ord(char) == 127 for char in raw):
        return False
    if "://" in raw:
        try:
            parts = urlsplit(raw)
        except ValueError:
            return False
        if parts.scheme.lower() not in ("http", "https"):
            return False
        netloc = parts.netloc
    else:
        if any(char in raw for char in "/?#"):
            return False
        netloc = raw
    if "@" in netloc or _is_ip_literal(netloc):
        return False
    host = netloc
    if ":" in netloc:
        host, _, port = netloc.rpartition(":")
        if not re.fullmatch(r"\d{1,5}", port) or not 0 < int(port) <= 65535:
            return False
    if _is_ip_literal(host):
        return False
    host = _normalize_domain(host)
    authority = _normalize_domain(authority_domain)
    if host is None or authority is None:
        return False
    return host == authority or host.endswith("." + authority)


def _require_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _require_sha256(value: object, field: str) -> None:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{field} must be a 64-character lowercase hex SHA-256 digest")


def _optional_decimal(value: object, field: str) -> Decimal | None:
    return None if value is None else to_decimal(value, field=field)


def _validate_window(window: object) -> Mapping[str, str]:
    """Validate a window and return a read-only copy with canonical timestamps."""
    if not isinstance(window, Mapping):
        raise ValueError("window_utc must be a mapping")
    keys = set(window)
    if not {"start_utc", "end_utc"} <= keys or keys - {"start_utc", "end_utc", "embargo_utc"}:
        raise ValueError("window_utc requires start_utc and end_utc, with optional embargo_utc only")
    parsed = {key: parse_utc_timestamp(window[key]) for key in window}
    if parsed["start_utc"] > parsed["end_utc"]:
        raise ValueError("window_utc start_utc must not be after end_utc")
    return MappingProxyType({key: format_utc(moment) for key, moment in parsed.items()})


@dataclass(frozen=True)
class FalsifierPredicate:
    """One typed falsifier clause."""

    metric_id: str
    comparator: str
    threshold: Decimal
    baseline_value: Decimal | None
    window_utc: Mapping[str, str]
    source_authority_domain: str
    unit: str = ""
    description: str = ""
    required_pass: str | None = None
    observed_value: Decimal | None = None
    sha256_evidence: str | None = None

    def __post_init__(self) -> None:
        _require_text(self.metric_id, "metric_id")
        if self.comparator not in COMPARATORS:
            raise ValueError(f"Unknown comparator: {self.comparator!r}")
        object.__setattr__(self, "threshold", to_decimal(self.threshold, field="threshold"))
        object.__setattr__(self, "baseline_value", _optional_decimal(self.baseline_value, "baseline_value"))
        object.__setattr__(self, "observed_value", _optional_decimal(self.observed_value, "observed_value"))
        object.__setattr__(self, "window_utc", _validate_window(self.window_utc))
        domain = self.source_authority_domain
        if not isinstance(domain, str) or _normalize_domain(domain) != domain:
            raise ValueError(f"source_authority_domain must be a lowercase domain: {domain!r}")
        if not isinstance(self.unit, str) or not isinstance(self.description, str):
            raise ValueError("unit and description must be strings")
        if self.required_pass is not None:
            _require_text(self.required_pass, "required_pass")
        if self.sha256_evidence is not None:
            _require_sha256(self.sha256_evidence, "sha256_evidence")

    @property
    def embargo_utc(self) -> str:
        """Effective embargo timestamp (``start_utc`` when no explicit embargo is set)."""
        return self.window_utc.get("embargo_utc", self.window_utc["start_utc"])

    def spec_dict(self) -> dict:
        """Return only the pre-observation specification, which is what gets hashed."""
        return {
            "metric_id": self.metric_id,
            "comparator": self.comparator,
            "threshold": decimal_str(self.threshold),
            "baseline_value": decimal_str(self.baseline_value),
            "window_utc": dict(self.window_utc),
            "source_authority_domain": self.source_authority_domain,
            "unit": self.unit,
            "description": self.description,
            "required_pass": self.required_pass,
        }

    def to_dict(self) -> dict:
        """Return the specification plus any attached observation fields."""
        result = self.spec_dict()
        if self.observed_value is not None:
            result["observed_value"] = decimal_str(self.observed_value)
        if self.sha256_evidence is not None:
            result["sha256_evidence"] = self.sha256_evidence
        return result

    @classmethod
    def from_dict(cls, data: Mapping) -> FalsifierPredicate:
        """Build a predicate, rejecting unknown or missing keys."""
        if not isinstance(data, Mapping):
            raise ValueError("Predicate must be a mapping")
        unknown = set(data) - _PREDICATE_KEYS
        required = {"metric_id", "comparator", "threshold", "window_utc", "source_authority_domain"}
        missing = required - set(data)
        if unknown or missing:
            raise ValueError(f"Predicate keys invalid: unknown={sorted(unknown)}, missing={sorted(missing)}")
        values = dict(data)
        values.setdefault("baseline_value", None)
        return cls(**values)

    def canonical_json(self) -> str:
        """Return canonical JSON for the full record."""
        return canonical_json(self.to_dict()).decode("utf-8")

    def predicate_sha256(self) -> str:
        """Hash the specification only, so the digest is identical before and after observation."""
        return hashlib.sha256(canonical_json(self.spec_dict())).hexdigest()


@dataclass(frozen=True)
class CompositeFalsifier:
    """An ``AND``/``OR`` combination of predicates."""

    falsifier_id: str
    logic: str
    clauses: tuple[FalsifierPredicate, ...]
    description: str = ""
    prior_baseline_evidence_sha256: str | None = None

    def __post_init__(self) -> None:
        _require_text(self.falsifier_id, "falsifier_id")
        if self.logic not in ("AND", "OR"):
            raise ValueError(f"logic must be AND or OR: {self.logic!r}")
        object.__setattr__(self, "clauses", tuple(self.clauses))
        if not self.clauses or not all(isinstance(clause, FalsifierPredicate) for clause in self.clauses):
            raise ValueError("clauses must be a non-empty sequence of FalsifierPredicate")
        ids = [clause.metric_id for clause in self.clauses]
        if len(set(ids)) != len(ids):
            raise ValueError("clause metric_id values must be unique")
        if not isinstance(self.description, str):
            raise ValueError("description must be a string")
        if self.prior_baseline_evidence_sha256 is not None:
            _require_sha256(self.prior_baseline_evidence_sha256, "prior_baseline_evidence_sha256")

    def spec_dict(self) -> dict:
        """Return only the pre-observation specification, which is what gets hashed."""
        return {
            "falsifier_id": self.falsifier_id,
            "logic": self.logic,
            "clauses": [clause.spec_dict() for clause in self.clauses],
            "description": self.description,
            "prior_baseline_evidence_sha256": self.prior_baseline_evidence_sha256,
        }

    def to_dict(self) -> dict:
        """Return the specification plus any attached clause observation fields."""
        result = self.spec_dict()
        result["clauses"] = [clause.to_dict() for clause in self.clauses]
        return result

    @classmethod
    def from_dict(cls, data: Mapping) -> CompositeFalsifier:
        """Build a composite from a spec or a spec embedded in a recognized document envelope."""
        if not isinstance(data, Mapping):
            raise ValueError("Composite falsifier must be a mapping")
        unknown = set(data) - _COMPOSITE_KEYS - _COMPOSITE_ENVELOPE_KEYS
        missing = {"falsifier_id", "logic", "clauses"} - set(data)
        if unknown or missing:
            raise ValueError(f"Composite keys invalid: unknown={sorted(unknown)}, missing={sorted(missing)}")
        if not isinstance(data["clauses"], (list, tuple)):
            raise ValueError("clauses must be a list")
        return cls(
            falsifier_id=data["falsifier_id"],
            logic=data["logic"],
            clauses=tuple(FalsifierPredicate.from_dict(item) for item in data["clauses"]),
            description=data.get("description", ""),
            prior_baseline_evidence_sha256=data.get("prior_baseline_evidence_sha256"),
        )

    def canonical_json(self) -> str:
        """Return canonical JSON for the full record."""
        return canonical_json(self.to_dict()).decode("utf-8")

    def predicate_sha256(self) -> str:
        """Hash the canonical specification."""
        return hashlib.sha256(canonical_json(self.spec_dict())).hexdigest()


@dataclass(frozen=True)
class EvidenceRecord:
    """An observed value bound to a SHA-256 digest and declared provenance."""

    metric_id: str
    observed_value: Decimal | None
    sha256_evidence: str
    source_url: str | None = None
    source_domain: str | None = None
    observed_at_utc: str | None = None
    observed_pass: str | None = None
    evidence_bytes: bytes | None = None
    evidence_path: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping) -> EvidenceRecord:
        """Build a record; an unparseable or float observed value becomes ``None`` and fails evaluation."""
        values = dict(data)
        raw = values.get("observed_value")
        try:
            values["observed_value"] = _optional_decimal(raw, "observed_value")
        except ValueError:
            values["observed_value"] = None
        return cls(**values)

    def to_dict(self) -> dict:
        """Return a JSON-serializable mapping (raw evidence bytes are never serialized)."""
        value = self.observed_value
        finite = isinstance(value, Decimal) and value.is_finite()
        return {
            "metric_id": self.metric_id,
            "observed_value": decimal_str(value) if finite else None,
            "sha256_evidence": self.sha256_evidence,
            "source_url": self.source_url,
            "source_domain": self.source_domain,
            "observed_at_utc": self.observed_at_utc,
            "observed_pass": self.observed_pass,
            "evidence_path": self.evidence_path,
        }


@dataclass(frozen=True)
class FalsifierEvaluation:
    """Deterministic result of evaluating a predicate or composite."""

    verdict: FalsifierVerdict
    predicate_sha256: str
    evaluated_at_utc: str
    reason_codes: tuple[str, ...]
    metric_id: str | None = None
    falsifier_id: str | None = None
    logic: str | None = None
    comparator: str | None = None
    threshold: Decimal | None = None
    baseline_value: Decimal | None = None
    observed_value: Decimal | None = None
    margin: Decimal | None = None
    delta_from_threshold: Decimal | None = None
    window_utc: dict[str, str] | None = None
    source_authority_domain: str | None = None
    sha256_evidence: str | None = None
    clause_results: tuple[FalsifierEvaluation, ...] = ()
    unit: str = ""
    # Used to check a sealed concession's rules. ``to_dict`` omits it, so committed receipts still recompute exactly.
    required_pass: str | None = None

    @property
    def flip_distance(self) -> FlipDistance:
        """Signed arithmetic distance between the observation and the point where this verdict flips."""
        return compute_flip_distance(self)

    def to_dict(self, *, include_flip_distance: bool = False) -> dict:
        """Return a JSON-serializable mapping.

        Args:
            include_flip_distance: Also add ``flip_distance`` here and in every clause result. The default output
                is unchanged, so committed receipts still recompute exactly.
        """
        result = {
            "verdict": self.verdict.value,
            "predicate_sha256": self.predicate_sha256,
            "logic": self.logic,
            "comparator": self.comparator,
            "threshold": decimal_str(self.threshold),
            "baseline_value": decimal_str(self.baseline_value),
            "observed_value": decimal_str(self.observed_value),
            "margin": decimal_str(self.margin),
            "delta_from_threshold": decimal_str(self.delta_from_threshold),
            "window_utc": None if self.window_utc is None else dict(self.window_utc),
            "source_authority_domain": self.source_authority_domain,
            "sha256_evidence": self.sha256_evidence,
            "reason_codes": list(self.reason_codes),
            "evaluated_at_utc": self.evaluated_at_utc,
            "clause_results": [
                item.to_dict(include_flip_distance=include_flip_distance) for item in self.clause_results
            ],
        }
        if self.falsifier_id is not None:
            result["falsifier_id"] = self.falsifier_id
        else:
            result["metric_id"] = self.metric_id
        if include_flip_distance:
            result["flip_distance"] = self.flip_distance.to_dict()
        return result


ClauseEvaluation = FalsifierEvaluation


# ---------------------------------------------------------------------------
# Signed arithmetic flip distance
# ---------------------------------------------------------------------------

_BOUNDARY_RULES = {
    "<=": "inclusive_tie_triggers",
    ">=": "inclusive_tie_triggers",
    "<": "strict_tie_holds",
    ">": "strict_tie_holds",
    "==": "equality_match_triggers",
    "!=": "inequality_match_holds",
}
_PENDING_SUMMARY = "PENDING · pre-embargo (not yet evaluated)"
_PASS_BLOCKED_SUMMARY = "HELD · required pass stage not met"


def _tie_triggers(comparator: str) -> bool:
    """Whether an observation exactly equal to the threshold triggers the falsifier."""
    return bool(COMPARATORS[comparator](Decimal(0), Decimal(0)))


def _grouped(value: Decimal) -> str:
    """Render a ``Decimal`` with thousands separators, keeping every fractional digit."""
    text = decimal_str(value)
    sign = "-" if text.startswith("-") else ""
    whole, point, fraction = text.removeprefix("-").partition(".")
    groups: list[str] = []
    while len(whole) > 3:
        groups.append(whole[-3:])
        whole = whole[:-3]
    return sign + ",".join([whole, *reversed(groups)]) + point + fraction


def _signed_grouped(value: Decimal) -> str:
    return ("+" if value > 0 else "") + _grouped(value)


@dataclass(frozen=True)
class FlipDistance:
    """How far an observation is from the point where the verdict changes, in exact ``Decimal`` arithmetic.

    ``signed_distance_to_threshold`` is ``observed - threshold``. ``signed_margin_to_flip`` is positive when the
    falsifier held with room, negative when it fired past the threshold, and zero on the boundary. For ``==`` it is
    never negative and for ``!=`` it is never positive. ``flip_direction`` is the way the observed value would have
    to move to change the verdict: ``down``, ``up``, ``nonzero`` (either way), or ``none`` (no numeric move is
    available). A composite copies the scalar fields of its bottleneck clause.
    """

    verdict: FalsifierVerdict
    summary: str
    metric_id: str | None = None
    falsifier_id: str | None = None
    logic: str | None = None
    comparator: str | None = None
    threshold: Decimal | None = None
    observed_value: Decimal | None = None
    unit: str = ""
    signed_distance_to_threshold: Decimal | None = None
    signed_margin_to_flip: Decimal | None = None
    distance_to_flip: Decimal | None = None
    at_boundary: bool = False
    tie_triggers: bool | None = None
    boundary_rule: str | None = None
    flip_direction: str | None = None
    bottleneck_metric_id: str | None = None
    mixed_units: bool = False
    clause_distances: tuple[FlipDistance, ...] = ()

    def to_dict(self) -> dict:
        """Return a JSON-serializable mapping with ``Decimal`` values rendered as strings."""
        return {
            "verdict": self.verdict.value,
            "summary": self.summary,
            "metric_id": self.metric_id,
            "falsifier_id": self.falsifier_id,
            "logic": self.logic,
            "comparator": self.comparator,
            "threshold": decimal_str(self.threshold),
            "observed_value": decimal_str(self.observed_value),
            "unit": self.unit,
            "signed_distance_to_threshold": decimal_str(self.signed_distance_to_threshold),
            "signed_margin_to_flip": decimal_str(self.signed_margin_to_flip),
            "distance_to_flip": decimal_str(self.distance_to_flip),
            "at_boundary": self.at_boundary,
            "tie_triggers": self.tie_triggers,
            "boundary_rule": self.boundary_rule,
            "flip_direction": self.flip_direction,
            "bottleneck_metric_id": self.bottleneck_metric_id,
            "mixed_units": self.mixed_units,
            "clause_distances": [item.to_dict() for item in self.clause_distances],
        }


def _undecided_summary(evaluation: FalsifierEvaluation) -> str | None:
    """Return the summary for a pending or invalid evaluation, or ``None`` for a decided one."""
    if evaluation.verdict == FalsifierVerdict.PRE_EMBARGO_PENDING:
        return _PENDING_SUMMARY
    if evaluation.verdict == FalsifierVerdict.DATA_INVALID:
        return f"HALTED · data invalid ({', '.join(evaluation.reason_codes)})"
    return None


def _flip_direction(comparator: str, held: bool, distance: Decimal) -> str:
    if comparator in ("<=", "<"):
        return "down" if held else "up"
    if comparator in (">=", ">"):
        return "up" if held else "down"
    # For == and !=, a verdict on the threshold flips with any move; off the threshold it flips only by reaching it.
    if distance == 0:
        return "nonzero"
    return "down" if distance > 0 else "up"


def _clause_summary(comparator: str, threshold: Decimal, distance: Decimal, met: bool, unit: str) -> str:
    moved = _signed_grouped(distance) + (f" {unit}" if unit else "")
    limit = _grouped(threshold)
    if comparator == "==":
        if met:
            return f"FALSIFIED · {moved} at == {limit} threshold (equality match triggers)"
        return f"HELD · {moved} from == {limit} falsifier"
    if comparator == "!=":
        if met:
            return f"FALSIFIED · {moved} past != {limit} threshold"
        return f"HELD · {moved} at != {limit} falsifier (equality match holds)"
    if distance == 0:
        if met:
            return f"FALSIFIED · {moved} at {comparator} {limit} threshold (inclusive tie triggers)"
        return f"HELD · {moved} at {comparator} {limit} falsifier (strict tie holds)"
    if met:
        return f"FALSIFIED · {moved} past {comparator} {limit} threshold"
    side = "above" if comparator in ("<=", "<") else "below"
    return f"HELD · {moved} {side} {comparator} {limit} falsifier"


def _clause_flip_distance(evaluation: FalsifierEvaluation, unit: str) -> FlipDistance:
    comparator, threshold = evaluation.comparator, evaluation.threshold
    observed, margin = evaluation.observed_value, evaluation.margin
    known = comparator in COMPARATORS
    shared = {
        "verdict": evaluation.verdict,
        "metric_id": evaluation.metric_id,
        "falsifier_id": evaluation.falsifier_id,
        "logic": evaluation.logic,
        "comparator": comparator,
        "threshold": threshold,
        "observed_value": observed,
        "unit": unit,
        "tie_triggers": _tie_triggers(comparator) if known else None,
        "boundary_rule": _BOUNDARY_RULES[comparator] if known else None,
    }
    undecided = _undecided_summary(evaluation)
    if undecided is not None:
        return FlipDistance(summary=undecided, **shared)
    met = evaluation.verdict == FalsifierVerdict.FALSIFIER_MET
    if not known or threshold is None or observed is None or margin is None:
        if "PASS_STAGE_NOT_MET" in evaluation.reason_codes:
            summary = _PASS_BLOCKED_SUMMARY
        else:
            summary = f"{'FALSIFIED' if met else 'HELD'} · flip distance unavailable"
        return FlipDistance(summary=summary, flip_direction="none", **shared)
    distance = evaluation.delta_from_threshold
    if distance is None:
        with _exact_decimal_context(observed, threshold):
            distance = observed - threshold
    # The copy_* methods ignore the active context, so they never round. A carry in the difference can need one
    # digit more than the widest exact context allows, so no new context is sized from the margin.
    signed_margin = Decimal("0") if margin == 0 else margin.copy_negate()
    magnitude = Decimal("0") if margin == 0 else margin.copy_abs()
    return FlipDistance(
        summary=_clause_summary(comparator, threshold, distance, met, unit),
        signed_distance_to_threshold=distance,
        signed_margin_to_flip=signed_margin,
        distance_to_flip=magnitude,
        at_boundary=distance == 0,
        flip_direction=_flip_direction(comparator, not met, distance),
        **shared,
    )


def _bottleneck_distance(
    evaluation: FalsifierEvaluation, clauses: tuple[FlipDistance, ...], bottleneck: FlipDistance
) -> FlipDistance:
    """Return the composite distance that carries one clause's scalar fields."""
    summary = bottleneck.summary if len(clauses) == 1 else f"{bottleneck.summary} [{bottleneck.metric_id}]"
    return FlipDistance(
        verdict=evaluation.verdict,
        summary=summary,
        falsifier_id=evaluation.falsifier_id,
        logic=evaluation.logic,
        comparator=bottleneck.comparator,
        threshold=bottleneck.threshold,
        observed_value=bottleneck.observed_value,
        unit=bottleneck.unit,
        signed_distance_to_threshold=bottleneck.signed_distance_to_threshold,
        signed_margin_to_flip=bottleneck.signed_margin_to_flip,
        distance_to_flip=bottleneck.distance_to_flip,
        at_boundary=bottleneck.at_boundary,
        tie_triggers=bottleneck.tie_triggers,
        boundary_rule=bottleneck.boundary_rule,
        flip_direction=bottleneck.flip_direction,
        bottleneck_metric_id=bottleneck.metric_id,
        clause_distances=clauses,
    )


def _composite_flip_distance(evaluation: FalsifierEvaluation, fallback_unit: str) -> FlipDistance:
    clauses = tuple(_clause_flip_distance(item, item.unit or fallback_unit) for item in evaluation.clause_results)
    shared = {
        "verdict": evaluation.verdict,
        "falsifier_id": evaluation.falsifier_id,
        "logic": evaluation.logic,
        "clause_distances": clauses,
    }
    undecided = _undecided_summary(evaluation)
    if undecided is not None:
        return FlipDistance(summary=undecided, **shared)
    held = evaluation.verdict == FalsifierVerdict.NO_NEW_EDITION_HELD
    word = "HELD" if held else "FALSIFIED"
    # Only clauses that share the composite verdict can decide how far that verdict is from flipping.
    relevant = [item for item in clauses if item.verdict == evaluation.verdict]
    finite = [item for item in relevant if item.signed_margin_to_flip is not None]
    blocked = [item for item in relevant if item.signed_margin_to_flip is None]
    # A held AND flips only when every holding clause fires, and a blocked clause cannot fire on any value.
    if evaluation.logic == "AND" and held and blocked:
        return _bottleneck_distance(evaluation, clauses, blocked[0])
    if not finite:
        pass_blocked = held and "PASS_STAGE_NOT_MET" in evaluation.reason_codes
        summary = _PASS_BLOCKED_SUMMARY if pass_blocked else f"{word} · flip distance unavailable"
        return FlipDistance(summary=summary, flip_direction="none", **shared)
    if len({item.unit for item in finite}) > 1:
        detail = "; ".join(f"{item.summary} [{item.metric_id}]" for item in relevant)
        return FlipDistance(summary=f"{word} · mixed units, not compared: {detail}", mixed_units=True, **shared)
    # OR takes the smallest signed margin (nearest to firing, or deepest past); AND takes the largest.
    choose = min if evaluation.logic == "OR" else max
    return _bottleneck_distance(evaluation, clauses, choose(finite, key=lambda item: item.signed_margin_to_flip))


def compute_flip_distance(evaluation: FalsifierEvaluation, *, unit: str | None = None) -> FlipDistance:
    """Compute the signed, unrounded distance between an evaluation and the point where its verdict flips.

    Args:
        evaluation: A single-clause or composite evaluation.
        unit: Unit label. It replaces a single clause's unit. In a composite it only labels clauses that declare
            no unit, so a declared unit is never relabeled.

    Returns:
        The flip distance. A composite reports its bottleneck clause and leaves its scalar distances empty when it
        is pending, invalid, or would have to compare different units.

    Raises:
        TypeError: If ``evaluation`` is not a ``FalsifierEvaluation``.
    """
    if not isinstance(evaluation, FalsifierEvaluation):
        raise TypeError("evaluation must be a FalsifierEvaluation")
    if evaluation.logic is not None:
        return _composite_flip_distance(evaluation, unit or "")
    return _clause_flip_distance(evaluation, evaluation.unit if unit is None else unit)


# ---------------------------------------------------------------------------
# Pre-committed sealed concession
# ---------------------------------------------------------------------------

_CONCESSION_REQUIRED_KEYS = frozenset(
    {"concession_id", "predicate_sha256", "comparison_rules", "text_falsified", "text_survives", "text_halt"}
)
_CONCESSION_KEYS = _CONCESSION_REQUIRED_KEYS | {"schema_version", "pre_committed_at_utc", "commitment_sha256"}
_RULE_KEYS = frozenset({"logic", "tie_policy", "clauses"})
_CLAUSE_RULE_REQUIRED_KEYS = frozenset({"comparator", "threshold", "tie_triggers"})
_CLAUSE_RULE_KEYS = _CLAUSE_RULE_REQUIRED_KEYS | {"baseline_value", "required_pass", "unit"}
# tie_policy -> the set of ``tie_triggers`` values that the judged clauses must have, exactly.
_TIE_POLICIES = MappingProxyType(
    {
        "inclusive_triggers": frozenset({True}),
        "strict_holds": frozenset({False}),
        "mixed": frozenset({True, False}),
    }
)


def _freeze_json(value: object) -> object:
    """Return a read-only copy of a JSON value, refusing floats and anything JSON cannot represent exactly."""
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise ValueError("comparison_rules keys must be strings")
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(item) for item in value)
    if value is None or isinstance(value, (str, bool, int)):
        return value
    raise ValueError(f"comparison_rules cannot hold a {type(value).__name__}")


def _thaw_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    return value


@dataclass(frozen=True)
class SealedConcession:
    """The statements an editor commits to publishing for each outcome, written before the outcome is known.

    ``commitment_sha256`` covers the texts, the comparison rules, and the predicate they are bound to. It does not
    prove when they were written; ``pre_committed_at_utc`` is declared by the author.
    """

    concession_id: str
    predicate_sha256: str
    comparison_rules: Mapping[str, object]
    text_falsified: str
    text_survives: str
    text_halt: str
    schema_version: str = "m17s3.sealed_concession.v1"
    pre_committed_at_utc: str | None = None
    declared_commitment_sha256: str | None = None

    def __post_init__(self) -> None:
        for field in ("concession_id", "schema_version", "text_falsified", "text_survives", "text_halt"):
            _require_text(getattr(self, field), field)
        _require_sha256(self.predicate_sha256, "predicate_sha256")
        if not isinstance(self.comparison_rules, Mapping) or not self.comparison_rules:
            raise ValueError("comparison_rules must be a non-empty mapping")
        object.__setattr__(self, "comparison_rules", _freeze_json(self.comparison_rules))
        if self.pre_committed_at_utc is not None:
            parse_utc_timestamp(self.pre_committed_at_utc)
        if self.declared_commitment_sha256 is not None:
            _require_sha256(self.declared_commitment_sha256, "commitment_sha256")
        # Text that cannot be encoded would only fail later, at hashing time.
        canonical_json(self.spec_dict())

    def spec_dict(self) -> dict:
        """Return the hashed content as plain JSON values."""
        return {
            "schema_version": self.schema_version,
            "concession_id": self.concession_id,
            "predicate_sha256": self.predicate_sha256,
            "comparison_rules": _thaw_json(self.comparison_rules),
            "text_falsified": self.text_falsified,
            "text_survives": self.text_survives,
            "text_halt": self.text_halt,
            "pre_committed_at_utc": self.pre_committed_at_utc,
        }

    def commitment_sha256(self) -> str:
        """Hash the canonical content; the declared digest is not part of it."""
        return hashlib.sha256(canonical_json(self.spec_dict())).hexdigest()

    def with_commitment(self) -> SealedConcession:
        """Return a copy that declares its own computed digest."""
        return replace(self, declared_commitment_sha256=self.commitment_sha256())

    def to_dict(self) -> dict:
        """Return the content plus the declared digest, or the computed one when none is declared."""
        return {
            **self.spec_dict(),
            "commitment_sha256": self.declared_commitment_sha256 or self.commitment_sha256(),
        }

    @classmethod
    def from_dict(cls, data: Mapping) -> SealedConcession:
        """Build a concession, rejecting unknown or missing keys. A wrong declared digest is kept, not repaired."""
        if not isinstance(data, Mapping):
            raise ValueError("Sealed concession must be a mapping")
        unknown = set(data) - _CONCESSION_KEYS
        missing = _CONCESSION_REQUIRED_KEYS - set(data)
        if unknown or missing:
            raise ValueError(
                f"Concession keys invalid: unknown={sorted(unknown, key=repr)}, missing={sorted(missing)}"
            )
        values = dict(data)
        values["declared_commitment_sha256"] = values.pop("commitment_sha256", None)
        return cls(**values)


@dataclass(frozen=True)
class SealedConcessionEvaluation:
    """Which pre-committed text applies to an evaluation, or why none may be selected."""

    verified: bool
    verdict: FalsifierVerdict
    commitment_sha256: str
    declared_commitment_sha256: str | None
    expected_commitment_sha256: str | None
    predicate_sha256: str
    selected_outcome: str | None
    selected_text: str | None
    flip_distance: FlipDistance
    reason_codes: tuple[str, ...]
    llm_calls: int = 0
    cost_usd: float = 0.0

    def to_dict(self) -> dict:
        """Return a JSON-serializable mapping."""
        return {
            "verified": self.verified,
            "verdict": self.verdict.value,
            "commitment_sha256": self.commitment_sha256,
            "declared_commitment_sha256": self.declared_commitment_sha256,
            "expected_commitment_sha256": self.expected_commitment_sha256,
            "predicate_sha256": self.predicate_sha256,
            "selected_outcome": self.selected_outcome,
            "selected_text": self.selected_text,
            "flip_distance": self.flip_distance.to_dict(),
            "reason_codes": list(self.reason_codes),
            "llm_calls": self.llm_calls,
            "cost_usd": self.cost_usd,
        }


def _decimal_rule_equals(declared: object, actual: Decimal | None) -> bool:
    """Whether a declared rule value is a valid number equal to ``actual``."""
    try:
        return to_decimal(declared, field="comparison_rules") == actual
    except ValueError:
        return False


def _clause_rule_matches(rule: object, clause: FalsifierEvaluation) -> bool:
    """Whether one clause rule is complete, has no unknown keys, and agrees with everything it declares."""
    if not isinstance(rule, Mapping) or not _CLAUSE_RULE_REQUIRED_KEYS <= set(rule) <= _CLAUSE_RULE_KEYS:
        return False
    if clause.comparator not in COMPARATORS or rule["comparator"] != clause.comparator:
        return False
    if not _decimal_rule_equals(rule["threshold"], clause.threshold):
        return False
    if rule["tie_triggers"] is not _tie_triggers(clause.comparator):
        return False
    if "baseline_value" in rule:
        baseline = rule["baseline_value"]
        if baseline is None:
            if clause.baseline_value is not None:
                return False
        elif not _decimal_rule_equals(baseline, clause.baseline_value):
            return False
    if "unit" in rule and not (isinstance(rule["unit"], str) and rule["unit"] == clause.unit):
        return False
    return "required_pass" not in rule or rule["required_pass"] == clause.required_pass


def _comparison_rules_match(rules: Mapping, evaluation: FalsifierEvaluation) -> bool:
    """Whether the rules cover every judged clause and agree with the logic, comparisons, and tie behavior."""
    if not set(rules) <= _RULE_KEYS:
        return False
    # A composite must declare its logic, and a single clause must not declare any.
    if ("logic" in rules) != (evaluation.logic is not None) or rules.get("logic") != evaluation.logic:
        return False
    judged = evaluation.clause_results if evaluation.logic is not None else (evaluation,)
    declared = rules.get("clauses")
    if not isinstance(declared, Mapping) or not declared or set(declared) != {item.metric_id for item in judged}:
        return False
    if not all(_clause_rule_matches(declared[item.metric_id], item) for item in judged):
        return False
    if "tie_policy" not in rules:
        return True
    policy = rules["tie_policy"]
    ties = {_tie_triggers(item.comparator) for item in judged}
    return isinstance(policy, str) and _TIE_POLICIES.get(policy) == ties


def _concession_failure(
    concession: SealedConcession, evaluation: FalsifierEvaluation, computed: str, expected: object
) -> str | None:
    """Return the first reason a concession cannot be applied to an evaluation."""
    declared = concession.declared_commitment_sha256
    if declared is None and expected is None:
        return "CONCESSION_COMMITMENT_MISSING"
    if declared is not None and declared != computed:
        return "CONCESSION_HASH_MISMATCH"
    if expected is not None and (
        not isinstance(expected, str) or not _SHA256_RE.fullmatch(expected) or expected != computed
    ):
        return "CONCESSION_PIN_MISMATCH"
    if concession.predicate_sha256 != evaluation.predicate_sha256:
        return "CONCESSION_PREDICATE_MISMATCH"
    if not _comparison_rules_match(concession.comparison_rules, evaluation):
        return "CONCESSION_RULES_MISMATCH"
    return None


def evaluate_sealed_concession(
    concession: SealedConcession,
    evaluation: FalsifierEvaluation,
    *,
    expected_commitment_sha256: str | None = None,
) -> SealedConcessionEvaluation:
    """Select the pre-committed text for an evaluation by lookup alone, failing closed.

    Args:
        concession: The pre-committed texts and the predicate they are bound to.
        evaluation: The evaluation of that predicate.
        expected_commitment_sha256: Digest pinned independently of the concession document. Without it, only the
            concession's own declared digest is checked, which anyone who edits the document can recompute.

    Returns:
        The selection. When any check fails, ``verified`` is ``False``, the verdict is ``DATA_INVALID``, no
        outcome or text is selected, and the flip distance is halted with no numbers.

    Raises:
        TypeError: If an argument has the wrong type.
    """
    if not isinstance(concession, SealedConcession):
        raise TypeError("concession must be a SealedConcession")
    if not isinstance(evaluation, FalsifierEvaluation):
        raise TypeError("evaluation must be a FalsifierEvaluation")
    computed = concession.commitment_sha256()
    failure = _concession_failure(concession, evaluation, computed, expected_commitment_sha256)
    if failure is None:
        flip = compute_flip_distance(evaluation)
        verdict, reasons = evaluation.verdict, evaluation.reason_codes
        if verdict == FalsifierVerdict.FALSIFIER_MET:
            outcome, text = "falsified", concession.text_falsified
        elif verdict == FalsifierVerdict.NO_NEW_EDITION_HELD:
            outcome, text = "survives", concession.text_survives
        else:
            outcome, text = "halt", concession.text_halt
    else:
        verdict, reasons = FalsifierVerdict.DATA_INVALID, (failure,)
        outcome, text = None, None
        # A refused concession must not carry the evaluation's decision or distances along with it.
        flip = FlipDistance(
            verdict=verdict,
            summary=f"HALTED · data invalid ({failure})",
            metric_id=evaluation.metric_id,
            falsifier_id=evaluation.falsifier_id,
            logic=evaluation.logic,
            flip_direction="none",
        )
    return SealedConcessionEvaluation(
        verified=failure is None,
        verdict=verdict,
        commitment_sha256=computed,
        declared_commitment_sha256=concession.declared_commitment_sha256,
        expected_commitment_sha256=(
            expected_commitment_sha256 if isinstance(expected_commitment_sha256, str) else None
        ),
        predicate_sha256=evaluation.predicate_sha256,
        selected_outcome=outcome,
        selected_text=text,
        flip_distance=flip,
        reason_codes=reasons,
    )


def _coerce_record(item: object, default_metric: str | None = None) -> EvidenceRecord:
    if isinstance(item, EvidenceRecord):
        return item
    if isinstance(item, Mapping):
        values = dict(item)
        if default_metric is not None:
            values.setdefault("metric_id", default_metric)
        return EvidenceRecord.from_dict(values)
    raise TypeError("Evidence items must be EvidenceRecord or mapping")


def _record_is_malformed(record: EvidenceRecord) -> bool:
    """Whether any field has a type that cannot be safely compared, hashed, or serialized."""
    if not isinstance(record.metric_id, str) or not record.metric_id:
        return True
    optional_text = (
        record.source_url, record.source_domain, record.observed_at_utc, record.observed_pass, record.evidence_path,
    )
    if any(value is not None and not isinstance(value, str) for value in optional_text):
        return True
    return record.evidence_bytes is not None and not isinstance(record.evidence_bytes, bytes)


def _index_evidence(evidence: object) -> tuple[dict[str, EvidenceRecord], dict[str, str]]:
    """Index evidence by metric id; return records plus per-metric (or ``*``) failure codes."""
    records: dict[str, EvidenceRecord] = {}
    problems: dict[str, str] = {}
    if evidence is None:
        return records, problems
    if isinstance(evidence, EvidenceRecord) or (isinstance(evidence, Mapping) and "sha256_evidence" in evidence):
        evidence = [evidence]
    if isinstance(evidence, Mapping):
        for key, item in evidence.items():
            if not isinstance(key, str):
                problems["*"] = "EVIDENCE_MALFORMED"
                continue
            if item is None:
                continue
            try:
                record = _coerce_record(item, key)
            except (TypeError, ValueError, KeyError):
                problems[key] = "EVIDENCE_MALFORMED"
                continue
            if _record_is_malformed(record):
                problems[key] = "EVIDENCE_MALFORMED"
                continue
            records[key] = record
        return records, problems
    if not isinstance(evidence, Sequence) or isinstance(evidence, (str, bytes, bytearray)):
        return records, {"*": "EVIDENCE_MALFORMED"}
    for item in evidence:
        try:
            record = _coerce_record(item)
        except (TypeError, ValueError, KeyError):
            problems["*"] = "EVIDENCE_MALFORMED"
            continue
        if _record_is_malformed(record):
            problems["*"] = "EVIDENCE_MALFORMED"
            continue
        if record.metric_id in records:
            problems[record.metric_id] = "DUPLICATE_EVIDENCE"
        records[record.metric_id] = record
    return records, problems


def _clause_result(
    clause: FalsifierPredicate,
    verdict: FalsifierVerdict,
    reason: str,
    evaluated_at: str,
    **observation: object,
) -> FalsifierEvaluation:
    return FalsifierEvaluation(
        verdict=verdict,
        predicate_sha256=clause.predicate_sha256(),
        evaluated_at_utc=evaluated_at,
        reason_codes=(reason,),
        metric_id=clause.metric_id,
        comparator=clause.comparator,
        threshold=clause.threshold,
        baseline_value=clause.baseline_value,
        window_utc=dict(clause.window_utc),
        source_authority_domain=clause.source_authority_domain,
        unit=clause.unit,
        required_pass=clause.required_pass,
        **observation,
    )


def _evidence_failure(
    clause: FalsifierPredicate, record: EvidenceRecord, now: datetime, require_evidence_bytes: bool
) -> str | None:
    """Return the first integrity, provenance, time, or value failure for a record."""
    if _record_is_malformed(record):
        return "EVIDENCE_MALFORMED"
    if record.metric_id != clause.metric_id:
        return "EVIDENCE_METRIC_MISMATCH"
    digest = record.sha256_evidence
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        return "EVIDENCE_HASH_INVALID"
    # A digest string alone verifies nothing: the bytes behind it must be present to be hashed.
    if require_evidence_bytes and not record.evidence_bytes:
        return "EVIDENCE_BYTES_MISSING"
    if record.evidence_bytes is not None and hashlib.sha256(record.evidence_bytes).hexdigest() != digest:
        return "EVIDENCE_HASH_MISMATCH"
    if clause.sha256_evidence is not None and clause.sha256_evidence != digest:
        return "EVIDENCE_HASH_MISMATCH"
    declared = [item for item in (record.source_domain, record.source_url) if item is not None]
    if not declared or not all(is_authorized_domain(item, clause.source_authority_domain) for item in declared):
        return "SOURCE_AUTHORITY_MISMATCH"
    try:
        observed_at = parse_utc_timestamp(record.observed_at_utc)
    except ValueError:
        return "OBSERVED_TIMESTAMP_MISSING"
    start = parse_utc_timestamp(clause.window_utc["start_utc"])
    end = parse_utc_timestamp(clause.window_utc["end_utc"])
    if not start <= observed_at <= end:
        return "EVIDENCE_OUTSIDE_WINDOW"
    if observed_at > now:
        return "EVIDENCE_FUTURE_TIMESTAMP"
    if not isinstance(record.observed_value, Decimal) or not record.observed_value.is_finite():
        return "OBSERVED_VALUE_INVALID"
    if abs(record.observed_value.adjusted()) > 40:
        return "OBSERVED_VALUE_INVALID"
    return None


def _evaluate_clause(
    clause: FalsifierPredicate,
    record: EvidenceRecord | None,
    problem: str | None,
    now: datetime | None,
    require_evidence_bytes: bool,
) -> FalsifierEvaluation:
    invalid = FalsifierVerdict.DATA_INVALID
    if now is None:
        return _clause_result(clause, invalid, "NOW_UTC_INVALID", "")
    stamp = format_utc(now)
    if now < parse_utc_timestamp(clause.embargo_utc):
        return _clause_result(clause, FalsifierVerdict.PRE_EMBARGO_PENDING, "PRE_EMBARGO", stamp)
    if problem is not None:
        return _clause_result(clause, invalid, problem, stamp)
    if record is None:
        return _clause_result(clause, invalid, "PRIMARY_EVIDENCE_MISSING", stamp)
    failure = _evidence_failure(clause, record, now, require_evidence_bytes)
    if failure is not None:
        return _clause_result(clause, invalid, failure, stamp)
    value = record.observed_value
    digest = record.sha256_evidence
    if clause.required_pass is not None:
        if not record.observed_pass:
            return _clause_result(clause, invalid, "PASS_STAGE_MISSING", stamp, sha256_evidence=digest)
        if record.observed_pass != clause.required_pass:
            return _clause_result(
                clause, FalsifierVerdict.NO_NEW_EDITION_HELD, "PASS_STAGE_NOT_MET", stamp,
                observed_value=value, sha256_evidence=digest,
            )
    met = COMPARATORS[clause.comparator](value, clause.threshold)
    try:
        # Unary minus and abs() round to the active context too, so they stay inside the exact one.
        with _exact_decimal_context(value, clause.threshold):
            raw_delta = value - clause.threshold
            if clause.comparator in (">=", ">"):
                margin = raw_delta
            elif clause.comparator in ("<=", "<"):
                margin = -raw_delta
            elif clause.comparator == "==":
                margin = -abs(raw_delta)
            else:
                margin = abs(raw_delta)
    except ValueError:
        return _clause_result(clause, invalid, "OBSERVED_VALUE_INVALID", stamp, sha256_evidence=digest)
    return _clause_result(
        clause,
        FalsifierVerdict.FALSIFIER_MET if met else FalsifierVerdict.NO_NEW_EDITION_HELD,
        "THRESHOLD_MET" if met else "THRESHOLD_NOT_MET",
        stamp,
        observed_value=value,
        margin=margin,
        delta_from_threshold=raw_delta,
        sha256_evidence=digest,
    )


def _shared(values: list) -> object:
    return values[0] if all(value == values[0] for value in values) else None


def _coerce_now(now_utc: str | datetime | None) -> datetime | None:
    if now_utc is None:
        return datetime.now(timezone.utc)
    if isinstance(now_utc, datetime):
        return now_utc.astimezone(timezone.utc) if now_utc.utcoffset() is not None else None
    try:
        return parse_utc_timestamp(now_utc)
    except ValueError:
        return None


def evaluate_falsifier(
    spec: FalsifierPredicate | CompositeFalsifier,
    evidence: object = None,
    *,
    now_utc: str | datetime | None = None,
    require_evidence_bytes: bool = True,
) -> FalsifierEvaluation:
    """Evaluate a predicate or composite against evidence, failing closed.

    Args:
        spec: A ``FalsifierPredicate`` or ``CompositeFalsifier``.
        evidence: ``None``, one record, a sequence of records, or a mapping keyed by ``metric_id``.
        now_utc: Evaluation instant; defaults to the current UTC time.
        require_evidence_bytes: Require non-empty bytes behind every digest. Passing ``False`` accepts an
            unverified digest string, so the result no longer shows which bytes were judged.

    Returns:
        The evaluation. For composites, any invalid clause makes the whole result ``DATA_INVALID``.
    """
    with _decimal_ctx():
        return _evaluate_spec(spec, evidence, _coerce_now(now_utc), require_evidence_bytes is not False)


def _evaluate_spec(
    spec: FalsifierPredicate | CompositeFalsifier,
    evidence: object,
    now: datetime | None,
    require_evidence_bytes: bool,
) -> FalsifierEvaluation:
    if isinstance(spec, FalsifierPredicate):
        if isinstance(evidence, EvidenceRecord):
            return _evaluate_clause(spec, evidence, None, now, require_evidence_bytes)
        records, problems = _index_evidence(evidence)
        problem = problems.get(spec.metric_id) or problems.get("*")
        return _evaluate_clause(spec, records.get(spec.metric_id), problem, now, require_evidence_bytes)
    if not isinstance(spec, CompositeFalsifier):
        raise TypeError("spec must be FalsifierPredicate or CompositeFalsifier")

    records, problems = _index_evidence(evidence)
    results = tuple(
        _evaluate_clause(
            clause,
            records.get(clause.metric_id),
            problems.get(clause.metric_id) or problems.get("*"),
            now,
            require_evidence_bytes,
        )
        for clause in spec.clauses
    )
    verdicts = [item.verdict for item in results]
    if FalsifierVerdict.DATA_INVALID in verdicts:
        verdict = FalsifierVerdict.DATA_INVALID
    elif FalsifierVerdict.PRE_EMBARGO_PENDING in verdicts:
        verdict = FalsifierVerdict.PRE_EMBARGO_PENDING
    else:
        combine = all if spec.logic == "AND" else any
        met = combine(item == FalsifierVerdict.FALSIFIER_MET for item in verdicts)
        verdict = FalsifierVerdict.FALSIFIER_MET if met else FalsifierVerdict.NO_NEW_EDITION_HELD
    reasons = tuple(
        dict.fromkeys(code for item in results if item.verdict == verdict for code in item.reason_codes)
    ) or tuple(dict.fromkeys(code for item in results for code in item.reason_codes))
    window = _shared([clause.window_utc for clause in spec.clauses])
    return FalsifierEvaluation(
        verdict=verdict,
        predicate_sha256=spec.predicate_sha256(),
        evaluated_at_utc="" if now is None else format_utc(now),
        reason_codes=reasons,
        falsifier_id=spec.falsifier_id,
        logic=spec.logic,
        window_utc=None if window is None else dict(window),
        source_authority_domain=_shared([clause.source_authority_domain for clause in spec.clauses]),
        sha256_evidence=_shared([item.sha256_evidence for item in results]),
        clause_results=results,
        unit=_shared([clause.unit for clause in spec.clauses]) or "",
    )


def evaluate_counterfactual_grid(
    spec: FalsifierPredicate | CompositeFalsifier,
    base_evidence: object = None,
    *,
    metric_id: str | None = None,
    values: Sequence[Decimal | int | str] = (),
    scenarios: Sequence[Mapping] = (),
    now_utc: str | datetime | None = None,
) -> dict:
    """Sweep one metric and run named scenarios, reporting exact decision flip boundaries.

    Each scenario is a mapping with ``name`` and optional ``now_utc``, ``withhold`` (``True`` or a list of
    metric ids), and ``overrides`` (metric id, or ``*`` for all, to ``EvidenceRecord`` field replacements).

    Args:
        spec: Predicate or composite under test.
        base_evidence: Evidence that every counterfactual starts from.
        metric_id: Swept metric; optional for a single predicate.
        values: Hypothetical observed values for the swept metric.
        scenarios: Named integrity, withholding, or timing scenarios.
        now_utc: Evaluation instant shared by the sweep and by scenarios without their own.

    Returns:
        A deterministic JSON-serializable mapping. Sweep rows are synthetic: they replace the observed value
        while keeping the base record's evidence digest. For ``==`` and ``!=`` the threshold is also probed when
        two adjacent sampled values straddle it; the probe appears in ``flip_boundaries``, not in ``sweep``.

    Raises:
        ValueError: If the swept metric or its base evidence is missing.
    """
    with _decimal_ctx():
        return _sweep_grid(spec, base_evidence, metric_id, values, scenarios, now_utc)


def _sweep_grid(
    spec: FalsifierPredicate | CompositeFalsifier,
    base_evidence: object,
    metric_id: str | None,
    values: Sequence[Decimal | int | str],
    scenarios: Sequence[Mapping],
    now_utc: str | datetime | None,
) -> dict:
    now = _coerce_now(now_utc)
    if now is None:
        raise ValueError("now_utc is invalid")
    clauses = spec.clauses if isinstance(spec, CompositeFalsifier) else (spec,)
    by_id = {clause.metric_id: clause for clause in clauses}
    if metric_id is None and isinstance(spec, FalsifierPredicate):
        metric_id = spec.metric_id
    records, problems = _index_evidence(base_evidence)
    if problems:
        raise ValueError(f"base_evidence is malformed: {problems}")

    def sweep_row(point: Decimal) -> dict:
        trial = {**records, metric_id: replace(records[metric_id], observed_value=point)}
        result = evaluate_falsifier(spec, trial, now_utc=now)
        clause = next((item for item in result.clause_results if item.metric_id == metric_id), result)
        return {
            "value": decimal_str(point),
            "verdict": result.verdict.value,
            "clause_verdict": clause.verdict.value,
            "margin": decimal_str(clause.margin),
            "reason_codes": list(result.reason_codes),
        }

    points = sorted({to_decimal(value, field="sweep value") for value in values})
    if points and (metric_id not in by_id or metric_id not in records):
        raise ValueError("A sweep needs a known metric_id with base evidence")
    rows = [sweep_row(point) for point in points]

    decisions = {FalsifierVerdict.NO_NEW_EDITION_HELD.value, FalsifierVerdict.FALSIFIER_MET.value}
    boundaries: list[dict] = []
    for index in range(len(rows) - 1):
        chain = [rows[index], rows[index + 1]]
        target = by_id[metric_id]
        # An equality test can flip twice between two samples, so a skipped threshold has to be probed.
        if target.comparator in ("==", "!=") and points[index] < target.threshold < points[index + 1]:
            chain.insert(1, sweep_row(target.threshold))
        for below, above in zip(chain, chain[1:]):
            if {below["verdict"], above["verdict"]} != decisions:
                continue
            held, met = (below, above) if below["verdict"] == "NO_NEW_EDITION_HELD" else (above, below)
            low, high = Decimal(below["value"]), Decimal(above["value"])
            with _exact_decimal_context(low, high):
                gap = high - low
            boundaries.append(
                {
                    "metric_id": metric_id,
                    "below_value": below["value"],
                    "above_value": above["value"],
                    "held_value": held["value"],
                    "met_value": met["value"],
                    "threshold": decimal_str(target.threshold),
                    "gap_between_points": decimal_str(gap),
                }
            )

    outcomes: list[dict] = []
    for scenario in scenarios:
        trial = dict(records)
        withhold = scenario.get("withhold")
        if withhold is True:
            trial = {}
        elif withhold:
            # A bare string is one metric id, not a sequence of single-character ids.
            for key in (withhold,) if isinstance(withhold, str) else withhold:
                trial.pop(key, None)
        for key, changes in (scenario.get("overrides") or {}).items():
            for target in list(trial) if key == "*" else [key]:
                # Evidence that is absent (never supplied, or withheld) has nothing to override.
                if target in trial:
                    trial[target] = replace(trial[target], **changes)
        # An explicit ``None`` means "no scenario-specific instant", never the wall clock.
        at = scenario.get("now_utc")
        if at is None:
            at = now
        result = evaluate_falsifier(spec, trial or None, now_utc=at)
        outcomes.append(
            {
                "name": scenario["name"],
                "verdict": result.verdict.value,
                "reason_codes": list(result.reason_codes),
                "evaluation": result.to_dict(),
            }
        )

    return {
        "predicate_sha256": spec.predicate_sha256(),
        "target_metric_id": metric_id,
        "as_of_utc": format_utc(now),
        "sweep": rows,
        "flip_boundaries": boundaries,
        "scenarios": outcomes,
    }


# ---------------------------------------------------------------------------
# BLS Employment Situation parser
# ---------------------------------------------------------------------------

_MONTHS = (
    "JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE",
    "JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER",
)
_MONTH_WORD = r"(?:" + "|".join(name.title() for name in _MONTHS) + r")"
_BLS_NUM = r"(?:\d{1,3}(?:,\d{3})+|\d+)(?!\d|,\d|\.\d)"
_BLS_SNUM = r"[+\-]?" + _BLS_NUM
# BLS publishes both the single-dash and the "--" title forms.
_TITLE_RE = re.compile(
    r"THE EMPLOYMENT SITUATION\s*[—–-]{1,3}\s*(" + "|".join(_MONTHS) + r")\s+(20\d{2})(?!\d)\b"
)
_DASH_AND_SPACE_MAP = str.maketrans(
    {"−": "-", "–": "-", "—": "-", "‐": "-", "‑": "-", " ": " "}
)


def _revision_clause(suffix: str) -> str:
    return (
        rf"(?:was\s+revised\s+(?P<dir{suffix}>up|down)\s+by\s+(?P<mag{suffix}>{_BLS_NUM}),\s+"
        rf"from\s+(?P<from{suffix}>{_BLS_SNUM})\s+to\s+(?P<to{suffix}>{_BLS_SNUM})"
        rf"|was\s+(?:unrevised|unchanged)\s+at\s+(?P<flat{suffix}>{_BLS_SNUM}))"
    )


_REVISION_RE = re.compile(
    rf"The change in total nonfarm payroll employment for (?P<ma>{_MONTH_WORD})(?: (?P<ya>\d{{4}}))? "
    + _revision_clause("a")
    + rf"\s*,?\s*(?:and|while) the change for (?P<mb>{_MONTH_WORD})(?: (?P<yb>\d{{4}}))? "
    + _revision_clause("b")
    + r"\s*\."
)
# A number followed by one of these units measures something other than payroll jobs.
_NOT_OTHER_UNIT = r"(?!\s*(?:%|(?:percent|percentage|cents?|hours?|minutes?|million|billion)\b))"
# Every single-month revision clause, wherever it appears, so a competing statement cannot hide outside the two-month
# sentence. A bare "was unrevised" counts only after "the change ... for"; otherwise the topic could be anything.
_SINGLE_REVISION_RE = re.compile(
    r"(?P<subject>\bthe\s+change(?:\s+in\s+total\s+nonfarm\s+payroll\s+employment)?\s+)?"
    rf"\b(?:for|in)\s+(?P<month>{_MONTH_WORD})(?:\s+(?P<year>20\d{{2}}))?\s+was\s+"
    rf"(?:revised\s+(?P<dir>up|down)(?:ward)?\s+by\s+(?P<mag>{_BLS_NUM}){_NOT_OTHER_UNIT}"
    rf"(?:,?\s+from\s+(?P<prior>{_BLS_SNUM}))?(?:,?\s+to\s+(?P<new>{_BLS_SNUM}))?"
    rf"|(?:unrevised|unchanged)(?:\s+at\s+(?P<flat>{_BLS_SNUM}){_NOT_OTHER_UNIT}"
    r"|(?(subject)(?!\s+at\b)|(?!))))",
    re.IGNORECASE,
)
_USDL_RE = re.compile(r"\bUSDL-\d{2}-\d{4}\b")
_COMBINED_RE = re.compile(
    rf"[Ee]mployment in (?P<ma>{_MONTH_WORD})(?: (?P<ya>\d{{4}}))? and (?P<mb>{_MONTH_WORD})(?: (?P<yb>\d{{4}}))? "
    r"combined is "
    rf"(?:(?P<mag>{_BLS_NUM}) (?P<dir>higher|lower) than|(?P<same>the same as|unchanged from)) previously"
)
_COMBINED_HINT_RE = re.compile(r"With these revisions, employment in [^.]{0,80}?\bcombined\b")
# Every "<month> and <month> combined" statement must parse, so a second differently worded one cannot hide.
_COMBINED_PAIR_RE = re.compile(
    rf"[Ee]mployment in {_MONTH_WORD}(?: \d{{4}})? and {_MONTH_WORD}(?: \d{{4}})?,? combined\b"
)
_STATED_TIME = (
    r".{0,60}?(?<!\d)(\d{1,2}):(\d{2})\s*([ap])\.m\.\s*\((ET|EST|EDT)\),?\s*"
    rf"(?:[A-Z][a-z]+day,?\s*)?({_MONTH_WORD})\s+(\d{{1,2}}),\s+(\d{{4}})(?!\d)"
)
# Both patterns are lookaheads, so one statement cannot consume the text of another that starts inside it.
_EMBARGO_TIME_RE = re.compile(r"(?=(?i:embargoed until)\b" + _STATED_TIME + ")")
# The "For release" header never supplies the timestamp, but it may not contradict it. It is matched only when
# capitalized, so prose such as "scheduled for release at ..." about a later publication is not a conflict.
_HEADER_RELEASE_TIME_RE = re.compile(r"(?=\b(?:For release|FOR RELEASE)\b" + _STATED_TIME + ")")
_NEGATIVE_VERBS = ("fell", "declined", "decreased", "dropped", "shrank", "edged down")
_POSITIVE_VERBS = ("rose", "increased", "edged up", "continued to trend up")
_NEUTRAL_VERBS = ("changed little", "was little changed", "was essentially unchanged", "was unchanged")


class BLSReleaseError(ValueError):
    """A BLS release that cannot be parsed unambiguously; ``code`` is a stable reason code."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class MonthRevision:
    """One month's revision as stated in the release."""

    month: str
    year: int
    previous: Decimal
    revised: Decimal
    delta: Decimal

    def to_dict(self) -> dict:
        """Return a JSON-serializable mapping."""
        return {
            "month": self.month,
            "year": self.year,
            "previous": decimal_str(self.previous),
            "revised": decimal_str(self.revised),
            "delta": decimal_str(self.delta),
        }


@dataclass(frozen=True)
class BLSEmploymentSituation:
    """Strictly parsed fields of one Employment Situation release.

    ``revisions[0]`` is two months before the release month (its second revision, the final monthly pass);
    ``revisions[1]`` is one month before (its first revision).
    """

    usdl_id: str | None
    release_month: str
    release_year: int
    release_datetime_utc: str | None
    headline_change: Decimal | None
    revisions: tuple[MonthRevision, MonthRevision]
    combined_revision: Decimal | None

    def to_dict(self) -> dict:
        """Return a JSON-serializable mapping."""
        return {
            "usdl_id": self.usdl_id,
            "release_month": self.release_month,
            "release_year": self.release_year,
            "release_datetime_utc": self.release_datetime_utc,
            "headline_change": decimal_str(self.headline_change),
            "revisions": [item.to_dict() for item in self.revisions],
            "combined_revision": decimal_str(self.combined_revision),
        }


class _TextExtractor(HTMLParser):
    _BLOCK_TAGS = frozenset(
        {"p", "div", "br", "tr", "td", "th", "li", "pre", "table", "title", "h1", "h2", "h3", "h4", "h5", "h6"}
    )

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._hidden += 1
        elif tag in self._BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._hidden = max(0, self._hidden - 1)
        elif tag in self._BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._hidden:
            self.parts.append(data)


def normalize_release_text(raw_text: str) -> str:
    """Return release text or HTML as one line, with entities, dashes, and spaces normalized."""
    if re.search(r"<(?:!doctype|html|head|body|div|p|pre|span|table|br|h[1-6])\b[^<>]*>", raw_text, re.I):
        extractor = _TextExtractor()  # Unescapes character references exactly once.
        extractor.feed(raw_text)
        extractor.close()
        raw_text = "".join(extractor.parts)
    else:
        raw_text = html.unescape(raw_text)
    return " ".join(raw_text.translate(_DASH_AND_SPACE_MAP).split())


def _eastern_to_utc(local: datetime) -> datetime:
    """Convert US Eastern wall time to UTC using the post-2007 daylight-saving rule."""
    march = datetime(local.year, 3, 1)
    dst_start = march + timedelta(days=(6 - march.weekday()) % 7 + 7, hours=2)
    november = datetime(local.year, 11, 1)
    dst_end = november + timedelta(days=(6 - november.weekday()) % 7, hours=2)
    offset = 4 if dst_start <= local < dst_end else 5
    return (local + timedelta(hours=offset)).replace(tzinfo=timezone.utc)


def _stated_time_utc(match: re.Match) -> str:
    hour, minute, half, tz_label, month, day, year = match.groups()
    if not (1 <= int(hour) <= 12 and 0 <= int(minute) <= 59):
        raise BLSReleaseError("RELEASE_DATETIME_INVALID", f"Not a 12-hour clock time: {hour}:{minute} {half}.m.")
    try:
        local = datetime(
            int(year), _MONTHS.index(month.upper()) + 1, int(day),
            int(hour) % 12 + (12 if half == "p" else 0), int(minute),
        )
    except ValueError as exc:
        raise BLSReleaseError("RELEASE_DATETIME_INVALID", str(exc)) from None
    zone = tz_label.upper()
    if zone == "EST":
        return format_utc((local + timedelta(hours=5)).replace(tzinfo=timezone.utc))
    if zone == "EDT":
        return format_utc((local + timedelta(hours=4)).replace(tzinfo=timezone.utc))
    return format_utc(_eastern_to_utc(local))


def _release_datetime(text: str) -> str | None:
    """Return the embargo time in UTC, requiring every stated release time in the document to agree with it."""
    embargo = [_stated_time_utc(match) for match in _EMBARGO_TIME_RE.finditer(text)]
    header = [_stated_time_utc(match) for match in _HEADER_RELEASE_TIME_RE.finditer(text)]
    if len(set(embargo + header)) > 1:
        raise BLSReleaseError("CONFLICTING_RELEASE_TIMESTAMPS", "Conflicting release timestamps")
    return embargo[0] if embargo else None


def _usdl_id(text: str) -> str | None:
    found = set(_USDL_RE.findall(text))
    if len(found) > 1:
        raise BLSReleaseError("CONFLICTING_USDL_IDS", "Conflicting USDL release IDs")
    return found.pop() if found else None


def _signed_headline(verb: str, token: str) -> Decimal:
    """Apply the verb's polarity to a headline figure, rejecting an explicit sign that contradicts it."""
    value = to_decimal(token)
    if (verb in _NEGATIVE_VERBS and token.startswith("+") and value != 0) or (
        verb in _POSITIVE_VERBS and token.startswith("-") and value != 0
    ):
        raise BLSReleaseError("HEADLINE_SIGN_CONTRADICTION", f"Verb {verb!r} contradicts the figure {token}")
    if verb in _NEGATIVE_VERBS:
        return -abs(value)
    if verb in _POSITIVE_VERBS:
        return abs(value)
    return value


def _headline_change(text: str, month: str) -> Decimal | None:
    name = month.title()
    found: set[Decimal] = set()
    polar = "|".join(_NEGATIVE_VERBS + _POSITIVE_VERBS)
    any_verb = "|".join(_NEGATIVE_VERBS + _POSITIVE_VERBS + _NEUTRAL_VERBS)
    for pattern in (
        rf"Total nonfarm payroll employment (?P<verb>{polar}) by (?P<v>{_BLS_SNUM}) in {name}\b",
        rf"Total nonfarm payroll employment (?P<verb>{any_verb}) (?:in {name} )?\((?P<v>{_BLS_SNUM})\)",
    ):
        found.update(_signed_headline(match["verb"], match["v"]) for match in re.finditer(pattern, text))
    both = (
        rf"Both (?:total )?nonfarm payroll employment \((?P<v>{_BLS_SNUM})\) and the unemployment rate"
        rf" \([^)]*\) changed little in {name}\b"
    )
    found.update(to_decimal(match["v"]) for match in re.finditer(both, text))
    if len(found) > 1:
        raise BLSReleaseError("HEADLINE_AMBIGUOUS", f"Conflicting headline payroll values: {sorted(found)}")
    return found.pop() if found else None


def _revision_statement(match: re.Match) -> tuple:
    """Return the month names and figures a revision sentence asserts, for comparing repeated statements."""
    return tuple(
        (
            match[f"m{suffix}"].upper(),
            match[f"dir{suffix}"],
            *(
                None if match[f"{name}{suffix}"] is None else to_decimal(match[f"{name}{suffix}"])
                for name in ("mag", "from", "to", "flat")
            ),
        )
        for suffix in ("a", "b")
    )


def _check_revision_year(match: re.Match, suffix: str, month_index: int, release_year: int, back: int) -> int:
    """Return the calendar year of a prior month, rejecting a different year written in the release."""
    expected = release_year - 1 if month_index - back < 0 else release_year
    stated = match[f"y{suffix}"]
    if stated is not None and int(stated) != expected:
        raise BLSReleaseError(
            "REVISION_YEAR_MISMATCH", f"Revision month year mismatch: release says {stated}, expected {expected}"
        )
    return expected


def _parse_revision(match: re.Match, suffix: str, year: int) -> MonthRevision:
    month = match[f"m{suffix}"].upper()
    if match[f"flat{suffix}"] is not None:
        value = to_decimal(match[f"flat{suffix}"])
        return MonthRevision(month, year, value, value, Decimal("0"))
    magnitude = to_decimal(match[f"mag{suffix}"])
    delta = magnitude if match[f"dir{suffix}"] == "up" else -magnitude
    previous = to_decimal(match[f"from{suffix}"])
    revised = to_decimal(match[f"to{suffix}"])
    if magnitude <= 0 or revised - previous != delta:
        raise BLSReleaseError(
            "REVISION_ARITHMETIC_MISMATCH",
            f"{month}: {decimal_str(previous)} to {decimal_str(revised)} does not equal {decimal_str(delta)}",
        )
    return MonthRevision(month, year, previous, revised, delta)


def _single_revision_figures(match: re.Match) -> tuple[Decimal | None, Decimal | None, Decimal]:
    """Return one clause's ``(previous, revised, delta)``; a figure the clause does not state is ``None``."""
    if match["mag"] is None:
        value = None if match["flat"] is None else to_decimal(match["flat"])
        return value, value, Decimal("0")
    magnitude = to_decimal(match["mag"])
    delta = magnitude if match["dir"].lower() == "up" else -magnitude
    previous = None if match["prior"] is None else to_decimal(match["prior"])
    revised = None if match["new"] is None else to_decimal(match["new"])
    if magnitude <= 0 or (None not in (previous, revised) and revised - previous != delta):
        raise BLSReleaseError(
            "REVISION_ARITHMETIC_MISMATCH", f"{match['month'].upper()}: a revision clause does not add up"
        )
    return previous, revised, delta


def _check_single_revisions(
    text: str, revisions: Sequence[MonthRevision], month_index: int, release_year: int
) -> None:
    """Require every single-month clause to agree with the primary sentence and with the other clauses."""
    known = {item.month: (item.previous, item.revised, item.delta) for item in revisions}
    for match in _SINGLE_REVISION_RE.finditer(text):
        month = match["month"].upper()
        if match["year"] is not None:
            expected = release_year - 1 if _MONTHS.index(month) >= month_index else release_year
            if int(match["year"]) != expected:
                raise BLSReleaseError(
                    "REVISION_YEAR_MISMATCH",
                    f"Revision month year mismatch: release says {match['year']}, expected {expected}",
                )
        figures = _single_revision_figures(match)
        earlier = known.get(month, (None, None, None))
        disagrees = any(None not in pair and pair[0] != pair[1] for pair in zip(earlier, figures))
        previous, revised, delta = (new if old is None else old for old, new in zip(earlier, figures))
        # Two partial clauses can agree on every shared figure and still not add up together.
        if disagrees or (None not in (previous, revised) and revised - previous != delta):
            raise BLSReleaseError("CONFLICTING_REVISION_STATEMENTS", "Conflicting revision statement")
        known[month] = (previous, revised, delta)


def _require_publication_grid(release: BLSEmploymentSituation, grid_step: Decimal) -> None:
    step_fraction = Fraction(grid_step)
    figures = [release.headline_change, release.combined_revision]
    for revision in release.revisions:
        figures += [revision.previous, revision.revised, revision.delta]
    for figure in figures:
        if figure is not None and Fraction(figure) % step_fraction != 0:
            raise BLSReleaseError(
                "OFF_PUBLICATION_GRID",
                f"{decimal_str(figure)} is not a multiple of the {decimal_str(grid_step)} publication grid",
            )


def parse_bls_employment_situation(
    raw_text: str,
    *,
    expected_release_month: tuple[str | int, int] | None = None,
    grid_step: Decimal | None = None,
) -> BLSEmploymentSituation:
    """Strictly parse a BLS Employment Situation release from plain text or HTML.

    Args:
        raw_text: Release text or ``.htm`` source.
        expected_release_month: Optional ``(month name or number, year)`` the release title must match.
        grid_step: Optional publication grid that every parsed payroll figure must be a multiple of.

    Returns:
        The parsed release. ``usdl_id``, ``release_datetime_utc``, and ``headline_change`` may be ``None``.

    Raises:
        BLSReleaseError: On a wrong month or revision year, ambiguity or conflicting statements (including
            conflicting USDL IDs or release timestamps), a missing revision sentence, an arithmetic or sign
            mismatch, an invalid release time, or an off-grid figure.
    """
    with _decimal_ctx():
        release = _parse_release(raw_text, expected_release_month)
        if grid_step is not None:
            step = to_decimal(grid_step, field="grid_step")
            if step <= 0:
                raise ValueError("grid_step must be positive")
            _require_publication_grid(release, step)
    return release


def _parse_release(raw_text: str, expected_release_month: tuple[str | int, int] | None) -> BLSEmploymentSituation:
    text = normalize_release_text(raw_text)
    titles = set(_TITLE_RE.findall(text))
    if not titles:
        raise BLSReleaseError("RELEASE_TITLE_MISSING", "No Employment Situation release title found")
    if len(titles) > 1:
        raise BLSReleaseError("RELEASE_TITLE_AMBIGUOUS", f"Conflicting release titles: {sorted(titles)}")
    month, year_text = titles.pop()
    year = int(year_text)
    month_index = _MONTHS.index(month)
    if expected_release_month is not None:
        wanted_month, wanted_year = expected_release_month
        wanted = _MONTHS[wanted_month - 1] if isinstance(wanted_month, int) else wanted_month.upper()
        if (month, year) != (wanted, wanted_year):
            raise BLSReleaseError("RELEASE_MONTH_MISMATCH", f"Expected {wanted} {wanted_year}, got {month} {year}")

    matches = list(_REVISION_RE.finditer(text))
    if not matches:
        raise BLSReleaseError("REVISION_SENTENCE_MISSING", "Two-month revision sentence not found")
    if len({_revision_statement(match) for match in matches}) > 1:
        raise BLSReleaseError("CONFLICTING_REVISION_STATEMENTS", "Conflicting revision statements")
    revisions = []
    for suffix, months_back in (("a", 2), ("b", 1)):
        expected_month = _MONTHS[(month_index - months_back) % 12]
        years = [_check_revision_year(match, suffix, month_index, year, months_back) for match in matches]
        revision = _parse_revision(matches[0], suffix, years[0])
        if revision.month != expected_month:
            raise BLSReleaseError(
                "REVISION_MONTH_MISMATCH", f"Revision month {revision.month} is not {expected_month}"
            )
        revisions.append(revision)
    _check_single_revisions(text, revisions, month_index, year)

    combined: Decimal | None = None
    combined_matches = list(_COMBINED_RE.finditer(text))
    parsed_starts = {match.start() for match in combined_matches}
    if (_COMBINED_HINT_RE.search(text) and not combined_matches) or any(
        hint.start() not in parsed_starts for hint in _COMBINED_PAIR_RE.finditer(text)
    ):
        raise BLSReleaseError("COMBINED_SENTENCE_UNPARSED", "Combined revision sentence could not be parsed")
    statements = [
        (
            match["ma"].upper(),
            match["mb"].upper(),
            Decimal("0") if match["same"]
            else to_decimal(match["mag"]) * (1 if match["dir"] == "higher" else -1),
        )
        for match in combined_matches
    ]
    if len(set(statements)) > 1:
        raise BLSReleaseError("CONFLICTING_REVISION_STATEMENTS", "Conflicting revision statements")
    for match, (first, second, stated) in zip(combined_matches, statements):
        if (first, second) != (revisions[0].month, revisions[1].month):
            raise BLSReleaseError("REVISION_MONTH_MISMATCH", "Combined revision names different months")
        for suffix, months_back in (("a", 2), ("b", 1)):
            _check_revision_year(match, suffix, month_index, year, months_back)
        if stated != revisions[0].delta + revisions[1].delta:
            raise BLSReleaseError("REVISION_ARITHMETIC_MISMATCH", "Combined revision does not equal the two deltas")
        combined = stated

    return BLSEmploymentSituation(
        usdl_id=_usdl_id(text),
        release_month=month,
        release_year=year,
        release_datetime_utc=_release_datetime(text),
        headline_change=_headline_change(text, month),
        revisions=(revisions[0], revisions[1]),
        combined_revision=combined,
    )
