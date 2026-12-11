"""Deterministic arithmetic and signed-delta consistency checks (stdlib only, ``Decimal`` throughout).

Two layers:

* ``check_signed_delta_consistency`` checks one structured claim: does the delta reach the next publishable value
  that satisfies the stated target, does the revised period set include the target period, and can every period the
  claim relies on still be revised?
* ``lint_draft_arithmetic`` extracts such claims from prose and runs the structured check on each one.

The prose layer is a bounded clause extractor, not a language model. It only judges sentences that pair a signed
cut or addition with a stated threshold consequence. A claim whose target baseline cannot be found is reported by
``extract_delta_claims`` with ``checked == False``; an empty finding list alone therefore does not prove that a
draft was checked. Callers that need that guarantee must also assert on the extracted claims.

All ``Decimal`` arithmetic runs in an isolated context, so the caller's ambient context cannot change it. The
structured check sizes that context from its inputs, so its sums and differences are never rounded. Parsing uses a
fixed 50-digit context.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Context, Decimal, InvalidOperation, localcontext
from fractions import Fraction

SIGNED_DELTA_INSUFFICIENT_FOR_TARGET = "SIGNED_DELTA_INSUFFICIENT_FOR_TARGET"
SIGNED_DELTA_DIRECTION_MISMATCH = "SIGNED_DELTA_DIRECTION_MISMATCH"
SCOPE_FINALIZED_PERIOD_MISMATCH = "SCOPE_FINALIZED_PERIOD_MISMATCH"
SCOPE_TARGET_PERIOD_MISMATCH = "SCOPE_TARGET_PERIOD_MISMATCH"
STATED_BASELINE_MISMATCH = "STATED_BASELINE_MISMATCH"
BASELINE_AMBIGUOUS = "BASELINE_AMBIGUOUS"
BPS_PP_RELATIVE_PCT_CONFLATION = "BPS_PP_RELATIVE_PCT_CONFLATION"
POWER_ENERGY_UNIT_MISMATCH = "POWER_ENERGY_UNIT_MISMATCH"
SUPPRESSED_VALUE_COERCED_TO_ZERO = "SUPPRESSED_VALUE_COERCED_TO_ZERO"
UNICODE_NUMERIC_HAZARD = "UNICODE_NUMERIC_HAZARD"
QUANT_UNVERIFIABLE = "UNVERIFIABLE"

_TARGET_COMPARATORS = ("<", "<=", ">", ">=")
_EXCERPT_CHARS = 600
_DECIMAL_PRECISION = 50
_MIN_EXACT_PRECISION = 64
_MAX_EXACT_PRECISION = 10_000


def _decimal_ctx():
    """Return a context manager for an isolated 50-digit ``Decimal`` context."""
    return localcontext(Context(prec=_DECIMAL_PRECISION))


def _exact_decimal_context(*values: Decimal):
    """Return an isolated context wide enough to add or subtract ``values`` without rounding.

    The width spans from the highest leading digit to the lowest stored digit of the non-zero values, plus a
    margin for carries and for integer multiples of a grid step.

    Raises:
        ValueError: If the span is too wide to compute exactly at a reasonable cost.
    """
    nonzero = [value for value in values if value.is_finite() and value != 0]
    needed = _MIN_EXACT_PRECISION
    if nonzero:
        highest = max(value.adjusted() for value in nonzero)
        lowest = min(value.as_tuple().exponent for value in nonzero)
        needed = max(needed, highest - lowest + 16)
    if needed > _MAX_EXACT_PRECISION:
        raise ValueError("Numbers are too far apart in magnitude to check exactly")
    return localcontext(Context(prec=needed))


def to_decimal(value: object, *, field: str = "value") -> Decimal:
    """Coerce a ``Decimal``, ``int``, or numeric ``str`` to a finite ``Decimal``; floats are refused."""
    if isinstance(value, (bool, float)):
        raise ValueError(f"{field}: floats and booleans are not accepted; pass Decimal, int, or str")
    if isinstance(value, Decimal):
        result = value
    elif isinstance(value, int):
        result = Decimal(value)
    elif isinstance(value, str):
        cleaned = value.strip().replace(",", "").replace("−", "-")
        try:
            with _decimal_ctx():
                result = Decimal(cleaned)
        except InvalidOperation:
            raise ValueError(f"{field}: not a decimal number: {value!r}") from None
    else:
        raise ValueError(f"{field}: unsupported numeric type {type(value).__name__}")
    if not result.is_finite() or abs(result.adjusted()) > 40:
        raise ValueError(f"{field}: must be a finite number of reasonable magnitude")
    return result


def decimal_str(value: Decimal | None) -> str | None:
    """Render a finite ``Decimal`` canonically, so numerically equal values serialize identically."""
    if value is None:
        return None
    text = format(value, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("", "-0") else text


@dataclass(frozen=True)
class ArithmeticFinding:
    """One deterministic arithmetic or scope defect."""

    code: str
    severity: str
    message: str
    baseline_value: Decimal | None = None
    claimed_delta: Decimal | None = None
    target_threshold: Decimal | None = None
    post_delta_value: Decimal | None = None
    required_delta: Decimal | None = None
    shortfall: Decimal | None = None
    excerpt: str = ""

    def to_dict(self) -> dict:
        """Return a JSON-serializable mapping with ``Decimal`` values rendered as strings."""
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "baseline_value": decimal_str(self.baseline_value),
            "claimed_delta": decimal_str(self.claimed_delta),
            "target_threshold": decimal_str(self.target_threshold),
            "post_delta_value": decimal_str(self.post_delta_value),
            "required_delta": decimal_str(self.required_delta),
            "shortfall": decimal_str(self.shortfall),
            "excerpt": self.excerpt,
        }


QuantUnitFinding = ArithmeticFinding


def _satisfies(value: Decimal, comparator: str, threshold: Decimal) -> bool:
    if comparator == "<":
        return value < threshold
    if comparator == "<=":
        return value <= threshold
    if comparator == ">":
        return value > threshold
    return value >= threshold


def _required_delta(difference: Decimal, comparator: str, step: Decimal) -> Decimal:
    """Return the smallest move, as an integer multiple of ``step``, whose result satisfies the comparator.

    Must be called inside ``_exact_decimal_context()``. The quotient is a ``Fraction``, so floor and ceiling are
    exact even when it does not terminate in decimal.
    """
    quotient = Fraction(difference) / Fraction(step)
    exact = quotient.denominator == 1
    if comparator in ("<", "<="):
        multiple = math.floor(quotient)
        if comparator == "<" and exact:
            multiple -= 1
    else:
        multiple = math.ceil(quotient)
        if comparator == ">" and exact:
            multiple += 1
    return Decimal(multiple) * step


def _scope_finding(
    *,
    delta_scope: Sequence[str],
    prior_pulse: Sequence[str],
    finalized: Sequence[str],
    prefix: str,
    excerpt: str,
    baseline: Decimal | None = None,
    delta: Decimal | None = None,
    threshold: Decimal | None = None,
) -> ArithmeticFinding | None:
    reasons = []
    for period in sorted(set(prior_pulse)):
        why = []
        if period in finalized:
            why.append("already finalized")
        if delta_scope and period not in delta_scope:
            why.append("outside the revised periods")
        if why:
            reasons.append(f"{period} ({', '.join(why)})")
    # A revised period that is already final is a defect even when no earlier pulse is mentioned.
    closed = sorted((set(delta_scope) & set(finalized)) - set(prior_pulse))
    if not reasons and not closed:
        return None
    revised = ", ".join(sorted(set(delta_scope))) or "unstated periods"
    if reasons:
        message = (
            f"{prefix}Claim says revising {revised} undoes an earlier pulse covering "
            f"{', '.join(sorted(set(prior_pulse)))}, but it cannot reach: {'; '.join(reasons)}."
        )
        if closed:
            message += f" It also revises already-finalized periods: {', '.join(closed)}."
    else:
        message = (
            f"{prefix}Claim revises {revised}, but already-finalized periods cannot receive another monthly "
            f"revision: {', '.join(closed)}."
        )
    return ArithmeticFinding(
        code=SCOPE_FINALIZED_PERIOD_MISMATCH,
        severity="MEDIUM",
        message=message,
        baseline_value=baseline,
        claimed_delta=delta,
        target_threshold=threshold,
        excerpt=excerpt,
    )


def _target_scope_finding(
    *,
    delta_scope: Sequence[str],
    target_period: str | None,
    prefix: str,
    excerpt: str,
    baseline: Decimal | None = None,
    delta: Decimal | None = None,
    threshold: Decimal | None = None,
) -> ArithmeticFinding | None:
    if not delta_scope or target_period is None or target_period in delta_scope:
        return None
    return ArithmeticFinding(
        code=SCOPE_TARGET_PERIOD_MISMATCH,
        severity="HIGH",
        message=(
            f"{prefix}Claim revises only {', '.join(sorted(set(delta_scope)))}, which cannot move the target period "
            f"{target_period}."
        ),
        baseline_value=baseline,
        claimed_delta=delta,
        target_threshold=threshold,
        excerpt=excerpt,
    )


def check_signed_delta_consistency(
    *,
    baseline_value: Decimal | int | str,
    claimed_delta: Decimal | int | str,
    target_threshold: Decimal | int | str,
    target_comparator: str,
    precision_step: Decimal | int | str = Decimal("1"),
    delta_scope_periods: Sequence[str] = (),
    prior_pulse_scope_periods: Sequence[str] = (),
    finalized_periods: Sequence[str] = (),
    target_period: str | None = None,
    label: str = "",
    excerpt: str = "",
) -> list[ArithmeticFinding]:
    """Check that a signed delta really produces the stated threshold consequence.

    Args:
        baseline_value: Current published value of the target.
        claimed_delta: Signed change; negative for a cut, positive for an addition.
        target_threshold: Threshold the claim says the revised value crosses.
        target_comparator: One of ``<``, ``<=``, ``>``, ``>=``.
        precision_step: Publication grid. ``required_delta`` is a multiple of it; when it exceeds 1, a delta that
            does not reach ``required_delta`` is insufficient even if unrounded arithmetic crosses the threshold.
        delta_scope_periods: Periods the claimed delta revises.
        prior_pulse_scope_periods: Periods of an earlier pulse that the claim says it undoes.
        finalized_periods: Periods that can no longer receive monthly revisions.
        target_period: Optional period of the target; it must be among the revised periods when those are stated.
        label: Optional label prefixed to messages.
        excerpt: Optional source text attached to findings.

    Returns:
        A list of findings; empty when the structured claim is consistent.

    Raises:
        ValueError: If the comparator is unknown or a number is invalid.
    """
    if target_comparator not in _TARGET_COMPARATORS:
        raise ValueError(f"Unknown target comparator: {target_comparator!r}")
    baseline = to_decimal(baseline_value, field="baseline_value")
    delta = to_decimal(claimed_delta, field="claimed_delta")
    threshold = to_decimal(target_threshold, field="target_threshold")
    step = to_decimal(precision_step, field="precision_step")
    if step <= 0:
        raise ValueError("precision_step must be positive")

    downward = target_comparator in ("<", "<=")
    direction = "downward" if downward else "upward"
    prefix = f"{label}: " if label else ""
    findings: list[ArithmeticFinding] = []
    try:
        with _exact_decimal_context(baseline, delta, threshold, step):
            post = baseline + delta
            required = _required_delta(threshold - baseline, target_comparator, step)
            satisfied = _satisfies(post, target_comparator, threshold)
            reaches_required = delta <= required if downward else delta >= required
            insufficient = not satisfied or (step > 1 and not reaches_required)
            shortfall = abs(required - delta) if insufficient else None
            if (required < 0) if downward else (required > 0):
                needed = f"the delta must be at least {decimal_str(abs(required))} {direction}"
            else:
                needed = f"the signed delta must be {'at most' if downward else 'at least'} {decimal_str(required)}"
    except ArithmeticError:
        raise ValueError("Numbers are too far apart in magnitude to check exactly") from None
    shared = {
        "baseline_value": baseline,
        "claimed_delta": delta,
        "target_threshold": threshold,
        "post_delta_value": post,
        "required_delta": required,
        "excerpt": excerpt,
    }

    already_met = _satisfies(baseline, target_comparator, threshold)
    wrong_way = delta >= 0 if downward else delta <= 0
    if wrong_way and not already_met:
        findings.append(
            ArithmeticFinding(
                code=SIGNED_DELTA_DIRECTION_MISMATCH,
                severity="HIGH",
                message=(
                    f"{prefix}A signed delta of {decimal_str(delta)} cannot move {decimal_str(baseline)} toward "
                    f"{target_comparator} {decimal_str(threshold)}."
                ),
                **shared,
            )
        )
    if insufficient:
        if satisfied:
            consequence = f"which does not reach the next value publishable on the {decimal_str(step)} grid"
        else:
            consequence = f"which is not {target_comparator} {decimal_str(threshold)}"
        findings.append(
            ArithmeticFinding(
                code=SIGNED_DELTA_INSUFFICIENT_FOR_TARGET,
                severity="HIGH",
                message=(
                    f"{prefix}{decimal_str(baseline)} with a delta of {decimal_str(delta)} gives {decimal_str(post)}, "
                    f"{consequence}; {needed} (required signed delta {decimal_str(required)})."
                ),
                shortfall=shortfall,
                **shared,
            )
        )

    context = {
        "delta_scope": delta_scope_periods,
        "prefix": prefix,
        "excerpt": excerpt,
        "baseline": baseline,
        "delta": delta,
        "threshold": threshold,
    }
    for scope in (
        _target_scope_finding(target_period=target_period, **context),
        _scope_finding(prior_pulse=prior_pulse_scope_periods, finalized=finalized_periods, **context),
    ):
        if scope is not None:
            findings.append(scope)
    return findings


# ---------------------------------------------------------------------------
# Prose extraction
# ---------------------------------------------------------------------------

_MONTH_NAMES = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)
_MONTH = r"(?:" + "|".join(_MONTH_NAMES) + r")"
_NUM = r"(?:\d{1,3}(?:,\d{3})+|\d+)(?!\d|[.,]\d)"
_SNUM = r"[+\-−]?" + _NUM
# A bare 1900-2099 is read as a calendar year unless the words after it show that it counts jobs.
_NOT_YEAR = r"(?!(?:19|20)\d{2}(?!\d|,\d|\s+(?:(?:payroll|combined|nonfarm)\s+)?jobs\b))"
# Threshold: signed, comma-grouped, or a bare number of four or more digits that is not a calendar year.
_TNUM = (
    r"(?:(?<!\w)[+\-−](?:\d{1,3}(?:,\d{3})+|\d+)"
    r"|(?<![\d,])\d{1,3}(?:,\d{3})+"
    r"|(?<![\w,.+\-−])" + _NOT_YEAR + r"\d{4,})(?!\d|[.,]\d)"
)
# A delta that directly follows its verb must look like a payroll count, so "add 3 months" is not a claim.
_DIRECT_NUM = (
    r"(?:[+\-−](?:\d{1,3}(?:,\d{3})+|\d+)|\d{1,3}(?:,\d{3})+|" + _NOT_YEAR + r"\d{4,})(?!\d|[.,]\d)"
)
_APOS = r"[’']s"


def _month_ref(name: str = "m", year: str = "y") -> str:
    return rf"\b(?P<{name}>{_MONTH})(?:\s+(?P<{year}>20\d{{2}}))?"


_REVISED_TO_RE = re.compile(
    r"\bfor\s+" + _month_ref() + r"\s+was\s+revised\s+(?:up|down)(?:ward)?\s+by\s+" + _NUM
    + r",\s+from\s+" + _SNUM + r"\s+to\s+(?P<v>" + _SNUM + r")"
)
_PROSE_BASELINE_RES = (
    re.compile(
        r"\binitial\s+" + _month_ref() + r"\s+(?:gain|print|estimate)\s+of\s+(?P<v>" + _SNUM + r")"
    ),
    re.compile(_month_ref() + _APOS + r"\s+(?:initial\s+)?(?P<v>[+\-−]" + _NUM + r")(?![\w-])"),
    re.compile(
        _month_ref() + _APOS + r"\s+(?:initial\s+)?" + _NOT_YEAR + r"(?P<v>" + _NUM
        + r")\s+(?:gain|print|estimate|jobs)\b"
    ),
    # A month followed by a day number is a publication date, not a reference period.
    re.compile(
        rf"\b(?P<m>{_MONTH})(?!\s+\d{{1,2}}(?!\d|,\d))(?:\s+(?P<y>20\d{{2}}))?\b(?:(?!{_MONTH})[^.;]){{0,60}}?"
        rf"\binitial\s+(?:estimate|print|gain)\s+of\s+(?P<v>{_SNUM})"
    ),
)
_STATED_BASELINE_RE = re.compile(
    _month_ref() + _APOS + r"\s+(?:[\w/-]+\s+){0,4}?print\s+from\s+" + _NOT_YEAR + r"(?P<v>" + _SNUM + r")"
)
_FINALIZED_RES = (
    re.compile(r"\b(?i:finaliz(?:ed|es|ing))\s+(?P<m>" + _MONTH + r")(?:\s+(?P<y>20\d{2}))?" + _APOS),
    re.compile(_month_ref() + r"\s+is\s+(?:now\s+)?(?:final|finalized)\b"),
    re.compile(
        _month_ref() + r"\s+(?:has\s+)?(?:completed|received|cleared)\s+(?:its\s+)?second(?:\s+and\s+final)?"
        r"\s+(?:monthly\s+)?(?:sample\s+)?(?:pass|revision)\b"
    ),
    re.compile(
        r"\bsecond(?:\s+and\s+|[-/ ])final\s+(?:monthly\s+)?(?:sample\s+)?pass\s+(?:for|of|on)\s+" + _month_ref()
    ),
)
_CONDITIONAL_RE = re.compile(r"^\W*(?:If|Once|When|Unless|Until)\b")
# Marks a sentence without a threshold consequence as a forward-looking claim rather than revision history.
_FORWARD_LOOKING_RE = re.compile(r"\b(?:[Ii]f|[Uu]nless|will|would|must|should|could|might)\b")
_PULSE_RES = (
    re.compile(
        r"\badded\s+" + _NUM + r"\s+combined\b[^.;]{0,60}?\bto\s+" + _month_ref("a", "ya") + r"\s+and\s+"
        + _month_ref("b", "yb")
    ),
    re.compile(
        _month_ref("a", "ya") + r"\s+and\s+" + _month_ref("b", "yb") + r"\s+combined\s+(?:is|was)\s+" + _NUM
        + r"\s+higher\b"
    ),
)
_ERASURE_RE = re.compile(
    r"\b(?:eras|revers|unwind|undo|wip)\w*\b[^.;]{0,80}?\bupward[\s-]+revisions?[\s-]+pulse\b", re.I
)
_SUB_VERB = (
    r"subtract(?:s|ed|ing)?|cut(?:s|ting)?|reduc(?:e|es|ed|ing)|remov(?:e|es|ed|ing)|strip(?:s|ped|ping)?"
    r"|revis(?:e|es|ed|ing)\s+(?:[\w-]+\s+){0,6}?down(?:wards?)?"
)
_ADD_VERB = (
    r"add(?:s|ed|ing)?|rais(?:e|es|ed|ing)|increas(?:e|es|ed|ing)"
    r"|revis(?:e|es|ed|ing)\s+(?:[\w-]+\s+){0,6}?up(?:wards?)?"
)
_CUT_RE = re.compile(
    rf"\b(?i:(?P<sub>{_SUB_VERB})|(?P<add>{_ADD_VERB}))\b"
    rf"(?:\s+(?P<direct>{_DIRECT_NUM})"
    r"|[^.;]{0,60}?\b(?:at\s+least|by|a\s+minimum\s+of|no\s+(?:less|fewer)\s+than)\s+"
    rf"{_NOT_YEAR}(?P<d>{_SNUM}))"
    r"(?!\s*(?:percent|percentage|%|cents?|hours?))"
)
# Matched against the text immediately before a delta verb.
_NEGATION_RE = re.compile(
    r"(?:\b(?:not|never|cannot|without)|n[’']t|\b(?:fail(?:s|ed|ing)?|unable)\s+to)\s+"
    r"(?:(?:be|been|also|even|yet|(?!only\b)[a-z]+ly)\s+){0,2}$",
    re.I,
)
_NEGATION_LOOKBACK_CHARS = 60
_PERIOD_ITEM = rf"{_MONTH}(?:\s+20\d{{2}})?(?:{_APOS})?"
_PERIOD_LIST = rf"{_PERIOD_ITEM}(?:(?:\s*,\s*(?:and\s+)?|\s+and\s+){_PERIOD_ITEM})*"
_FROM_PERIODS_RE = re.compile(rf"[^.;]{{0,80}}?\bfrom\s+(?P<periods>{_PERIOD_LIST})")
_TO_PERIODS_RE = re.compile(rf"[^.;]{{0,80}}?\bto\s+(?P<periods>{_PERIOD_LIST})")
_COMPARATOR_WORDS = {
    "at or below": "<=",
    "to or below": "<=",
    "no higher than": "<=",
    "strictly below": "<",
    "below": "<",
    "under": "<",
    "at or above": ">=",
    "to or above": ">=",
    "no lower than": ">=",
    "strictly above": ">",
    "above": ">",
    "over": ">",
    "past": ">",
}
_COMPARATOR_SYMBOLS = {"<=": "<=", "≤": "<=", ">=": ">=", "≥": ">=", "<": "<", ">": ">"}
_CMP = (
    r"(?:(?:" + "|".join(word.replace(" ", r"\s+") for word in _COMPARATOR_WORDS) + r")(?![\w-])"
    r"|<=|>=|≤|≥|<|>)"
)
_CONSEQUENCE_RE = re.compile(
    r"\b(?i:pull|push|bring|drop|drag|return|lower|lift|rais|tak|send|driv|leav|put|carry|carri)\w*\s+(?:the\s+)?"
    + _month_ref("tm", "ty") + rf"(?:{_APOS})?[^;]{{0,100}}?(?<![\w-])(?P<cmp>{_CMP})[^;]{{0,90}}?(?P<t>{_TNUM})"
)
# No leading whitespace quantifier: one would backtrack quadratically over long runs of spaces.
_CITATION_RE = re.compile(
    r" ?\[S\d+(?::L\d+(?:-L?\d+)?)?(?:\s*,\s*S\d+(?::L\d+(?:-L?\d+)?)?)*\]"
)
_SPACE_RUN_RE = re.compile(r"[ \t]{2,}")


@dataclass(frozen=True)
class DeltaClaim:
    """One extracted cut/addition claim and the threshold consequence it asserts."""

    claimed_delta: Decimal
    delta_scope_periods: tuple[str, ...]
    target_period: str | None
    target_comparator: str | None
    target_threshold: Decimal | None
    baseline_value: Decimal | None
    baseline_source: str
    claims_pulse_erasure: bool
    excerpt: str

    @property
    def checked(self) -> bool:
        """Whether the claim had both a threshold and a baseline, so its arithmetic was actually tested."""
        return self.target_threshold is not None and self.baseline_value is not None

    def to_dict(self) -> dict:
        """Return a JSON-serializable mapping."""
        return {
            "claimed_delta": decimal_str(self.claimed_delta),
            "delta_scope_periods": list(self.delta_scope_periods),
            "target_period": self.target_period,
            "target_comparator": self.target_comparator,
            "target_threshold": decimal_str(self.target_threshold),
            "baseline_value": decimal_str(self.baseline_value),
            "baseline_source": self.baseline_source,
            "claims_pulse_erasure": self.claims_pulse_erasure,
            "checked": self.checked,
            "excerpt": self.excerpt,
        }


def _sentences(text: str) -> list[str]:
    cleaned = _SPACE_RUN_RE.sub(" ", _CITATION_RE.sub("", _SPACE_RUN_RE.sub(" ", text)))
    cleaned = cleaned.replace("*", "").replace("`", "")
    cleaned = re.sub(r"\bU\.S\.", "US", cleaned)
    cleaned = re.sub(r"\b([ap])\.m\.", r"\1m", cleaned)
    blocks: list[str] = []
    current: list[str] = []
    fenced = False

    def flush() -> None:
        if current:
            blocks.append(" ".join(current))
            current.clear()

    for line in cleaned.splitlines():
        stripped = line.strip()
        if stripped.startswith("```") or (not stripped):
            flush()
            if stripped.startswith("```"):
                fenced = not fenced
            continue
        if fenced:
            continue
        if stripped.startswith("#"):
            flush()
            blocks.append(stripped.lstrip("# "))
            continue
        if re.match(r"(?:-\s|\d{1,2}\.\s|\||>)", stripped):
            flush()
            stripped = stripped.lstrip("> ")
        current.append(stripped)
    flush()
    sentences: list[str] = []
    for block in blocks:
        normalized = " ".join(block.split())
        sentences.extend(
            part for part in re.split(r"(?<=[.!?])[\"”’)\]]*\s+(?=[\"“(]?[A-Z])", normalized) if part
        )
    return sentences


def _default_year(text: str, context_keys: Sequence[str]) -> str:
    years = Counter(re.findall(rf"\b{_MONTH}(?:\s+\d{{1,2}},)?\s+(20\d{{2}})\b", " ".join(text.split())))
    if not years:
        years = Counter(match for key in context_keys for match in re.findall(r"20\d{2}", key))
    if not years:
        return "0000"
    return max(years, key=lambda year: (years[year], year))


def _period(month: str, year: str | None, default_year: str) -> str:
    return f"{year or default_year}-{_MONTH_NAMES.index(month) + 1:02d}"


def _context_periods(
    context_baselines: Mapping[str, Decimal | int | str], default_year: str
) -> dict[str, Decimal]:
    result: dict[str, Decimal] = {}
    for key, value in context_baselines.items():
        named = re.fullmatch(rf"({_MONTH})(?:\s+(20\d{{2}}))?", key)
        if named:
            period = _period(named[1], named[2], default_year)
        elif re.fullmatch(r"\d{4}-(?:0[1-9]|1[0-2])", key):
            period = key
        else:
            raise ValueError(f"Unrecognized context baseline period: {key!r}")
        result[period] = to_decimal(value, field=f"context_baselines[{key}]")
    return result


def _is_negated(sentence: str, verb_start: int) -> bool:
    return bool(_NEGATION_RE.search(sentence[max(0, verb_start - _NEGATION_LOOKBACK_CHARS):verb_start]))


def _analyze(
    draft_text: str,
    context_baselines: Mapping[str, Decimal | int | str] | None,
    precision_step: Decimal,
) -> tuple[list[DeltaClaim], list[ArithmeticFinding]]:
    with _decimal_ctx():
        return _analyze_claims(draft_text, context_baselines, precision_step)


def _analyze_claims(
    draft_text: str,
    context_baselines: Mapping[str, Decimal | int | str] | None,
    precision_step: Decimal,
) -> tuple[list[DeltaClaim], list[ArithmeticFinding]]:
    context_raw = dict(context_baselines or {})
    year = _default_year(draft_text, tuple(context_raw))
    context = _context_periods(context_raw, year)
    sentences = _sentences(draft_text)

    revised_to: dict[str, Decimal] = {}
    prose: dict[str, set[Decimal]] = {}
    finalized: set[str] = set()
    pulses: list[tuple[int, tuple[str, str]]] = []
    for index, sentence in enumerate(sentences):
        for match in _REVISED_TO_RE.finditer(sentence):
            revised_to[_period(match["m"], match["y"], year)] = to_decimal(match["v"])
        for pattern in _PROSE_BASELINE_RES:
            for match in pattern.finditer(sentence):
                prose.setdefault(_period(match["m"], match["y"], year), set()).add(to_decimal(match["v"]))
        if not _CONDITIONAL_RE.match(sentence):
            for pattern in _FINALIZED_RES:
                for match in pattern.finditer(sentence):
                    finalized.add(_period(match["m"], match["y"], year))
        for pattern in _PULSE_RES:
            for match in pattern.finditer(sentence):
                pair = (_period(match["a"], match["ya"], year), _period(match["b"], match["yb"], year))
                pulses.append((index, pair))

    claims: list[DeltaClaim] = []
    findings: list[ArithmeticFinding] = []
    closed = tuple(sorted(finalized))
    for index, sentence in enumerate(sentences):
        cuts = list(_CUT_RE.finditer(sentence))
        if not cuts:
            continue
        excerpt = sentence[:_EXCERPT_CHARS]
        stated = {
            _period(match["m"], match["y"], year): to_decimal(match["v"])
            for match in _STATED_BASELINE_RE.finditer(sentence)
        }
        erasure = bool(_ERASURE_RE.search(sentence))
        forward_looking = bool(_FORWARD_LOOKING_RE.search(sentence))
        earlier = [pair for at, pair in pulses if at <= index]
        pulse: tuple[str, ...] = (earlier[-1] if earlier else (pulses[-1][1] if pulses else ())) if erasure else ()

        for position, cut in enumerate(cuts):
            if _is_negated(sentence, cut.start()):
                continue
            end = cuts[position + 1].start() if position + 1 < len(cuts) else len(sentence)
            tail = sentence[cut.end():end]
            number = to_decimal(cut["direct"] or cut["d"])
            # "subtracts -5" or "adds -5" contradicts its own verb. Keep the literal arithmetic and report it.
            contradictory_sign = (cut["direct"] or cut["d"]).startswith(("-", "−"))
            # The copy_* methods never round, unlike abs() and unary minus.
            magnitude = number.copy_abs()
            delta = magnitude.copy_negate() if bool(cut["sub"]) != contradictory_sign else magnitude
            period_match = (_FROM_PERIODS_RE if cut["sub"] else _TO_PERIODS_RE).match(tail)
            consequence = _CONSEQUENCE_RE.search(tail)
            if period_match and consequence and consequence.start() < period_match.start("periods"):
                period_match = None
            scope: tuple[str, ...] = ()
            if period_match:
                scope = tuple(
                    _period(month, found_year or None, year)
                    for month, found_year in re.findall(rf"({_MONTH})(?:\s+(20\d{{2}}))?", period_match["periods"])
                )
            sign_finding = None
            if contradictory_sign:
                sign_finding = ArithmeticFinding(
                    code=SIGNED_DELTA_DIRECTION_MISMATCH,
                    severity="HIGH",
                    message=(
                        f"A {'downward' if cut['sub'] else 'upward'} verb is applied to the negative number "
                        f"{decimal_str(number)}; the two signs contradict the intended direction."
                    ),
                    claimed_delta=delta,
                    excerpt=excerpt,
                )

            if consequence is None:
                if sign_finding is not None:
                    findings.append(sign_finding)
                if scope and (erasure or forward_looking):
                    finding = _scope_finding(
                        delta_scope=scope, prior_pulse=pulse, finalized=closed,
                        prefix="", excerpt=excerpt, delta=delta,
                    )
                    if finding is not None:
                        findings.append(finding)
                continue

            target = _period(consequence["tm"], consequence["ty"], year)
            raw_cmp = " ".join(consequence["cmp"].split())
            comparator = _COMPARATOR_WORDS.get(raw_cmp) or _COMPARATOR_SYMBOLS[raw_cmp]
            threshold = to_decimal(consequence["t"])
            authoritative = context.get(target, revised_to.get(target))
            baseline: Decimal | None = None
            source = "unresolved"
            if target in context:
                baseline, source = context[target], "context"
            elif target in stated:
                baseline, source = stated[target], "stated_in_claim"
            elif target in revised_to:
                baseline, source = revised_to[target], "latest_revision_in_draft"
            elif len(prose.get(target, ())) == 1:
                baseline, source = next(iter(prose[target])), "prose"
            elif prose.get(target):
                source = "ambiguous"
                findings.append(
                    ArithmeticFinding(
                        code=BASELINE_AMBIGUOUS,
                        severity="MEDIUM",
                        message=(
                            f"{target}: the draft states several baselines "
                            f"({', '.join(decimal_str(v) for v in sorted(prose[target]))}); arithmetic not checked."
                        ),
                        claimed_delta=delta,
                        target_threshold=threshold,
                        excerpt=excerpt,
                    )
                )
            if target in stated and authoritative is not None and stated[target] != authoritative:
                findings.append(
                    ArithmeticFinding(
                        code=STATED_BASELINE_MISMATCH,
                        severity="HIGH",
                        message=(
                            f"{target}: the claim states a baseline of {decimal_str(stated[target])}, "
                            f"but the governing value is {decimal_str(authoritative)}."
                        ),
                        baseline_value=authoritative,
                        claimed_delta=delta,
                        target_threshold=threshold,
                        excerpt=excerpt,
                    )
                )
            claims.append(
                DeltaClaim(
                    claimed_delta=delta,
                    delta_scope_periods=scope,
                    target_period=target,
                    target_comparator=comparator,
                    target_threshold=threshold,
                    baseline_value=baseline,
                    baseline_source=source,
                    claims_pulse_erasure=erasure,
                    excerpt=excerpt,
                )
            )
            if sign_finding is not None:
                findings.append(sign_finding)
            if baseline is not None and sign_finding is None:
                findings.extend(
                    check_signed_delta_consistency(
                        baseline_value=baseline,
                        claimed_delta=delta,
                        target_threshold=threshold,
                        target_comparator=comparator,
                        precision_step=precision_step,
                        delta_scope_periods=scope,
                        prior_pulse_scope_periods=pulse,
                        finalized_periods=closed,
                        target_period=target,
                        label=target,
                        excerpt=excerpt,
                    )
                )
                continue
            shared = {
                "delta_scope": scope,
                "prefix": f"{target}: ",
                "excerpt": excerpt,
                "baseline": baseline,
                "delta": delta,
                "threshold": threshold,
            }
            for finding in (
                _target_scope_finding(target_period=target, **shared),
                _scope_finding(prior_pulse=pulse, finalized=closed, **shared),
            ):
                if finding is not None:
                    findings.append(finding)
    return claims, list(dict.fromkeys(findings))


def extract_delta_claims(
    draft_text: str,
    *,
    context_baselines: Mapping[str, Decimal | int | str] | None = None,
    precision_step: Decimal = Decimal("1000"),
) -> list[DeltaClaim]:
    """Return the cut/addition consequence claims that the prose linter recognized in a draft."""
    return _analyze(draft_text, context_baselines, precision_step)[0]


def lint_draft_arithmetic(
    draft_text: str,
    *,
    context_baselines: Mapping[str, Decimal | int | str] | None = None,
    precision_step: Decimal = Decimal("1000"),
) -> list[ArithmeticFinding]:
    """Lint prose falsifier claims for signed-delta, period-scope, and quant-unit consistency.

    Args:
        draft_text: Markdown or plain prose.
        context_baselines: Optional baselines keyed by ``"October"``, ``"October 2026"``, or ``"2026-10"``.
        precision_step: Publication grid for required deltas (BLS payroll changes use 1,000).

    Returns:
        Deduplicated findings in document order.
    """
    findings = _analyze(draft_text, context_baselines, precision_step)[1]
    quant_findings = lint_quant_units(draft_text)
    if not quant_findings:
        return findings
    return list(dict.fromkeys([*findings, *quant_findings]))


# ---------------------------------------------------------------------------
# Quant Unit Sectet: bps/pp/%, table scale headers, accounting negatives,
# power vs energy units, and statistical suppression tokens (Decimal only).
# ---------------------------------------------------------------------------

SUPPRESSION_TOKENS: frozenset[str] = frozenset(
    {
        "",
        "-",
        "--",
        "---",
        "\u2013",  # en-dash
        "\u2014",  # em-dash
        "\u2212",  # minus sign standing alone
        "*",
        "**",
        "..",
        "...",
        "na",
        "n/a",
        "n.a.",
        "(na)",
        "(n/a)",
        "(n.a.)",
        "(d)",
        "(s)",
    }
)

_MAGNITUDE_SUFFIX_FACTORS: dict[str, Decimal] = {
    "k": Decimal("1000"),
    "K": Decimal("1000"),
    "thousand": Decimal("1000"),
    "M": Decimal("1000000"),
    "million": Decimal("1000000"),
    "B": Decimal("1000000000"),
    "billion": Decimal("1000000000"),
    "T": Decimal("1000000000000"),
    "trillion": Decimal("1000000000000"),
}

_POWER_UNIT_FACTORS: dict[str, tuple[str, Decimal]] = {
    "milliwatt": ("mW", Decimal("0.001")),
    "milliwatts": ("mW", Decimal("0.001")),
    "w": ("W", Decimal("1")),
    "watt": ("W", Decimal("1")),
    "watts": ("W", Decimal("1")),
    "kw": ("kW", Decimal("1000")),
    "kilowatt": ("kW", Decimal("1000")),
    "kilowatts": ("kW", Decimal("1000")),
    "mw": ("MW", Decimal("1000000")),
    "megawatt": ("MW", Decimal("1000000")),
    "megawatts": ("MW", Decimal("1000000")),
    "gw": ("GW", Decimal("1000000000")),
    "gigawatt": ("GW", Decimal("1000000000")),
    "gigawatts": ("GW", Decimal("1000000000")),
    "tw": ("TW", Decimal("1000000000000")),
    "terawatt": ("TW", Decimal("1000000000000")),
    "terawatts": ("TW", Decimal("1000000000000")),
}

_ENERGY_UNIT_FACTORS: dict[str, tuple[str, Decimal]] = {
    "milliwatt-hour": ("mWh", Decimal("0.001")),
    "milliwatt-hours": ("mWh", Decimal("0.001")),
    "milliwatt hour": ("mWh", Decimal("0.001")),
    "milliwatt hours": ("mWh", Decimal("0.001")),
    "wh": ("Wh", Decimal("1")),
    "watt-hour": ("Wh", Decimal("1")),
    "watt-hours": ("Wh", Decimal("1")),
    "watt hour": ("Wh", Decimal("1")),
    "watt hours": ("Wh", Decimal("1")),
    "kwh": ("kWh", Decimal("1000")),
    "kilowatt-hour": ("kWh", Decimal("1000")),
    "kilowatt-hours": ("kWh", Decimal("1000")),
    "kilowatt hour": ("kWh", Decimal("1000")),
    "kilowatt hours": ("kWh", Decimal("1000")),
    "mwh": ("MWh", Decimal("1000000")),
    "megawatt-hour": ("MWh", Decimal("1000000")),
    "megawatt-hours": ("MWh", Decimal("1000000")),
    "megawatt hour": ("MWh", Decimal("1000000")),
    "megawatt hours": ("MWh", Decimal("1000000")),
    "gwh": ("GWh", Decimal("1000000000")),
    "gigawatt-hour": ("GWh", Decimal("1000000000")),
    "gigawatt-hours": ("GWh", Decimal("1000000000")),
    "gigawatt hour": ("GWh", Decimal("1000000000")),
    "gigawatt hours": ("GWh", Decimal("1000000000")),
    "twh": ("TWh", Decimal("1000000000000")),
    "terawatt-hour": ("TWh", Decimal("1000000000000")),
    "terawatt-hours": ("TWh", Decimal("1000000000000")),
    "terawatt hour": ("TWh", Decimal("1000000000000")),
    "terawatt hours": ("TWh", Decimal("1000000000000")),
}

_QUANT_DEC_RE = r"(?:\d(?:[\d,_]{0,20}\d)?(?:\.\d{1,40})?|\.\d{1,40})"
_ACCOUNTING_BODY_RE = re.compile(
    r"^(?P<num>" + _QUANT_DEC_RE + r")"
    r"(?:[ \t]{0,4}(?P<suffix>%|(?i:percent|percentage[ \t]+points?|basis[ \t]+points?|bps|pp|"
    r"thousand|million|billion|trillion|"
    r"kWh|MWh|GWh|TWh|mWh|Wh|kW|MW|GW|TW|mW|W|"
    r"kilowatt[- ]hours?|megawatt[- ]hours?|gigawatt[- ]hours?|terawatt[- ]hours?|milliwatt[- ]hours?|watt[- ]hours?|"
    r"kilowatts?|megawatts?|gigawatts?|terawatts?|milliwatts?|watts?)|[kKMBTm]))?$",
    re.ASCII,  # \d must not match non-ASCII digits and (?i) must not match e.g. the Kelvin sign as "k"
)

_PAREN_SPAN_RE = re.compile(r"\([^()\r\n]{1,64}\)")
_TABLE_SCALE_INNER_RE = re.compile(
    r"^(?:(?P<cur1>\$|usd|dollars?) )?(?:in )?(?P<scale1>thousands?|millions?|billions?|trillions?|000s)(?: of (?P<cur2>dollars?))?$"
    r"|^(?P<cur3>\$)(?: in)? ?(?P<scale2>K|M|B|T|000s?)$",
    re.I,
)
_RATE_CLAUSE_SPLIT_RE = re.compile(r";|\b(?:while|whereas|but)\b", re.I)
_RATE_SHARED_SUBJ_AND_RE = re.compile(
    r"^\s*(?:rose|rising|grew|growing|increased|increasing|jumped|jumping|climbed|climbing|"
    r"gained|gaining|added|adding|hiked|hiking|fell|falling|dropped|dropping|declined|declining|"
    r"decreased|decreasing|cut|cutting|slipped|slipping|lost|losing|shed|shedding|up|down|"
    r"was|were|is|are|marked|marking|represented|representing|equaled|equaling|"
    r"(?:a|an)\s+[+\-−]?\d|"
    r"(?:a|an|the)\s+(?:relative\s+)?(?:rise|increase|gain|jump|hike|uptick|expansion|widening|"
    r"drop|decline|decrease|fall|cut|reduction|slip|contraction|narrowing)\s+"
    r"(?:of|by|was|were|is|are|reached|totaled|equaled|stood\s+at)\b|"
    r"by\b|[+\-−]\d)",
    re.I,
)
_POWER_AFTER_BOUNDARY_RE = re.compile(
    r"[,;]|\b(?:and|while|whereas|but|because|since|as|after|before|when|if|although|though)\b",
    re.I,
)


def _split_rate_clauses(sentence: str) -> list[str]:
    """Split a sentence into single-subject clauses for rate-transition pairing."""
    clauses: list[str] = []
    for part in _RATE_CLAUSE_SPLIT_RE.split(sentence):
        sub_parts = re.split(r",?\s*\band\b", part, flags=re.I)
        if len(sub_parts) == 1:
            clauses.append(part)
            continue
        acc = sub_parts[0]
        for nxt in sub_parts[1:]:
            if _RATE_SHARED_SUBJ_AND_RE.match(nxt):
                acc = f"{acc} and {nxt}"
            else:
                clauses.append(acc)
                acc = nxt
        clauses.append(acc)
    return clauses

_PCT_TRANSITION_RE = re.compile(
    r"(?:from\s+)?(?<![A-Za-z0-9.])(?P<n1>[+\-−]?" + _QUANT_DEC_RE + r")\s*(?:%|percent\b)"
    r"\s*(?:->|→|\bto\b)\s*"
    r"(?P<n2>[+\-−]?" + _QUANT_DEC_RE + r")\s*(?:%|percent\b)",
    re.I,
)

_RATE_UNIT_EXPR = r"(?:basis\s+points?|bps|percentage\s+points?|pp|%|percent)"
_RATE_UP_VERBS = r"rose|rising|grew|growing|increased|increasing|jumped|jumping|climbed|climbing|gained|gaining|added|adding|hiked|hiking|up"
_RATE_DOWN_VERBS = r"fell|falling|dropped|dropping|declined|declining|decreased|decreasing|cut|cutting|slipped|slipping|lost|losing|shed|shedding|down"
_RATE_UP_NOUNS = r"rise|increase|gain|jump|hike|uptick|expansion|widening"
_RATE_DOWN_NOUNS = r"drop|decline|decrease|fall|cut|reduction|slip|contraction|narrowing"

_RATE_APPROX_EXPR = r"(?:(?:approximately|approx\.?|about|roughly|nearly|around|almost)\s+)?"

_RATE_VERB_CLAIM_RE = re.compile(
    rf"\b(?P<dir>{_RATE_UP_VERBS}|{_RATE_DOWN_VERBS})\s+"
    rf"(?:by\s+)?(?P<rel>relatively\s+)?"
    rf"{_RATE_APPROX_EXPR}(?P<val>[+\-−]?{_QUANT_DEC_RE})\s*(?P<unit>{_RATE_UNIT_EXPR})(?![A-Za-z0-9])"
    r"(?P<rel_after>\s+relative(?:ly)?)?",
    re.I,
)
_RATE_NOUN_CLAIM_RE = re.compile(
    rf"(?:\ba\b|\ban\b|\bby\b|\bof\b|[,;(—-])\s*"
    rf"{_RATE_APPROX_EXPR}(?P<val>[+\-−]?{_QUANT_DEC_RE})\s*(?P<unit>{_RATE_UNIT_EXPR})(?![A-Za-z0-9])\s+"
    rf"(?:(?P<rel>relative)\s+)?"
    rf"(?P<dir>{_RATE_UP_NOUNS}|{_RATE_DOWN_NOUNS})\b",
    re.I,
)
_RATE_NOUN_OF_CLAIM_RE = re.compile(
    rf"(?:\ba\b|\ban\b|\bby\b|[,;(—-])\s*"
    rf"(?:(?P<rel>relative)\s+)?"
    rf"(?P<dir>{_RATE_UP_NOUNS}|{_RATE_DOWN_NOUNS})\s+"
    rf"(?:of|by)\s+"
    rf"{_RATE_APPROX_EXPR}(?P<val>[+\-−]?{_QUANT_DEC_RE})\s*(?P<unit>{_RATE_UNIT_EXPR})(?![A-Za-z0-9])"
    r"(?P<rel_after>\s+relative(?:ly)?)?",
    re.I,
)
_RATE_NOUN_COPULA_CLAIM_RE = re.compile(
    rf"(?:\ba\b|\ban\b|\bthe\b|[,;(—-])\s*"
    rf"(?:(?P<rel>relative)\s+)?"
    rf"(?P<dir>{_RATE_UP_NOUNS}|{_RATE_DOWN_NOUNS})\s+"
    rf"(?:was|were|is|are|reached|totaled|equaled|stood\s+at)\s+"
    rf"{_RATE_APPROX_EXPR}(?P<val>[+\-−]?{_QUANT_DEC_RE})\s*(?P<unit>{_RATE_UNIT_EXPR})(?![A-Za-z0-9])"
    r"(?P<rel_after>\s+relative(?:ly)?)?",
    re.I,
)
_RATE_SIGNED_APPOSITIVE_RE = re.compile(
    rf"(?:(?:\bor\b|\bequal\s+to\b|\bi\.e\.?\b|[,;(—=]))\s*"
    rf"{_RATE_APPROX_EXPR}(?P<val>[+\-−]{_QUANT_DEC_RE})\s*(?P<unit>{_RATE_UNIT_EXPR})(?![A-Za-z0-9])"
    r"(?P<rel_after>\s+relative(?:ly)?)?",
    re.I,
)

_POWER_ENERGY_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9.])(?P<val>" + _QUANT_DEC_RE + r")\s*"
    r"(?P<unit>(?:kWh|MWh|GWh|TWh|mWh|Wh|kW|MW|GW|TW|mW|W|"
    r"(?i:kilowatt[-\s]+hours?|megawatt[-\s]+hours?|gigawatt[-\s]+hours?|terawatt[-\s]+hours?|milliwatt[-\s]+hours?|watt[-\s]+hours?|"
    r"kilowatts?|megawatts?|gigawatts?|terawatts?|milliwatts?|watts?)))\b"
)
_DUAL_POWER_ENERGY_RE = re.compile(
    r"\b(?:kW|MW|GW|TW|mW|W)\s*/\s*\d+(?:[.,]\d+)?\s*(?:kWh|MWh|GWh|TWh|mWh|Wh)\b"
    r"|\b(?:kWh|MWh|GWh|TWh|mWh|Wh)\s*/\s*\d+(?:[.,]\d+)?\s*(?:kW|MW|GW|TW|mW|W)\b"
)
_DURATION_UNIT_EXPR = r"(?:seconds?|secs?|minutes?|mins?|hours?|hrs?|days?)"
_DURATION_QUALIFIER_RE = re.compile(
    rf"\b(?:for\s+\d+(?:\.\d+)?\s+{_DURATION_UNIT_EXPR}|\d+(?:\.\d+)?[-\s]+{_DURATION_UNIT_EXPR}\b|"
    r"per\s+(?:second|sec|minute|min|hour|hr|day)\b|average\s+load\b)",
    re.I,
)
_ENERGY_CONTEXT_BEFORE_RE = re.compile(
    r"\b(?:generated|produced|delivered|consumed|used|stored|dispatched|supplied|"
    r"annual\s+(?:generation|output|consumption|electricity|energy)|"
    r"monthly\s+(?:generation|output|consumption|electricity|energy)|"
    r"daily\s+(?:generation|output|consumption|electricity|energy)|"
    r"total\s+(?:generation|output|consumption|electricity|energy)|"
    r"energy\s+(?:output|consumption|storage|delivered|generated|stored)|"
    r"electricity\s+(?:generated|consumed|delivered|output|used)|"
    r"battery\s+storage(?:\s+capacity)?|storage\s+capacity)\s+(?:of\s+|at\s+|was\s+|is\s+|reached\s+|totaled\s+|about\s+|approximately\s+)?$",
    re.I,
)
_POWER_CONTEXT_BEFORE_RE = re.compile(
    r"\b(?:nameplate\s+capacity|installed\s+capacity|generating\s+capacity|"
    r"peak\s+(?:capacity|demand|load|output|power)|"
    r"power\s+(?:rating|capacity|draw|demand|output)|"
    r"rated\s+(?:at|capacity\s+of)|"
    r"instantaneous\s+(?:power|draw|load|output))\s+(?:of\s+|at\s+|was\s+|is\s+|reached\s+|about\s+)?$",
    re.I,
)


@dataclass(frozen=True)
class RateDeltaBreakdown:
    """Exact ``Decimal`` comparison between two percentage rates."""

    before_pct: Decimal
    after_pct: Decimal
    delta_pp: Decimal
    delta_bps: Decimal
    relative_pct: Decimal | None

    def to_dict(self) -> dict[str, str | None]:
        return {
            "before_pct": decimal_str(self.before_pct),
            "after_pct": decimal_str(self.after_pct),
            "delta_pp": decimal_str(self.delta_pp),
            "delta_bps": decimal_str(self.delta_bps),
            "relative_pct": decimal_str(self.relative_pct),
        }


@dataclass(frozen=True)
class TableScaleHeader:
    """Detected tabular unit/scale multiplier header such as ``(in thousands)`` or ``($ in millions)``."""

    raw: str
    multiplier: Decimal
    currency: str | None
    line_no: int


@dataclass(frozen=True)
class QuantCell:
    """Parsed financial/statistical table cell; suppressed tokens stay ``UNVERIFIABLE`` with ``value=None``."""

    raw: str
    status: str  # "NUMERIC" or "UNVERIFIABLE"
    value: Decimal | None
    unit: str = ""
    suppression_token: str | None = None


def is_suppressed_value(value: object) -> bool:
    """Return True iff ``value`` is a statistical suppression or missing-value token (never coerced to 0)."""
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    cleaned = " ".join(value.strip().split()).casefold()
    return cleaned in SUPPRESSION_TOKENS


def normalize_power_energy_unit(unit: str) -> tuple[str, str, Decimal] | None:
    """Return ``(dimension, canonical_unit, base_factor)`` for power (``W``) or energy (``Wh``) units."""
    stripped = " ".join(unit.strip().split())
    if stripped == "mW":
        return ("power", "mW", Decimal("0.001"))
    if stripped == "mWh":
        return ("energy", "mWh", Decimal("0.001"))
    key = stripped.casefold()
    if key in _ENERGY_UNIT_FACTORS:
        canon, factor = _ENERGY_UNIT_FACTORS[key]
        return ("energy", canon, factor)
    if key in _POWER_UNIT_FACTORS:
        canon, factor = _POWER_UNIT_FACTORS[key]
        return ("power", canon, factor)
    return None


def parse_accounting_decimal(
    value: object,
    *,
    field: str = "value",
    allow_parenthetical: bool = True,
) -> tuple[Decimal, str]:
    """Parse exact ``Decimal`` supporting accounting negatives ``(1,250.00)`` / ``($42.5M)`` and ``k/M/B/T`` suffixes.

    Suppressed/missing tokens raise ``ValueError`` and are never coerced to ``Decimal("0")``.
    """
    if isinstance(value, (bool, float)):
        raise ValueError(f"{field}: floats and booleans are not accepted; pass Decimal, int, or str")
    if isinstance(value, Decimal):
        if not value.is_finite() or abs(value.adjusted()) > 40:
            raise ValueError(f"{field}: must be a finite number of reasonable magnitude")
        return value, "count"
    if isinstance(value, int):
        if value and abs(value) >= 10**41:
            raise ValueError(f"{field}: must be a finite number of reasonable magnitude")
        return Decimal(value), "count"
    if not isinstance(value, str):
        raise ValueError(f"{field}: unsupported numeric type {type(value).__name__}")
    raw = value.strip()
    if is_suppressed_value(raw):
        raise ValueError(f"{field}: suppressed or missing token {value!r} is UNVERIFIABLE and cannot be coerced to 0")
    if len(raw) > 80:
        raise ValueError(f"{field}: numeric string too long: {value!r}")

    # Single-pass linear prefix/parenthesis peel (zero regex backtracking).
    work = raw
    has_parens = False
    currency = ""
    sign_str = ""
    if work.startswith("$"):
        currency = "$"
        work = work[1:].lstrip()
    if work.startswith("(") or work.endswith(")"):
        if not (work.startswith("(") and work.endswith(")")):
            raise ValueError(f"{field}: unbalanced parentheses in {value!r}")
        if not allow_parenthetical:
            raise ValueError(f"{field}: parenthetical negative not allowed: {value!r}")
        has_parens = True
        work = work[1:-1].strip()
        if "(" in work or ")" in work:
            raise ValueError(f"{field}: nested parentheses in {value!r}")
    if work.startswith(("+", "-", "−")):
        sign_str = work[0].replace("−", "-")
        work = work[1:].lstrip()
    if work.startswith("$"):
        if currency:
            raise ValueError(f"{field}: duplicate currency symbol in {value!r}")
        currency = "$"
        work = work[1:].lstrip()
    if work.startswith(("+", "-", "−")):
        if sign_str:
            raise ValueError(f"{field}: duplicate sign in {value!r}")
        sign_str = work[0].replace("−", "-")
        work = work[1:].lstrip()

    match = _ACCOUNTING_BODY_RE.fullmatch(" ".join(work.split()))
    if match is None:
        raise ValueError(f"{field}: not a valid accounting/quant numeric value: {value!r}")

    suffix_raw = (match.group("suffix") or "").strip()
    suffix_low = " ".join(suffix_raw.split()).casefold()

    with _decimal_ctx():
        if re.search(r"[,_]{2}", match.group("num")):
            raise ValueError(f"{field}: malformed digit grouping in {value!r}")
        num_clean = match.group("num").replace(",", "").replace("_", "")
        try:
            base = Decimal(num_clean)
        except InvalidOperation:
            raise ValueError(f"{field}: invalid decimal literal: {value!r}") from None
        scale = Decimal("1")
        unit = "$" if currency == "$" else "count"
        if suffix_low in ("%", "percent"):
            unit = "%"
        elif suffix_low in ("bps", "basis point", "basis points"):
            unit = "bps"
        elif suffix_low in ("pp", "percentage point", "percentage points"):
            unit = "pp"
        elif suffix_raw in _MAGNITUDE_SUFFIX_FACTORS:
            scale = _MAGNITUDE_SUFFIX_FACTORS[suffix_raw]
        elif suffix_low in _MAGNITUDE_SUFFIX_FACTORS:
            scale = _MAGNITUDE_SUFFIX_FACTORS[suffix_low]
        elif suffix_raw == "m":
            if currency == "$":
                scale = Decimal("1000000")
            else:
                unit = "m"
        elif suffix_low:
            pe = normalize_power_energy_unit(suffix_raw)
            if pe is not None:
                unit = pe[1]
            else:
                raise ValueError(f"{field}: unsupported unit suffix {suffix_raw!r}")
        result = base * scale
        if not result.is_finite() or abs(result.adjusted()) > 40:
            raise ValueError(f"{field}: must be a finite number of reasonable magnitude")
        if sign_str == "-":
            result = -result.copy_abs()
        elif sign_str == "+":
            result = result.copy_abs()
        elif has_parens:
            # Accounting parenthetical negative: (1,250.00) -> -1250.00; ($42.5M) -> -42500000.
            result = -result.copy_abs()
    return result, unit


def parse_quant_cell(value: object) -> QuantCell:
    """Parse a table cell into a ``QuantCell``; suppression/missing tokens map to ``UNVERIFIABLE`` (never 0)."""
    if is_suppressed_value(value):
        raw_str = "" if value is None else str(value)
        return QuantCell(
            raw=raw_str,
            status=QUANT_UNVERIFIABLE,
            value=None,
            unit="",
            suppression_token=raw_str.strip(),
        )
    dec, unit = parse_accounting_decimal(value, field="cell")
    return QuantCell(raw=str(value), status="NUMERIC", value=dec, unit=unit)


def _cell_has_explicit_magnitude_suffix(raw: str, unit: str) -> bool:
    clean = raw.strip().rstrip(")").strip()
    return bool(
        re.search(
            r"(?:(?i:(?<![A-Za-z])(?:thousand|million|billion|trillion))|(?<=[\d\s])[kKMBT])$",
            clean,
        )
        or (unit == "$" and re.search(r"(?<=[\d\s])m$", clean))
    )


def classify_cell_claim_against_receipt(
    claimed_value: Decimal | int | str,
    receipt_cell: object,
    *,
    scale_multiplier: Decimal = Decimal("1"),
) -> str:
    """Classify a numeric claim against a receipt table cell; suppressed cells are ALWAYS ``UNVERIFIABLE``."""
    cell = parse_quant_cell(receipt_cell)
    if cell.status != "NUMERIC" or cell.value is None:
        return QUANT_UNVERIFIABLE
    claimed, claimed_unit = parse_accounting_decimal(claimed_value, field="claimed_value")
    pa = normalize_power_energy_unit(claimed_unit)
    pb = normalize_power_energy_unit(cell.unit)
    if pa is not None or pb is not None:
        if pa is None or pb is None or pa[0] != pb[0]:
            return "UNIT_MISMATCH"
        with _exact_decimal_context(claimed, pa[2], cell.value, pb[2]):
            claimed_cmp = claimed * pa[2]
            actual_cmp = cell.value * pb[2]
    else:
        if claimed_unit != cell.unit:
            return "UNIT_MISMATCH"
        eff_mult = (
            scale_multiplier
            if (
                scale_multiplier != 1
                and cell.unit in ("count", "$")
                and not _cell_has_explicit_magnitude_suffix(cell.raw, cell.unit)
            )
            else Decimal("1")
        )
        with _exact_decimal_context(claimed, cell.value, eff_mult):
            claimed_cmp = claimed
            actual_cmp = cell.value * eff_mult
    if claimed_cmp == actual_cmp:
        return "HELD"
    if claimed_cmp != 0 and actual_cmp != 0 and (claimed_cmp > 0) != (actual_cmp > 0):
        return "SIGN_FLIP"
    return "MAGNITUDE_DRIFT"


def detect_table_scale_headers(text: str) -> list[TableScaleHeader]:
    """Detect scale headers such as ``(in thousands)``, ``($ in millions)``, ``(in billions)`` in ``text``."""
    headers: list[TableScaleHeader] = []
    scale_map = {
        "thousand": Decimal("1000"),
        "thousands": Decimal("1000"),
        "000": Decimal("1000"),
        "000s": Decimal("1000"),
        "k": Decimal("1000"),
        "million": Decimal("1000000"),
        "millions": Decimal("1000000"),
        "m": Decimal("1000000"),
        "billion": Decimal("1000000000"),
        "billions": Decimal("1000000000"),
        "b": Decimal("1000000000"),
        "trillion": Decimal("1000000000000"),
        "trillions": Decimal("1000000000000"),
        "t": Decimal("1000000000000"),
    }
    for line_no, line in enumerate(text.splitlines(), start=1):
        for span_match in _PAREN_SPAN_RE.finditer(line):
            inner = " ".join(span_match.group(0)[1:-1].split())
            match = _TABLE_SCALE_INNER_RE.fullmatch(inner)
            if match is None:
                continue
            scale_key = (match.group("scale1") or match.group("scale2") or "").strip().casefold()
            mult = scale_map.get(scale_key)
            if mult is None:
                continue
            has_currency = bool(match.group("cur1") or match.group("cur2") or match.group("cur3"))
            headers.append(
                TableScaleHeader(
                    raw=span_match.group(0),
                    multiplier=mult,
                    currency="$" if has_currency else None,
                    line_no=line_no,
                )
            )
    return headers


def reconcile_table_value(
    prose_value: Decimal | int | str,
    table_cell: object,
    *,
    scale_header_text: str = "",
) -> tuple[bool, Decimal | None, str]:
    """Reconcile a prose figure against a tabular cell using exact ``Decimal`` scale-header multiplication.

    Returns ``(matched, scaled_table_value, status)`` where suppressed cells always return
    ``(False, None, "UNVERIFIABLE")``.
    """
    cell = parse_quant_cell(table_cell)
    if cell.status != "NUMERIC" or cell.value is None:
        return False, None, QUANT_UNVERIFIABLE
    prose_dec, prose_unit = parse_accounting_decimal(prose_value, field="prose_value")
    headers = detect_table_scale_headers(scale_header_text) if scale_header_text else []
    cell_has_explicit_suffix = _cell_has_explicit_magnitude_suffix(cell.raw, cell.unit)
    eff_cell_unit = "$" if (headers and headers[-1].currency == "$" and cell.unit == "count") else cell.unit

    if headers and not cell_has_explicit_suffix and cell.unit in ("count", "$"):
        governing = headers[-1]
        unit_ok = prose_unit in ("count", "$") and ((prose_unit == "$") == (eff_cell_unit == "$"))
        if not unit_ok:
            return False, cell.value, "UNIT_MISMATCH"
        with _exact_decimal_context(prose_dec, cell.value, governing.multiplier):
            scaled_default = cell.value * governing.multiplier
        if scaled_default == prose_dec:
            return True, scaled_default, "HELD"
    else:
        pa = normalize_power_energy_unit(prose_unit)
        pb = normalize_power_energy_unit(eff_cell_unit)
        if pa is not None or pb is not None:
            if pa is None or pb is None or pa[0] != pb[0]:
                return False, cell.value, "UNIT_MISMATCH"
            with _exact_decimal_context(prose_dec, pa[2], cell.value, pb[2]):
                prose_base = prose_dec * pa[2]
                cell_base = cell.value * pb[2]
            if prose_base == cell_base:
                return True, cell.value, "HELD"
            if prose_base != 0 and cell_base != 0 and (prose_base > 0) != (cell_base > 0):
                return False, cell.value, "SIGN_FLIP"
            return False, cell.value, "MAGNITUDE_DRIFT"
        if prose_unit != eff_cell_unit:
            return False, cell.value, "UNIT_MISMATCH"
        if cell.value == prose_dec:
            return True, cell.value, "HELD"
        scaled_default = cell.value

    if prose_dec != 0 and scaled_default != 0 and (prose_dec > 0) != (scaled_default > 0):
        return False, scaled_default, "SIGN_FLIP"
    return False, scaled_default, "MAGNITUDE_DRIFT"


def compute_rate_delta_breakdown(
    before_pct: Decimal | int | str,
    after_pct: Decimal | int | str,
) -> RateDeltaBreakdown:
    """Compute exact ``Decimal`` percentage-point, basis-point, and relative-% change between two ``%`` rates."""
    before = to_decimal(before_pct, field="before_pct")
    after = to_decimal(after_pct, field="after_pct")
    with _exact_decimal_context(before, after, Decimal("100")):
        delta_pp = after - before
        delta_bps = delta_pp * Decimal("100")
    if before == 0:
        rel_pct: Decimal | None = None
    else:
        with _decimal_ctx():
            rel_pct = (delta_pp / before) * Decimal("100")
    return RateDeltaBreakdown(
        before_pct=before,
        after_pct=after,
        delta_pp=delta_pp,
        delta_bps=delta_bps,
        relative_pct=rel_pct,
    )


def _normalize_rate_unit(unit: str) -> str:
    low = " ".join(unit.strip().split()).casefold()
    if low in ("bps", "basis point", "basis points"):
        return "bps"
    if low in ("pp", "percentage point", "percentage points"):
        return "pp"
    if low in ("%", "percent"):
        return "%"
    raise ValueError(f"Unknown rate delta unit: {unit!r}")


def check_rate_delta_units(
    *,
    before_pct: Decimal | int | str,
    after_pct: Decimal | int | str,
    claimed_change: Decimal | int | str,
    claimed_unit: str,
    explicit_relative: bool = False,
    tolerance_pp: Decimal = Decimal("0.01"),
    tolerance_bps: Decimal = Decimal("0.5"),
    tolerance_rel_pct: Decimal = Decimal("0.5"),
    excerpt: str = "",
) -> list[ArithmeticFinding]:
    """Verify a claimed ``bps`` / ``pp`` / relative ``%`` change against a ``before_pct -> after_pct`` transition."""
    breakdown = compute_rate_delta_breakdown(before_pct, after_pct)
    claimed = to_decimal(claimed_change, field="claimed_change")
    unit = _normalize_rate_unit(claimed_unit)
    rel_str = f"{breakdown.relative_pct:+.2f}%" if breakdown.relative_pct is not None else "undefined (0% baseline)"
    truth_summary = (
        f"{decimal_str(breakdown.before_pct)}% -> {decimal_str(breakdown.after_pct)}% is "
        f"{breakdown.delta_bps:+} bps ({breakdown.delta_pp:+} pp, {rel_str} relative)"
    )

    expected_dir_ref = breakdown.relative_pct if unit == "%" else breakdown.delta_pp
    if (
        expected_dir_ref is not None
        and expected_dir_ref != 0
        and claimed != 0
        and (claimed > 0) != (expected_dir_ref > 0)
    ):
        return [
            ArithmeticFinding(
                code=BPS_PP_RELATIVE_PCT_CONFLATION,
                severity="HIGH",
                message=(
                    f"Rate-change direction mismatch: claimed {decimal_str(claimed)} {unit}, "
                    f"but {truth_summary}."
                ),
                baseline_value=breakdown.before_pct,
                claimed_delta=claimed,
                post_delta_value=breakdown.after_pct,
                required_delta=breakdown.delta_bps if unit == "bps" else (breakdown.delta_pp if unit == "pp" else breakdown.relative_pct),
                excerpt=excerpt,
            )
        ]

    tol_bps = to_decimal(tolerance_bps, field="tolerance_bps")
    tol_pp = to_decimal(tolerance_pp, field="tolerance_pp")
    tol_rel = to_decimal(tolerance_rel_pct, field="tolerance_rel_pct")

    if unit == "bps":
        with _exact_decimal_context(claimed, breakdown.delta_bps, tol_bps):
            diff_bps = abs(claimed - breakdown.delta_bps)
        if diff_bps > tol_bps:
            return [
                ArithmeticFinding(
                    code=BPS_PP_RELATIVE_PCT_CONFLATION,
                    severity="HIGH",
                    message=f"Basis-point mismatch: claimed {decimal_str(claimed)} bps, but {truth_summary}.",
                    baseline_value=breakdown.before_pct,
                    claimed_delta=claimed,
                    post_delta_value=breakdown.after_pct,
                    required_delta=breakdown.delta_bps,
                    shortfall=diff_bps,
                    excerpt=excerpt,
                )
            ]
        return []

    if unit == "pp":
        with _exact_decimal_context(claimed, breakdown.delta_pp, tol_pp):
            diff_pp = abs(claimed - breakdown.delta_pp)
        if diff_pp > tol_pp:
            return [
                ArithmeticFinding(
                    code=BPS_PP_RELATIVE_PCT_CONFLATION,
                    severity="HIGH",
                    message=f"Percentage-point mismatch: claimed {decimal_str(claimed)} pp, but {truth_summary}.",
                    baseline_value=breakdown.before_pct,
                    claimed_delta=claimed,
                    post_delta_value=breakdown.after_pct,
                    required_delta=breakdown.delta_pp,
                    shortfall=diff_pp,
                    excerpt=excerpt,
                )
            ]
        return []

    # unit == "%": detect conflation of bps or pp with relative % using exact Fraction/Decimal boundaries.
    rel = breakdown.relative_pct
    rel_frac = (
        (Fraction(breakdown.delta_pp) * 100) / Fraction(breakdown.before_pct)
        if breakdown.before_pct != 0
        else None
    )
    claimed_frac = Fraction(claimed)
    with _exact_decimal_context(claimed, breakdown.delta_bps, breakdown.delta_pp, tol_bps):
        diff_vs_bps = abs(claimed - breakdown.delta_bps)
        diff_vs_pp = abs(claimed - breakdown.delta_pp)

    if (
        breakdown.delta_bps != 0
        and diff_vs_bps <= tol_bps
        and (rel_frac is None or abs(Fraction(breakdown.delta_bps) - rel_frac) > Fraction(tol_rel))
        and not (
            rel_frac is not None
            and abs(claimed_frac - rel_frac) <= Fraction(tol_rel)
            and abs(claimed_frac - rel_frac) <= Fraction(diff_vs_bps)
        )
    ):
        with _decimal_ctx():
            shortfall_rel = abs(rel - claimed) if rel is not None else None
        return [
            ArithmeticFinding(
                code=BPS_PP_RELATIVE_PCT_CONFLATION,
                severity="HIGH",
                message=(
                    f"Conflated basis points with relative percent: claimed {decimal_str(claimed)}%, "
                    f"but {truth_summary}."
                ),
                baseline_value=breakdown.before_pct,
                claimed_delta=claimed,
                post_delta_value=breakdown.after_pct,
                required_delta=rel,
                shortfall=shortfall_rel,
                excerpt=excerpt,
            )
        ]

    if (
        breakdown.delta_pp != 0
        and diff_vs_pp <= Decimal("0.02")
        and not explicit_relative
        and (
            rel_frac is None
            or (claimed_frac != rel_frac and Fraction(diff_vs_pp) <= abs(claimed_frac - rel_frac))
        )
        and (
            rel_frac is None
            or abs(Fraction(breakdown.delta_pp) - rel_frac) > Fraction(Decimal("0.05"))
            or abs(breakdown.before_pct) >= Decimal("90")
        )
    ):
        with _decimal_ctx():
            shortfall_rel = abs(rel - claimed) if rel is not None else None
        return [
            ArithmeticFinding(
                code=BPS_PP_RELATIVE_PCT_CONFLATION,
                severity="HIGH",
                message=(
                    f"Conflated percentage points with relative percent: claimed {decimal_str(claimed)}%, "
                    f"but {truth_summary}."
                ),
                baseline_value=breakdown.before_pct,
                claimed_delta=claimed,
                post_delta_value=breakdown.after_pct,
                required_delta=breakdown.delta_pp,
                shortfall=shortfall_rel,
                excerpt=excerpt,
            )
        ]

    if rel_frac is None:
        return [
            ArithmeticFinding(
                code=BPS_PP_RELATIVE_PCT_CONFLATION,
                severity="HIGH",
                message=(
                    f"Relative percentage change from a 0% baseline is undefined: claimed "
                    f"{decimal_str(claimed)}%, but {truth_summary}. State percentage points (pp) or bps instead."
                ),
                baseline_value=breakdown.before_pct,
                claimed_delta=claimed,
                post_delta_value=breakdown.after_pct,
                required_delta=breakdown.delta_pp,
                excerpt=excerpt,
            )
        ]

    if abs(claimed_frac - rel_frac) > Fraction(tol_rel):
        with _decimal_ctx():
            shortfall_rel = abs(rel - claimed) if rel is not None else None
        return [
            ArithmeticFinding(
                code=BPS_PP_RELATIVE_PCT_CONFLATION,
                severity="HIGH",
                message=(
                    f"Relative percentage mismatch: claimed {decimal_str(claimed)}%, "
                    f"but {truth_summary}."
                ),
                baseline_value=breakdown.before_pct,
                claimed_delta=claimed,
                post_delta_value=breakdown.after_pct,
                required_delta=rel,
                shortfall=shortfall_rel,
                excerpt=excerpt,
            )
        ]
    return []


def lint_rate_delta_units(draft_text: str) -> list[ArithmeticFinding]:
    """Scan prose for ``% -> %`` transitions paired with conflated ``bps``/``pp``/relative ``%`` claims."""
    findings: list[ArithmeticFinding] = []
    up_words = frozenset(
        {"rose", "rising", "grew", "growing", "increased", "increasing", "jumped", "jumping",
         "climbed", "climbing", "gained", "gaining", "added", "adding", "hiked", "hiking", "up",
         "rise", "increase", "gain", "jump", "hike", "uptick", "expansion", "widening"}
    )
    down_words = frozenset(
        {"fell", "falling", "dropped", "dropping", "declined", "declining", "decreased", "decreasing",
         "cut", "cutting", "slipped", "slipping", "lost", "losing", "shed", "shedding", "down",
         "drop", "decline", "decrease", "fall", "reduction", "slip", "contraction", "narrowing"}
    )
    for sentence in _sentences(draft_text):
        excerpt = sentence[:_EXCERPT_CHARS]
        for clause in _split_rate_clauses(sentence):
            transitions: list[tuple[Decimal, Decimal, tuple[int, int]]] = []
            for match in _PCT_TRANSITION_RE.finditer(clause):
                try:
                    n1 = to_decimal(match.group("n1"))
                    n2 = to_decimal(match.group("n2"))
                except ValueError:
                    continue
                transitions.append((n1, n2, match.span()))
            if not transitions:
                continue

            seen_spans: set[tuple[int, int]] = set()
            candidates: list[tuple[tuple[int, int], Decimal, str, bool]] = []
            for pat, mode in (
                (_RATE_VERB_CLAIM_RE, "verb"),
                (_RATE_NOUN_CLAIM_RE, "noun"),
                (_RATE_NOUN_OF_CLAIM_RE, "noun"),
                (_RATE_NOUN_COPULA_CLAIM_RE, "noun"),
                (_RATE_SIGNED_APPOSITIVE_RE, "appositive"),
            ):
                for match in pat.finditer(clause):
                    val_span = match.span("val")
                    if any(s[0] <= val_span[0] < s[1] or val_span[0] <= s[0] < val_span[1] for s in seen_spans):
                        continue
                    if any(tr[2][0] <= val_span[0] < tr[2][1] for tr in transitions):
                        continue
                    raw_val = match.group("val")
                    try:
                        val = to_decimal(raw_val)
                    except ValueError:
                        continue
                    if mode in ("verb", "noun"):
                        word = match.group("dir").casefold()
                        if word in down_words and not raw_val.startswith(("+", "-", "−")):
                            val = -val.copy_abs()
                        elif word in up_words and not raw_val.startswith(("+", "-", "−")):
                            val = val.copy_abs()
                    explicit_rel = bool(
                        (match.groupdict().get("rel") or "")
                        or (match.groupdict().get("rel_after") or "")
                    )
                    seen_spans.add(val_span)
                    candidates.append((val_span, val, match.group("unit"), explicit_rel))

            for val_span, claimed_val, raw_unit, explicit_rel in candidates:
                nearest = min(
                    transitions,
                    key=lambda tr: min(abs(tr[2][0] - val_span[0]), abs(tr[2][1] - val_span[1])),
                )
                findings.extend(
                    check_rate_delta_units(
                        before_pct=nearest[0],
                        after_pct=nearest[1],
                        claimed_change=claimed_val,
                        claimed_unit=raw_unit,
                        explicit_relative=explicit_rel,
                        excerpt=excerpt,
                    )
                )
    return list(dict.fromkeys(findings))


def check_power_energy_unit_consistency(
    *,
    draft_value: Decimal | int | str,
    draft_unit: str,
    source_value: Decimal | int | str,
    source_unit: str,
    excerpt: str = "",
) -> list[ArithmeticFinding]:
    """Compare a draft power/energy figure against a receipt figure, flagging ``MW`` vs ``MWh`` mismatches."""
    d_norm = normalize_power_energy_unit(draft_unit)
    s_norm = normalize_power_energy_unit(source_unit)
    if d_norm is None or s_norm is None:
        raise ValueError(f"Unsupported power/energy unit pair: {draft_unit!r} vs {source_unit!r}")
    d_val = to_decimal(draft_value, field="draft_value")
    s_val = to_decimal(source_value, field="source_value")
    d_dim, d_canon, d_factor = d_norm
    s_dim, s_canon, s_factor = s_norm
    if d_dim != s_dim:
        return [
            ArithmeticFinding(
                code=POWER_ENERGY_UNIT_MISMATCH,
                severity="HIGH",
                message=(
                    f"Power-vs-energy unit mismatch: draft uses {decimal_str(d_val)} {d_canon} ({d_dim}) "
                    f"against source {decimal_str(s_val)} {s_canon} ({s_dim}). "
                    "Power (kW/MW/GW) is instantaneous rate; energy (kWh/MWh/GWh) is power integrated over time."
                ),
                baseline_value=s_val,
                claimed_delta=d_val,
                excerpt=excerpt,
            )
        ]
    with _exact_decimal_context(d_val, d_factor, s_val, s_factor):
        d_base = d_val * d_factor
        s_base = s_val * s_factor
    if d_base != s_base:
        return [
            ArithmeticFinding(
                code=POWER_ENERGY_UNIT_MISMATCH,
                severity="HIGH",
                message=(
                    f"Same-dimension {d_dim} magnitude mismatch: draft states {decimal_str(d_val)} {d_canon} "
                    f"vs source {decimal_str(s_val)} {s_canon}."
                ),
                baseline_value=s_base,
                claimed_delta=d_base,
                shortfall=abs(s_base - d_base),
                excerpt=excerpt,
            )
        ]
    return []


def lint_power_energy_units(draft_text: str) -> list[ArithmeticFinding]:
    """Detect in-prose power vs energy unit confusion (e.g. 'generated 500 MW' or 'peak capacity of 500 MWh')."""
    findings: list[ArithmeticFinding] = []
    for sentence in _sentences(draft_text):
        dual_spans = [m.span() for m in _DUAL_POWER_ENERGY_RE.finditer(sentence)]
        excerpt = sentence[:_EXCERPT_CHARS]
        for match in _POWER_ENERGY_TOKEN_RE.finditer(sentence):
            # Only exempt a token directly participating in a dual spec like "100 MW / 400 MWh",
            # never suppressing a separate power/energy defect elsewhere in the same sentence.
            if any(
                max(0, ds[0] - 12) <= match.start() and match.end() <= min(len(sentence), ds[1] + 4)
                for ds in dual_spans
            ):
                continue
            unit_info = normalize_power_energy_unit(match.group("unit"))
            if unit_info is None:
                continue
            dim, canon, _ = unit_info
            before = sentence[max(0, match.start() - 65) : match.start()]
            after_raw = sentence[match.end() : min(len(sentence), match.end() + 40)]
            boundary = _POWER_AFTER_BOUNDARY_RE.search(after_raw)
            after = after_raw[: boundary.start()] if boundary is not None else after_raw
            if dim == "power" and _ENERGY_CONTEXT_BEFORE_RE.search(before) and not _DURATION_QUALIFIER_RE.search(after):
                findings.append(
                    ArithmeticFinding(
                        code=POWER_ENERGY_UNIT_MISMATCH,
                        severity="HIGH",
                        message=(
                            f"Power-vs-energy unit mismatch: '{match.group(0)}' uses power unit {canon} "
                            "in an energy/generation/storage context (expected kWh/MWh/GWh)."
                        ),
                        excerpt=excerpt,
                    )
                )
            elif dim == "energy" and _POWER_CONTEXT_BEFORE_RE.search(before):
                findings.append(
                    ArithmeticFinding(
                        code=POWER_ENERGY_UNIT_MISMATCH,
                        severity="HIGH",
                        message=(
                            f"Power-vs-energy unit mismatch: '{match.group(0)}' uses energy unit {canon} "
                            "in an instantaneous power/capacity context (expected kW/MW/GW)."
                        ),
                        excerpt=excerpt,
                    )
                )
    return list(dict.fromkeys(findings))


# ---------------------------------------------------------------------------
# B1-4: Unicode numeric-hazard & superscript/footnote-fusion guard.
# ---------------------------------------------------------------------------

_UNICODE_SUPERSCRIPT_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<base>[$€£¥]?[+\-−]?\d(?:[\d,_]{0,20}\d)?(?:\.\d{1,20})?%?)"
    r"(?P<sup_tail>[\u2070\u00b9\u00b2\u00b3\u2074-\u2079\u207a\u207b]+)"
)
_UNICODE_VULGAR_FRACTION_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:[$€£¥]?[+\-−]?\d(?:[\d,_]{0,20}\d)?[ \t]?)?"
    r"[\u00bc\u00bd\u00be\u2150-\u215e]"
)
_UNICODE_FOOTNOTE_SYMBOL_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<base>[$€£¥]?[+\-−]?\d(?:[\d,_]{0,20}\d)?(?:\.\d{1,20})?%?)"
    r"(?P<marker>[\u2020\u2021\u00a7]+)"
)
_CURRENCY_FOOTNOTE_LETTER_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<tok>(?P<base>[$€£¥][+\-−]?\d(?:[\d,_]{0,20}\d)?(?:\.\d{1,20})?)"
    r"(?P<suf>[a-zA-Z]{1,4}))(?![A-Za-z0-9_-]|\.[A-Za-z])"
)
_TABLE_FOOTNOTE_LETTER_RE = re.compile(
    r"(?<=\|)[ \t]*(?P<tok>(?P<base>[$€£¥]?[+\-−]?\d(?:[\d,_]{0,20}\d)?(?:\.\d{1,20})?)"
    r"(?P<suf>[a-zA-Z]{1,4}))(?![A-Za-z0-9_-]|\.[A-Za-z])"
)
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,}$")

_SAFE_CURRENCY_SUFFIXES_EXACT: frozenset[str] = frozenset({"k", "K", "m", "M", "B", "T"})
_SAFE_CURRENCY_SUFFIXES_LOWER: frozenset[str] = frozenset(
    {"bn", "mn", "mm", "trn", "usd", "eur", "gbp", "jpy"}
)
_SAFE_TABLE_UNIT_SUFFIXES_EXACT: frozenset[str] = frozenset(
    {"s", "m", "h", "d", "y", "k", "K", "M", "B", "T", "g", "x", "X", "p", "W", "V", "A", "J", "N", "C", "F", "L"}
)
_SAFE_TABLE_UNIT_SUFFIXES_LOWER: frozenset[str] = frozenset(
    {
        "ms", "ns", "us", "sec", "secs", "min", "mins", "hr", "hrs", "yr", "yrs", "mo", "mos", "wk", "wks",
        "kg", "mg", "ug", "lb", "lbs", "oz", "km", "cm", "mm", "mi", "ft", "in", "yd",
        "bps", "pp", "pct", "st", "nd", "rd", "th", "am", "pm",
        "bn", "mn", "trn", "kb", "mb", "gb", "tb", "pb", "kib", "mib", "gib", "tib",
        "kw", "mw", "gw", "tw", "wh", "kwh", "mwh", "gwh", "twh", "hz", "khz", "mhz", "ghz",
        "px", "pt", "fps", "rpm", "db",
    }
)


class _SpanSet:
    """Interval set with O(span) overlap tests (replaces a quadratic scan over all earlier spans)."""

    def __init__(self, length: int) -> None:
        self._covered = bytearray(length + 1)
        self._starts = bytearray(length + 1)

    def overlaps(self, span: tuple[int, int]) -> bool:
        start, end = span
        return bool(self._covered[start]) or self._starts.find(1, start, max(end, start)) != -1

    def add(self, span: tuple[int, int]) -> None:
        start, end = span
        self._starts[start] = 1
        self._covered[start:end] = b"\x01" * (end - start)


def lint_unicode_numeric_hazards(draft_text: str) -> list[ArithmeticFinding]:
    """Detect unverifiable Unicode superscripts, vulgar fractions, and fused footnote markers on numbers."""
    findings: list[ArithmeticFinding] = []
    in_fence = False
    fence_marker = ""

    for raw_line in draft_text.splitlines():
        stripped = raw_line.strip()
        lead = raw_line.lstrip(" \t")
        if lead.startswith(("```", "~~~")):
            marker = lead[:3]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif marker == fence_marker:
                in_fence = False
                fence_marker = ""
            continue
        if in_fence or not stripped:
            continue

        excerpt = stripped[:_EXCERPT_CHARS]
        seen_spans = _SpanSet(len(raw_line))

        for match in _UNICODE_SUPERSCRIPT_NUM_RE.finditer(raw_line):
            span = match.span()
            seen_spans.add(span)
            tok = match.group(0)
            base = match.group("base")
            findings.append(
                ArithmeticFinding(
                    code=UNICODE_NUMERIC_HAZARD,
                    severity="MEDIUM",
                    message=(
                        f"UNVERIFIABLE unicode numeric hazard: '{tok}' contains Unicode superscript "
                        f"digits/signs that naive parsers truncate to '{base}'; spell out scientific "
                        "notation or separate footnote markers."
                    ),
                    excerpt=excerpt,
                )
            )

        for match in _UNICODE_VULGAR_FRACTION_RE.finditer(raw_line):
            span = match.span()
            if seen_spans.overlaps(span):
                continue
            seen_spans.add(span)
            tok = match.group(0)
            findings.append(
                ArithmeticFinding(
                    code=UNICODE_NUMERIC_HAZARD,
                    severity="MEDIUM",
                    message=(
                        f"UNVERIFIABLE unicode numeric hazard: '{tok}' uses a Unicode vulgar fraction "
                        "character that numeric parsers skip or misread; write an explicit decimal or "
                        "ASCII fraction instead."
                    ),
                    excerpt=excerpt,
                )
            )

        for match in _UNICODE_FOOTNOTE_SYMBOL_RE.finditer(raw_line):
            span = match.span()
            if seen_spans.overlaps(span):
                continue
            seen_spans.add(span)
            tok = match.group(0)
            base = match.group("base")
            marker = match.group("marker")
            findings.append(
                ArithmeticFinding(
                    code=UNICODE_NUMERIC_HAZARD,
                    severity="MEDIUM",
                    message=(
                        f"UNVERIFIABLE unicode numeric hazard: '{tok}' fuses footnote marker '{marker}' "
                        f"directly onto '{base}'; separate footnote markers from numeric values."
                    ),
                    excerpt=excerpt,
                )
            )

        for match in _CURRENCY_FOOTNOTE_LETTER_RE.finditer(raw_line):
            span = match.span("tok")
            if seen_spans.overlaps(span):
                continue
            suf = match.group("suf")
            if suf in _SAFE_CURRENCY_SUFFIXES_EXACT or suf.casefold() in _SAFE_CURRENCY_SUFFIXES_LOWER:
                continue
            if not (suf.islower() and len(suf) <= 2):
                continue
            seen_spans.add(span)
            tok = match.group("tok")
            base = match.group("base")
            findings.append(
                ArithmeticFinding(
                    code=UNICODE_NUMERIC_HAZARD,
                    severity="MEDIUM",
                    message=(
                        f"UNVERIFIABLE unicode numeric hazard: '{tok}' fuses footnote letter '{suf}' "
                        f"directly onto currency value '{base}'; separate footnote markers from numbers."
                    ),
                    excerpt=excerpt,
                )
            )

        for match in _TABLE_FOOTNOTE_LETTER_RE.finditer(raw_line):
            span = match.span("tok")
            if seen_spans.overlaps(span):
                continue
            tok = match.group("tok")
            suf = match.group("suf")
            if _PURE_HEX_RE.fullmatch(tok):
                continue
            if suf in _SAFE_TABLE_UNIT_SUFFIXES_EXACT or suf.casefold() in _SAFE_TABLE_UNIT_SUFFIXES_LOWER:
                continue
            if not (suf.islower() and len(suf) <= 2):
                continue
            seen_spans.add(span)
            base = match.group("base")
            findings.append(
                ArithmeticFinding(
                    code=UNICODE_NUMERIC_HAZARD,
                    severity="MEDIUM",
                    message=(
                        f"UNVERIFIABLE unicode numeric hazard: '{tok}' in a table cell fuses footnote "
                        f"letter '{suf}' directly onto '{base}'; separate footnote markers from numbers."
                    ),
                    excerpt=excerpt,
                )
            )

    return list(dict.fromkeys(findings))


def lint_quant_units(draft_text: str) -> list[ArithmeticFinding]:
    """Run all deterministic Quant Unit Sectet prose checks (bps/pp/relative-%, power/energy, unicode numeric hazards)."""
    return list(
        dict.fromkeys(
            [
                *lint_rate_delta_units(draft_text),
                *lint_power_energy_units(draft_text),
                *lint_unicode_numeric_hazards(draft_text),
            ]
        )
    )
