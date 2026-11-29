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
    """Lint prose falsifier claims for signed-delta and period-scope consistency.

    Args:
        draft_text: Markdown or plain prose.
        context_baselines: Optional baselines keyed by ``"October"``, ``"October 2026"``, or ``"2026-10"``.
        precision_step: Publication grid for required deltas (BLS payroll changes use 1,000).

    Returns:
        Deduplicated findings in document order.
    """
    return _analyze(draft_text, context_baselines, precision_step)[1]
