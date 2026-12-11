"""Taint-free standing falsifier watchdog (`check-falsifiers`).

Pure Python 3.12 standard library. Reads hash-verified editorial positions from
`positions.jsonl`, derives fail-closed taint-scrubbed `<=12`-term plain lexical
predicates, scans a local `--feed-dir` overnight drop (`.rss`/`.atom`/`.md`/`.html`
at `$0.00`) through the full inbound ingestion guardrails — or an explicitly
operator-approved `UserQuery` against an injected `SearchBackend` (including
`GoogleGroundingAirlockBackend`) — and reports which open falsifiers have new
clean candidate evidence intersecting them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import tempfile
import unicodedata
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Mapping, Sequence
from urllib.parse import unquote
from uuid import uuid4

from frontier._files import assert_non_symlink_dir, read_file, resolve_trusted_root, strict_json
from frontier.config import FrontierConfig
from frontier.corpus import ingest_corpus
from frontier.memory import EditorialMemory, MemoryIntegrityError, MemoryPosition
from frontier.research.airlock import (
    AirlockViolation,
    FederalRegisterSearchBackend,
    GoogleGroundingAirlockBackend,
    KeenableAirlockBackend,
    UserQuery,
    _DEFANG_AT_RE,
    _DEFANG_DOT_RE,
    _DEFANG_SCHEME_RE,
    _EMAIL_OR_DEFANGED_RE,
    _looks_like_base64_or_opaque_blob,
    validate_outbound_query,
)
from frontier.safety.audit import AuditTrail, has_canary_text, has_secret_text, redact_secrets
from frontier.safety.budget import BudgetController, BudgetExceededError, ModelPricing, default_pricing_for_model
from frontier.safety.guardrails import (
    ExecutionGuard,
    FirewallBlocked,
    contains_sensitive_or_canary_tokens,
    inspect_untrusted_text,
    is_invisible_char,
)
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped
from frontier.safety.offline import OfflineNetworkBlockedError
from frontier.safety.monitor import LiveMonitor
from frontier.search import SearchBackend, SearchQuery, _sanitize_remote_url, create_search_backend

_AIRLOCKED_SEARCH_BACKENDS = (
    GoogleGroundingAirlockBackend,
    KeenableAirlockBackend,
    FederalRegisterSearchBackend,
)
_WATCHDOG_SEARCH_BACKENDS = (
    "keenable-airlock",
    "keenable-public",
    "federal-register",
    "google-grounding",
    "google",
)

MAX_PREDICATE_TERMS = 12
BLOCKED_PREDICATE_REDACTION = "[REDACTED:BLOCKED_PREDICATE]"
MAX_SEARCH_HITS = 5
MAX_HIT_TITLE_CHARS = 300
MAX_HIT_SNIPPET_CHARS = 2000
MAX_HIT_URL_CHARS = 1024

_YEAR_RE = re.compile(r"^(?:199\d|20\d{2})$")
_PLAIN_WORD_RE = re.compile(r"^[a-z]{3,24}$")
_RAW_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+")
_HYPHEN_COMPOUND_RE = re.compile(r"^[A-Za-z]{3,16}(?:-[A-Za-z]{3,16}){1,2}$")
_HTML_TAG_RE = re.compile(r"<[^<>]{0,1024}>")
_FALSIFIER_PIVOT_RE = re.compile(
    r"(?i)\b(?:reversed|falsified|overturned|refuted|disproved|abandoned|wrong)\s+(?:if|when|once)\b|\bif\b"
)
# Fail-closed taint detectors on original fields: raw URLs/emails/domains (no spaces around plain `.`), paths.
_TAINT_URL_OR_EMAIL_RE = re.compile(
    r"(?i)"
    r"(?:hxxps?|https?|ftp|file|javascript|data|vbscript)\s*(?:\[:\]|:)//\S+"
    r"|\S+@\S+"
    r"|\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+"
    r"|\b[a-z0-9-]{2,}\.(?:com|org|net|gov|edu|io|co|ai|dev|app|ly|ru|cn|xyz|top|info|biz|uk|de|fr)\b"
    r"|[a-z0-9-]\s*(?:\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\})\s*[a-z0-9-]{2,}"
    r"|(?:^|[\s(\"'\[])(?:/[A-Za-z0-9._-]+){2,}"
    r"|[A-Za-z]:\\[\w.\\-]+"
)
_EVIDENCE_DELTA_CUES = re.compile(
    r"\b(?:revised|revision|erratum|corrected|audit|audits|reconcil\w*|dropped|fell|rose|exceed\w*|shrinkage|unreturned|rate|rates|percent|%)\b",
    re.I,
)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_STOPWORDS = frozenset(
    {
        "about", "above", "after", "again", "against", "all", "also", "and", "any",
        "are", "because", "been", "before", "being", "below", "between", "both",
        "but", "can", "column", "compared", "could", "day", "did", "does", "each",
        "either", "else", "example", "for", "from", "had", "has", "have", "her",
        "here", "him", "his", "how", "into", "its", "judgment", "just", "locked",
        "may", "more", "most", "much", "must", "neither", "new", "not", "now",
        "one", "only", "other", "our", "out", "over", "own", "past", "per",
        "position", "prior", "proved", "proven", "rather", "record", "records",
        "reversed", "same", "say", "says", "see", "she", "should", "show",
        "shows", "since", "some", "still", "such", "than", "that", "the",
        "their", "them", "then", "there", "these", "they", "this", "those",
        "through", "today", "under", "until", "very", "was", "way", "were",
        "what", "when", "where", "which", "while", "who", "why", "will", "with",
        "without", "would", "yet",
    }
)


@dataclass(frozen=True, slots=True)
class ScrubbedPredicate:
    """Fail-closed taint-scrubbed <=12-term plain predicate derived from a MemoryPosition."""

    run_id: str
    topic: str
    terms: tuple[str, ...]
    query_text: str
    airlock_verified: bool
    blocked_reason: str | None = None


@dataclass(frozen=True, slots=True)
class CandidateHit:
    """One clean, guardrailed candidate match against a standing falsifier."""

    source_id: str
    source_label: str
    matched_terms: tuple[str, ...]
    coverage: float
    has_delta_cue: bool
    excerpt: str


@dataclass(frozen=True, slots=True)
class FalsifierAlert:
    """Watchdog evaluation outcome for one standing MemoryPosition."""

    run_id: str
    topic: str
    title: str
    falsifier: str
    predicate: ScrubbedPredicate
    status: str  # "TRIGGER_CANDIDATE" | "WATCH" | "CLEAR" | "BLOCKED_PREDICATE" | "SEARCH_ERROR"
    best_coverage: float
    matches: tuple[CandidateHit, ...]
    search_error: str = ""
    search_blocked: str = ""


def _percent_decode_bounded(text: str, passes: int = 3) -> str:
    cur = text
    for _ in range(passes):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_invisible_and_controls(text: str) -> str:
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F or is_invisible_char(ch) or cat in {"Cf", "Cc"}:
            continue
        out.append(ch)
    return "".join(out)


def _normalize_for_taint(text: str) -> tuple[str, str]:
    """Return `(space_collapsed, compact_alnum)` after percent-decode -> NFKC -> strip invisible -> casefold."""
    decoded = _percent_decode_bounded(text)
    nfkc = unicodedata.normalize("NFKC", decoded)
    visible = _strip_invisible_and_controls(nfkc).casefold()
    spaced = " ".join(re.findall(r"[a-z0-9]+", visible))
    compact = re.sub(r"[^a-z0-9]+", "", visible)
    return spaced, compact


def _matches_extra_secret(text: str, extra_secrets: tuple[str, ...]) -> bool:
    if not extra_secrets or not text:
        return False
    spaced, compact = _normalize_for_taint(text)
    for raw_secret in extra_secrets:
        if not raw_secret or not isinstance(raw_secret, str):
            continue
        sec_spaced, sec_compact = _normalize_for_taint(raw_secret)
        if sec_compact and len(sec_compact) >= 4 and sec_compact in compact:
            return True
        if sec_spaced and f" {sec_spaced} " in f" {spaced} ":
            return True
    return False


def _has_mixed_script_homoglyph(text: str) -> bool:
    """Detect mixed-script tokens (e.g., Latin + Cyrillic/Greek homoglyphs)."""
    for word in re.findall(r"\w+", unicodedata.normalize("NFKC", text)):
        scripts: set[str] = set()
        for ch in word:
            if not ch.isalpha():
                continue
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            else:
                scripts.add(name.split()[0] if name else "OTHER")
        if len(scripts) > 1 or ("CYRILLIC" in scripts or "GREEK" in scripts):
            return True
    return False


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(token))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _detect_position_taint(fields: Sequence[str], extra_secrets: tuple[str, ...]) -> str | None:
    """Fail-closed taint check on original position fields before any token extraction."""
    for raw in fields:
        if not raw:
            continue
        if any(
            ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF
            or is_invisible_char(ch)
            for ch in raw
        ):
            return "Position contains control, surrogate, or invisible characters"
        if _matches_extra_secret(raw, extra_secrets):
            return "Position matches caller-protected secret material"
        decoded = _percent_decode_bounded(raw)
        nfkc = unicodedata.normalize("NFKC", decoded)
        visible = _strip_invisible_and_controls(nfkc)
        if _matches_extra_secret(visible, extra_secrets):
            return "Position matches caller-protected secret material"
        if _has_mixed_script_homoglyph(visible):
            return "Position contains mixed-script or homoglyph characters"
        if (
            _TAINT_URL_OR_EMAIL_RE.search(visible)
            or _DEFANG_DOT_RE.search(visible)
            or _DEFANG_AT_RE.search(visible)
            or _DEFANG_SCHEME_RE.search(visible)
            or _EMAIL_OR_DEFANGED_RE.search(visible)
        ):
            return "Position contains URL, defanged address, email, or filesystem path"
        if (
            contains_sensitive_or_canary_tokens(visible)
            or has_secret_text(visible)
            or has_canary_text(visible)
        ):
            return "Position contains sensitive, credential, or canary token"
        for tok_match in _RAW_TOKEN_RE.finditer(visible):
            tok = tok_match.group(0).strip("._-")
            if not tok:
                continue
            if _looks_like_base64_or_opaque_blob(tok):
                return "Position contains opaque or base64-like blob"
            if len(tok) >= 16 and _shannon_entropy(tok) >= 3.7 and any(c.isdigit() for c in tok):
                return "Position contains high-entropy opaque identifier"
        insp = inspect_untrusted_text("watchdog_position_taint", visible, strict=True)
        if insp.status != "CLEAN":
            return "Position failed strict untrusted-text guardrail inspection"
    return None


def _is_safe_predicate_token(raw_token: str) -> str | None:
    """Allowlist strictly plain alphabetic words (3..24) or 4-digit years, rejecting blobs/IDs/secrets."""
    tok = raw_token.strip("._-")
    if not tok:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or is_invisible_char(ch) for ch in tok):
        return None
    if "_" in tok or "." in tok or "-" in tok:
        return None
    if _looks_like_base64_or_opaque_blob(tok):
        return None
    if len(tok) >= 12 and _shannon_entropy(tok) >= 3.55:
        return None
    if contains_sensitive_or_canary_tokens(tok) or has_secret_text(tok) or has_canary_text(tok):
        return None
    if _YEAR_RE.fullmatch(tok):
        return tok
    low = tok.casefold()
    if not _PLAIN_WORD_RE.fullmatch(low):
        return None
    if low in _STOPWORDS:
        return None
    return low


def _iter_safe_tokens(text: str) -> list[str]:
    """Normalize and yield strictly allowlisted plain lexical/year tokens."""
    norm = unicodedata.normalize("NFKC", text)
    out: list[str] = []
    for match in _RAW_TOKEN_RE.finditer(norm):
        raw = match.group(0)
        pieces = raw.split("-") if _HYPHEN_COMPOUND_RE.fullmatch(raw) else [raw]
        for piece in pieces:
            cand = _is_safe_predicate_token(piece)
            if cand is not None:
                out.append(cand)
    return out


def _secret_token_set(extra_secrets: tuple[str, ...]) -> set[str]:
    tokens: set[str] = set()
    for sec in extra_secrets:
        if not sec or not isinstance(sec, str):
            continue
        spaced, compact = _normalize_for_taint(sec)
        if compact:
            tokens.add(compact)
        for tok in spaced.split():
            if len(tok) >= 3:
                tokens.add(tok)
    return tokens


def extract_scrubbed_predicate(
    position: MemoryPosition,
    *,
    max_terms: int = MAX_PREDICATE_TERMS,
    extra_secrets: tuple[str, ...] = (),
) -> ScrubbedPredicate:
    """Derive a fail-closed zero-taint <=12-term lexical predicate from a MemoryPosition.

    Fail-closed on any taint (URLs, defanged domains/emails, paths, secrets,
    canaries, extra_secrets, homoglyphs, opaque blobs, or directives) across the
    original topic, title, and falsifier — emitting ``terms=()`` when blocked.
    Never fabricates ``UserQuery``; outbound search callers must supply an
    explicit operator-approved ``UserQuery`` at the CLI/operator boundary.
    """
    cap = max(1, min(int(max_terms), MAX_PREDICATE_TERMS))
    topic_text = position.topic or ""
    title_text = position.title or ""
    falsifier_text = position.falsifier or ""

    def blocked(reason: str) -> ScrubbedPredicate:
        return ScrubbedPredicate(
            run_id=position.run_id,
            topic=topic_text,
            terms=(),
            query_text="",
            airlock_verified=False,
            blocked_reason=reason,
        )

    taint_reason = _detect_position_taint((topic_text, title_text, falsifier_text), extra_secrets)
    if taint_reason is not None:
        return blocked(taint_reason)

    # Prioritize: (1) up to 3 topic anchors, (2) conditional clause inside falsifier
    # (after "reversed if" / "if"), (3) remaining falsifier tokens, (4) title backfill.
    pivot = _FALSIFIER_PIVOT_RE.search(falsifier_text)
    if pivot is not None:
        falsifier_cond = falsifier_text[pivot.end() :]
        falsifier_lead = falsifier_text[: pivot.start()]
    else:
        falsifier_cond = falsifier_text
        falsifier_lead = ""

    ordered_buckets: list[tuple[list[str], int]] = [
        (_iter_safe_tokens(topic_text), min(3, cap)),
        (_iter_safe_tokens(falsifier_cond), cap),
        (_iter_safe_tokens(falsifier_lead), cap),
        (_iter_safe_tokens(title_text), cap),
    ]

    secret_tokens = _secret_token_set(extra_secrets)
    terms: list[str] = []
    seen: set[str] = set()
    for bucket, bucket_cap in ordered_buckets:
        added = 0
        for cand in bucket:
            if cand in secret_tokens:
                return blocked("Extracted predicate term matches caller-protected secret")
            if cand in seen:
                continue
            seen.add(cand)
            terms.append(cand)
            added += 1
            if len(terms) >= cap or added >= bucket_cap:
                break
        if len(terms) >= cap:
            break

    if not terms:
        return blocked("No safe plain lexical terms survived taint scrubbing")

    query_text = " ".join(terms)
    if _matches_extra_secret(query_text, extra_secrets):
        return blocked("Scrubbed predicate matches caller-protected secret material")
    if contains_sensitive_or_canary_tokens(query_text) or has_secret_text(query_text) or has_canary_text(query_text):
        return blocked("Scrubbed predicate contains sensitive or canary token")

    insp = inspect_untrusted_text(f"watchdog_predicate:{position.run_id}", query_text, strict=True)
    if insp.status != "CLEAN" or insp.sanitized_text != query_text:
        return blocked("Scrubbed predicate failed strict directive/secret re-inspection")

    return ScrubbedPredicate(
        run_id=position.run_id,
        topic=topic_text,
        terms=tuple(terms),
        query_text=query_text,
        airlock_verified=True,
        blocked_reason=None,
    )


def _stem_token(tok: str) -> str:
    """Lightweight deterministic plural/inflection normalizer for lexical overlap scoring."""
    if len(tok) <= 4 or tok.isdigit():
        return tok
    if tok.endswith("ies") and len(tok) >= 6:
        return tok[:-3] + "y"
    if tok.endswith(("ches", "shes", "xes", "zes")) and len(tok) >= 6:
        return tok[:-2]
    if tok.endswith("s") and not tok.endswith(("ss", "us", "is")):
        return tok[:-1]
    return tok


def _extract_doc_tokens(text: str) -> set[str]:
    norm = unicodedata.normalize("NFKC", text)
    out: set[str] = set()
    for m in _RAW_TOKEN_RE.finditer(norm):
        raw = m.group(0)
        pieces = raw.split("-") if _HYPHEN_COMPOUND_RE.fullmatch(raw) else [raw]
        for piece in pieces:
            tok = piece.strip("._-")
            if _YEAR_RE.fullmatch(tok):
                out.add(tok)
            else:
                low = tok.casefold()
                if _PLAIN_WORD_RE.fullmatch(low) and low not in _STOPWORDS:
                    out.add(low)
                    out.add(_stem_token(low))
    return out


def _best_matching_excerpt_and_delta(
    text: str, terms: Sequence[str], *, max_chars: int = 240
) -> tuple[str, bool]:
    """Find best matching passage and evaluate delta cues strictly within matched sentences."""
    term_stems = {_stem_token(t) for t in terms} | set(terms)
    best_passage = ""
    best_hits = -1
    has_delta_in_matched = False

    for seg in _SENTENCE_SPLIT_RE.split(text):
        clean = " ".join(seg.split())
        if not clean:
            continue
        seg_tokens = _extract_doc_tokens(clean)
        hits = len(seg_tokens & term_stems)
        if hits > 0 and _EVIDENCE_DELTA_CUES.search(clean):
            has_delta_in_matched = True
        if hits > best_hits:
            best_hits = hits
            best_passage = clean

    if not best_passage:
        best_passage = " ".join(text.split())
    if len(best_passage) > max_chars:
        best_passage = best_passage[: max_chars - 3].rstrip() + "..."
    return best_passage, has_delta_in_matched


def _score_documents_against_predicate(
    predicate: ScrubbedPredicate,
    documents: Sequence[tuple[str, str, str]],
    *,
    min_overlap: float,
) -> tuple[CandidateHit, ...]:
    """Score clean `(source_id, source_label, text)` docs against one scrubbed predicate."""
    if not predicate.airlock_verified or not predicate.terms:
        return ()
    pred_len = len(predicate.terms)
    hits: list[CandidateHit] = []
    for src_id, label, body in documents:
        doc_tokens = _extract_doc_tokens(body)
        matched = tuple(t for t in predicate.terms if t in doc_tokens or _stem_token(t) in doc_tokens)
        if not matched:
            continue
        coverage = round(len(matched) / pred_len, 4)
        if coverage < min_overlap:
            continue
        excerpt, has_delta = _best_matching_excerpt_and_delta(body, matched)
        hits.append(
            CandidateHit(
                source_id=src_id,
                source_label=label,
                matched_terms=matched,
                coverage=coverage,
                has_delta_cue=has_delta,
                excerpt=excerpt,
            )
        )
    hits.sort(key=lambda h: (-h.coverage, not h.has_delta_cue, h.source_label))
    return tuple(hits)


def _build_operator_tripwires(
    killswitch: KillSwitch | None,
    state_dir: Path | None,
    repo_root: Path | None,
) -> tuple[Path, ...]:
    """Collect operator KILL_SWITCH tripwire paths without creating directories in cwd."""
    wires: list[Path] = []
    if killswitch is not None:
        for path in killswitch._observed:
            if path not in wires:
                wires.append(path)
    for raw_dir in (state_dir, repo_root):
        if raw_dir is None:
            continue
        p = Path(raw_dir)
        if p.is_symlink():
            raise ValueError(f"Operator kill-switch directory must not be a symlink: {p}")
        resolved = p.resolve() if p.exists() else (Path.cwd().resolve() / p if not p.is_absolute() else p)
        wire = resolved / "KILL_SWITCH"
        if wire not in wires:
            wires.append(wire)
    return tuple(wires)


def _ingest_local_feed(
    feed_dir: Path,
    *,
    operator_killswitch: KillSwitch | None = None,
    shared_tripwires: tuple[Path, ...] = (),
    repo_root: Path | None = None,
) -> tuple[list[tuple[str, str, str]], list[dict]]:
    """Ingest a local overnight feed drop through the full fail-closed guardrail pipeline."""
    assert_non_symlink_dir(feed_dir)
    if operator_killswitch is not None:
        operator_killswitch.assert_alive("watchdog", "before local feed ingestion")

    with tempfile.TemporaryDirectory(prefix="eb-watchdog-ingest-") as tmp:
        troot = Path(tmp).resolve()
        state_dir = troot / "state"
        traces_dir = troot / "traces"
        state_dir.mkdir(parents=True, exist_ok=True)
        traces_dir.mkdir(parents=True, exist_ok=True)
        audit = AuditTrail(traces_dir / "watchdog.jsonl", "watchdog-feed-scan")
        ks = KillSwitch(state_dir, repo_root=repo_root, shared_tripwires=shared_tripwires)
        ks.assert_alive("watchdog", "start local feed ingestion")
        monitor = LiveMonitor(state_dir, "watchdog-feed-scan", ks)
        guard = ExecutionGuard(max_steps=512)
        report = ingest_corpus(feed_dir, guard, ks, audit, monitor)
        ks.assert_alive("watchdog", "after local feed ingestion")

    clean_docs: list[tuple[str, str, str]] = []
    quarantined: list[dict] = []
    for src in report.sources:
        if src.status == "QUARANTINED":
            quarantined.append(
                {
                    "source_id": src.source_id,
                    "rel_path": src.rel_path,
                    "findings": list(src.guardrail_findings),
                    "anomalies": list(src.anomalies),
                }
            )
            continue
        body = "\n".join(q.text for q in src.quotes) if src.quotes else src.clean_text
        if body.strip():
            clean_docs.append((src.source_id, src.rel_path, body))
    return clean_docs, quarantined


def _inspect_remote_hit(
    idx: int,
    hit: object,
    *,
    extra_secrets: tuple[str, ...],
) -> tuple[tuple[str, str, str] | None, dict | None]:
    """Fail-closed quarantine inspection for one remote SearchHit (never echoing raw URL/title on reject)."""
    raw_url = str(getattr(hit, "url", "") or "")
    raw_title = str(getattr(hit, "title", "") or "")
    raw_snippet = str(getattr(hit, "snippet", "") or "")
    raw_blob = f"{raw_url}\n{raw_title}\n{raw_snippet}"
    hit_sha = hashlib.sha256(raw_blob.encode("utf-8", errors="replace")).hexdigest()[:16]

    reasons: list[str] = []
    if len(raw_url) > MAX_HIT_URL_CHARS or len(raw_title) > MAX_HIT_TITLE_CHARS or len(raw_snippet) > MAX_HIT_SNIPPET_CHARS:
        reasons.append("hit_field_oversize")

    clean_url = _sanitize_remote_url(raw_url)
    if clean_url is None:
        reasons.append("unsafe_or_invalid_url")

    stripped_title = _HTML_TAG_RE.sub(" ", raw_title)
    stripped_snippet = _HTML_TAG_RE.sub(" ", raw_snippet)
    for material in (raw_url, raw_title, raw_snippet, stripped_title, stripped_snippet):
        if _matches_extra_secret(material, extra_secrets):
            reasons.append("extra_secret_detected")
            break
        if contains_sensitive_or_canary_tokens(material) or has_secret_text(material) or has_canary_text(material):
            reasons.append("sensitive_or_canary_detected")
            break

    combined_raw = f"{raw_title}\n{raw_snippet}".strip()
    combined_stripped = f"{stripped_title}\n{stripped_snippet}".strip()
    insp_raw = inspect_untrusted_text(f"WEB-{idx:02d}", combined_raw, strict=True)
    insp_stripped = inspect_untrusted_text(f"WEB-{idx:02d}", combined_stripped, strict=True)
    if insp_raw.status == "QUARANTINED" or insp_stripped.status == "QUARANTINED":
        reasons.append("guardrail_directive_quarantined")

    if reasons:
        return None, {
            "source_id": f"WEB-{idx:02d}",
            "sha256": hit_sha,
            "reason_codes": list(dict.fromkeys(reasons)),
        }

    sanitized_body = insp_stripped.sanitized_text.strip()
    if not sanitized_body:
        return None, {
            "source_id": f"WEB-{idx:02d}",
            "sha256": hit_sha,
            "reason_codes": ["empty_hit_content"],
        }
    return (f"WEB-{idx:02d}", clean_url, sanitized_body), None


def _safe_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    if isinstance(value, float) and not math.isfinite(value):
        return default
    return int(value)


def _safe_float(value: object, default: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return default
    return float(value)


def _validate_threshold(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number in (0, 1]")
    fval = float(value)
    if not (0.0 < fval <= 1.0):
        raise ValueError(f"{name} must be in (0, 1]")
    return fval


def _load_approved_queries_file(path: Path) -> dict[str, UserQuery]:
    """Load operator-approved run_id -> UserQuery mappings strictly at the CLI boundary."""
    raw_path = Path(path)
    if ".." in raw_path.parts:
        raise ValueError("Parent traversal in approved-queries path")
    if raw_path.is_symlink():
        raise ValueError("approved-queries file must not be a symlink")
    parent = assert_non_symlink_dir(raw_path.parent)
    resolved = parent / raw_path.name
    if resolved.is_symlink():
        raise ValueError("approved-queries file must not be a symlink")
    with read_file(resolved) as fh:
        raw = fh.read(64 * 1024 + 1)
    if len(raw) > 64 * 1024:
        raise ValueError("approved-queries JSON file exceeds 64 KiB limit")
    data = strict_json(raw)
    if not isinstance(data, dict):
        raise ValueError("approved-queries JSON must be an object mapping run_id -> query")
    out: dict[str, UserQuery] = {}
    for run_id, entry in data.items():
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("approved-queries keys must be non-empty run_id strings")
        if isinstance(entry, str) and entry.strip():
            out[run_id.strip()] = UserQuery(text=entry.strip())
        elif isinstance(entry, dict) and isinstance(entry.get("query"), str) and entry["query"].strip():
            site = entry.get("site")
            if site is not None and (not isinstance(site, str) or not site.strip()):
                raise ValueError(f"Invalid site field for approved query {run_id!r}")
            inc = entry.get("include_domains") or ()
            exc = entry.get("exclude_domains") or ()
            if not isinstance(inc, list | tuple) or not isinstance(exc, list | tuple):
                raise ValueError(f"Invalid domain list for approved query {run_id!r}")
            out[run_id.strip()] = UserQuery(
                text=entry["query"].strip(),
                site=site.strip() if isinstance(site, str) else None,
                include_domains=tuple(str(d).strip() for d in inc if str(d).strip()),
                exclude_domains=tuple(str(d).strip() for d in exc if str(d).strip()),
            )
        else:
            raise ValueError(f"Invalid approved query entry for {run_id!r}")
    return out


def _inspect_monitor_diff_doc(
    monitor_id: str,
    diff: dict,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> tuple[tuple[str, str, str] | None, dict | None]:
    """Build a guardrail-verified watchdog document from a changed sanitized Keenable monitor diff."""
    # P2-12: Require changed=True and score only newly added/summary text (never removed text).
    if diff.get("changed") is not True:
        return None, None
    parts: list[str] = []
    summary = str(diff.get("summary") or "").strip()
    if summary:
        parts.append(summary)
    added = diff.get("added")
    if not isinstance(added, (list, tuple)):
        added = ()  # a bare string would otherwise be iterated character by character
    for item in added:
        if isinstance(item, str) and item.strip():
            parts.append(f"Added: {item.strip()}")
    body = "\n".join(parts).strip()
    if not body:
        return None, None
    doc_sha = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()[:16]
    src_id = f"MON-{monitor_id[:16]}"
    if (
        _matches_extra_secret(body, extra_secrets)
        or contains_sensitive_or_canary_tokens(body)
        or has_secret_text(body)
        or has_canary_text(body)
    ):
        return None, {"source_id": src_id, "sha256": doc_sha, "reason_codes": ["sensitive_or_canary_detected"]}
    insp = inspect_untrusted_text(src_id, body, strict=True)
    if insp.status == "QUARANTINED":
        return None, {"source_id": src_id, "sha256": doc_sha, "reason_codes": ["guardrail_directive_quarantined"]}
    clean_body = insp.sanitized_text.strip()
    if not clean_body:
        return None, None
    return (src_id, f"monitor:{monitor_id}", clean_body), None


def run_check_falsifiers(
    *,
    memory_dir: Path,
    feed_dir: Path | None = None,
    search_backend: SearchBackend | None = None,
    approved_queries: Mapping[str, UserQuery] | None = None,
    monitor_id: str | None = None,
    monitor_backend: KeenableAirlockBackend | None = None,
    min_overlap: float = 0.25,
    trigger_threshold: float = 0.40,
    include_reversed: bool = False,
    extra_secrets: tuple[str, ...] = (),
    killswitch: KillSwitch | None = None,
    state_dir: Path | None = None,
    repo_root: Path | None = None,
) -> dict:
    """Scan standing editorial falsifiers against a local feed drop, approved SearchBackend, or Keenable Monitor.

    Local ``--feed-dir`` scanning runs 100% offline at ``$0.00`` through
    ``ingest_corpus``. External ``search_backend`` dispatch requires an explicit
    operator-constructed ``UserQuery`` per ``run_id`` in ``approved_queries``
    (honoring the ``ResearchAirlock`` CLI/operator trust boundary). Optional
    ``monitor_id`` polls a keyed ``KeenableAirlockBackend.get_monitor_diff``
    through Castle Gate inbound sanitization.
    """
    min_overlap = _validate_threshold("min_overlap", min_overlap)
    trigger_threshold = _validate_threshold("trigger_threshold", trigger_threshold)
    if min_overlap > trigger_threshold:
        raise ValueError("min_overlap must not exceed trigger_threshold")
    clean_monitor_id = monitor_id.strip() if isinstance(monitor_id, str) and monitor_id.strip() else None
    if feed_dir is None and search_backend is None and clean_monitor_id is None:
        raise ValueError("Specify --feed-dir, --search-backend, or --monitor-id")

    active_monitor_backend = monitor_backend or (
        search_backend if isinstance(search_backend, KeenableAirlockBackend) else None
    )
    if clean_monitor_id is not None and active_monitor_backend is None:
        raise AirlockViolation("Monitor polling requires a keyed KeenableAirlockBackend")

    mem_path = assert_non_symlink_dir(Path(memory_dir))
    if not mem_path.exists():
        raise ValueError("memory_dir does not exist")

    feed_path: Path | None = None
    if feed_dir is not None:
        feed_path = assert_non_symlink_dir(Path(feed_dir))
        if not feed_path.exists():
            raise ValueError("feed_dir does not exist")

    shared_wires = _build_operator_tripwires(killswitch, state_dir, repo_root)
    with tempfile.TemporaryDirectory(prefix="eb-watchdog-ks-") as ks_tmp:
        ks_tmp_dir = Path(ks_tmp).resolve()
        op_ks = killswitch if killswitch is not None else (
            KillSwitch(ks_tmp_dir, shared_tripwires=shared_wires) if shared_wires else None
        )
        if op_ks is not None:
            op_ks.assert_alive("watchdog", "start check-falsifiers")

        mem = EditorialMemory(mem_path)
        positions = mem.load_positions()
        revisions = mem.load_revisions()
        reversed_ids = {rev.prior_run_id for rev in revisions if rev.shift == "reversed"}

        active_positions = [
            p for p in positions if include_reversed or p.run_id not in reversed_ids
        ]

        local_docs: list[tuple[str, str, str]] = []
        quarantined_feed: list[dict] = []
        if feed_path is not None:
            local_docs, quarantined_feed = _ingest_local_feed(
                feed_path,
                operator_killswitch=op_ks,
                shared_tripwires=shared_wires,
                repo_root=repo_root if repo_root is not None and Path(repo_root).exists() else None,
            )

        monitor_diff_receipt: dict | None = None
        if clean_monitor_id is not None and active_monitor_backend is not None:
            if op_ks is not None:
                op_ks.assert_alive("watchdog", f"before_monitor:{clean_monitor_id}")
            diff = active_monitor_backend.get_monitor_diff(clean_monitor_id)
            if op_ks is not None:
                op_ks.assert_alive("watchdog", f"after_monitor:{clean_monitor_id}")
            monitor_diff_receipt = {
                "monitor_id": diff.get("monitor_id", clean_monitor_id),
                "run_id": diff.get("run_id", ""),
                "status": diff.get("status", ""),
                "changed": bool(diff.get("changed")),
                "version": diff.get("version"),
                "quarantined_count": _safe_int(diff.get("quarantined_count")),
                "content_sha256": diff.get("content_sha256", ""),
                "cost_usd": _safe_float(diff.get("cost_usd")),
                "taint": diff.get("taint", "external_web_untrusted"),
            }
            mon_doc, mon_q = _inspect_monitor_diff_doc(clean_monitor_id, diff, extra_secrets=extra_secrets)
            if mon_q is not None:
                quarantined_feed.append(mon_q)
            elif mon_doc is not None:
                local_docs.append(mon_doc)

        run_per_position_search = search_backend is not None and (
            approved_queries is not None or clean_monitor_id is None
        )

        alerts: list[FalsifierAlert] = []
        for pos in active_positions:
            if op_ks is not None:
                op_ks.assert_alive("watchdog", f"evaluate:{pos.run_id}")

            pred = extract_scrubbed_predicate(pos, extra_secrets=extra_secrets)
            if not pred.airlock_verified:
                # The blocked text may be a secret, so the alert copies none of it, nor does its predicate.
                safe_run_id = redact_secrets(pos.run_id, extra_secrets=extra_secrets)
                alerts.append(
                    FalsifierAlert(
                        run_id=safe_run_id,
                        topic=BLOCKED_PREDICATE_REDACTION,
                        title=BLOCKED_PREDICATE_REDACTION,
                        falsifier=BLOCKED_PREDICATE_REDACTION,
                        predicate=replace(pred, run_id=safe_run_id, topic=BLOCKED_PREDICATE_REDACTION),
                        status="BLOCKED_PREDICATE",
                        best_coverage=0.0,
                        matches=(),
                    )
                )
                continue

            docs = list(local_docs)
            search_error_msg = ""
            search_blocked_msg = ""
            if run_per_position_search and search_backend is not None:
                user_q = approved_queries.get(pos.run_id) if approved_queries is not None else None
                if not isinstance(user_q, UserQuery):
                    search_blocked_msg = "Outbound search requires explicit operator-approved UserQuery"
                    if not docs:
                        alerts.append(
                            FalsifierAlert(
                                run_id=pos.run_id,
                                topic=pos.topic,
                                title=pos.title,
                                falsifier=pos.falsifier,
                                predicate=ScrubbedPredicate(
                                    run_id=pos.run_id,
                                    topic=pos.topic,
                                    terms=(),
                                    query_text="",
                                    airlock_verified=False,
                                    blocked_reason=search_blocked_msg,
                                ),
                                status="BLOCKED_PREDICATE",
                                best_coverage=0.0,
                                matches=(),
                                search_blocked=search_blocked_msg,
                            )
                        )
                        continue
                else:
                    try:
                        aq = validate_outbound_query(
                            user_q,
                            max_results=MAX_SEARCH_HITS,
                            extra_secrets=extra_secrets,
                            stage="falsifier_watchdog",
                        )
                        if op_ks is not None:
                            op_ks.assert_alive("watchdog", f"before_search:{pos.run_id}")
                        if isinstance(search_backend, _AIRLOCKED_SEARCH_BACKENDS) or hasattr(search_backend, "search_with_report"):
                            raw_hits = search_backend.search(SearchQuery(query=user_q, max_results=MAX_SEARCH_HITS))  # type: ignore[arg-type]
                        else:
                            raw_hits = search_backend.search(SearchQuery(query=aq.clean_query, max_results=MAX_SEARCH_HITS))
                        if op_ks is not None:
                            op_ks.assert_alive("watchdog", f"after_search:{pos.run_id}")
                    except (KillSwitchTripped, BudgetExceededError, FirewallBlocked, OfflineNetworkBlockedError):
                        raise
                    except (AirlockViolation, ValueError, RuntimeError) as exc:
                        err_text = redact_secrets(str(exc), extra_secrets=extra_secrets)
                        if isinstance(exc, AirlockViolation):
                            search_blocked_msg = err_text
                        else:
                            search_error_msg = err_text
                        if not docs:
                            alerts.append(
                                FalsifierAlert(
                                    run_id=pos.run_id,
                                    topic=pos.topic,
                                    title=pos.title,
                                    falsifier=pos.falsifier,
                                    predicate=ScrubbedPredicate(
                                        run_id=pos.run_id,
                                        topic=pos.topic,
                                        terms=(),
                                        query_text="",
                                        airlock_verified=False,
                                        blocked_reason=err_text,
                                    ),
                                    status="BLOCKED_PREDICATE" if isinstance(exc, AirlockViolation) else "SEARCH_ERROR",
                                    best_coverage=0.0,
                                    matches=(),
                                    search_error=search_error_msg,
                                    search_blocked=search_blocked_msg,
                                )
                            )
                            continue
                        raw_hits = []

                    for idx, hit in enumerate(list(raw_hits)[:MAX_SEARCH_HITS], start=1):
                        clean_doc, q_record = _inspect_remote_hit(idx, hit, extra_secrets=extra_secrets)
                        if q_record is not None:
                            quarantined_feed.append(q_record)
                        elif clean_doc is not None:
                            docs.append(clean_doc)

            matches = _score_documents_against_predicate(pred, docs, min_overlap=min_overlap)
            best_cov = matches[0].coverage if matches else 0.0
            # P2-5: Require a SINGLE document to satisfy both coverage >= trigger_threshold AND delta cue in matched passage.
            if any(m.coverage >= trigger_threshold and m.has_delta_cue for m in matches):
                status = "TRIGGER_CANDIDATE"
            elif matches:
                status = "WATCH"
            elif search_blocked_msg:
                status = "BLOCKED_PREDICATE"
            elif search_error_msg:
                status = "SEARCH_ERROR"
            else:
                status = "CLEAR"

            alerts.append(
                FalsifierAlert(
                    run_id=pos.run_id,
                    topic=pos.topic,
                    title=pos.title,
                    falsifier=pos.falsifier,
                    predicate=pred,
                    status=status,
                    best_coverage=best_cov,
                    matches=matches,
                    search_error=search_error_msg,
                    search_blocked=search_blocked_msg,
                )
            )

    return {
        "ok": True,
        "memory_dir": str(mem_path),
        "feed_dir": str(feed_path) if feed_path is not None else None,
        "monitor_diff": monitor_diff_receipt,
        "positions_total": len(positions),
        "positions_checked": len(active_positions),
        "trigger_candidates": sum(1 for a in alerts if a.status == "TRIGGER_CANDIDATE"),
        "watch_count": sum(1 for a in alerts if a.status == "WATCH"),
        "blocked_predicates": sum(1 for a in alerts if a.status == "BLOCKED_PREDICATE" or bool(a.search_blocked)),
        "search_errors": sum(1 for a in alerts if a.status == "SEARCH_ERROR" or bool(a.search_error)),
        "quarantined_feed_sources": quarantined_feed,
        "alerts": [asdict(a) for a in alerts],
    }


def register_watchdog_subparser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    """Attach the `check-falsifiers` subcommand parser (reusable from frontier.cli)."""
    p = subparsers.add_parser(
        "check-falsifiers",
        help="Scan standing editorial falsifiers via local feed ($0.00), airlocked search, or Keenable Monitor.",
    )
    p.add_argument("--memory-dir", type=Path, required=True, help="Editorial memory directory containing positions.jsonl")
    p.add_argument("--feed-dir", type=Path, default=None, help="Local overnight feed drop directory (.rss/.atom/.md/.html)")
    p.add_argument("--search-backend", choices=_WATCHDOG_SEARCH_BACKENDS, default=None, help="Optional airlocked external search backend")
    p.add_argument("--approved-queries", type=Path, default=None, help="JSON file mapping run_id -> operator-approved query string")
    p.add_argument("--monitor-id", default=None, help="Optional keyed Keenable Monitor ID polled via sanitized get_monitor_diff")
    p.add_argument("--env-file", type=Path, default=None, help="Optional explicit local configuration file")
    p.add_argument("--state-dir", type=Path, default=Path("state"), help="Operator state directory for KILL_SWITCH monitoring (default: state)")
    p.add_argument("--repo-root", type=Path, default=None, help="Repository root for KILL_SWITCH monitoring (default: cwd)")
    p.add_argument("--min-overlap", type=float, default=0.25, help="Minimum lexical overlap ratio to flag a candidate (default: 0.25)")
    p.add_argument("--trigger-threshold", type=float, default=0.40, help="Overlap ratio + delta cue required for TRIGGER_CANDIDATE (default: 0.40)")
    p.add_argument("--include-reversed", action="store_true", help="Also scan positions already marked reversed in revisions.jsonl")
    p.add_argument(
        "--exit-on-trigger",
        action="store_true",
        help="Exit 3 when one or more TRIGGER_CANDIDATE alerts are detected (lexical lead only; never auto-retracts)",
    )
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    return p


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint: `python3 -m frontier.watchdog check-falsifiers ...`."""
    parser = argparse.ArgumentParser(prog="python3 -m frontier.watchdog")
    subs = parser.add_subparsers(dest="command", required=True)
    register_watchdog_subparser(subs)
    args = parser.parse_args(argv)

    if args.command == "check-falsifiers":
        if args.feed_dir is None and args.search_backend is None and not args.monitor_id:
            msg = "Specify at least one of --feed-dir, --search-backend, or --monitor-id"
            if args.json:
                print(json.dumps({"ok": False, "error": msg}, indent=2, sort_keys=True))
            else:
                print(f"CHECK-FALSIFIERS ERROR: {msg}")
            return 2
        try:
            approved_q = _load_approved_queries_file(args.approved_queries) if args.approved_queries is not None else None
            search_backend_obj: SearchBackend | None = None
            monitor_backend_obj: KeenableAirlockBackend | None = None
            extra_secrets: tuple[str, ...] = ()
            root = resolve_trusted_root(args.repo_root or Path.cwd())
            if args.search_backend is not None or args.monitor_id:
                backend_kind = "google-grounding" if args.search_backend == "google" else (args.search_backend or "keenable-airlock")
                cfg_state = resolve_trusted_root(args.state_dir) if args.state_dir.is_absolute() else (root / args.state_dir)
                cfg_root = root if cfg_state.is_relative_to(root) else cfg_state.parent
                env_file_path = resolve_trusted_root(args.env_file) if args.env_file is not None else None
                cfg = FrontierConfig.load(
                    workspace_root=cfg_root,
                    env_file=env_file_path,
                    backend="mock",
                    search_backend="keenable-airlock" if backend_kind == "keenable-public" else backend_kind,
                    state_dir=cfg_state,
                )
                extra_secrets = tuple(s for s in (cfg.keenable_api_key, cfg.gemini_api_key) if s)
                ks = KillSwitch(cfg.state_dir, root)
                wd_run_id = f"watchdog-{uuid4().hex[:12]}"
                pricing = cfg.pricing or (
                    default_pricing_for_model(cfg.model)
                    if backend_kind == "google-grounding"
                    else ModelPricing(0, 0, 0, 0)
                )
                budget = BudgetController(
                    cfg.state_dir,
                    wd_run_id,
                    cfg.max_run_cost_usd,
                    cfg.max_total_cost_usd,
                    cfg.max_run_tokens,
                    cfg.max_llm_calls,
                    pricing,
                    use_model_schedule=(cfg.pricing is None and backend_kind == "google-grounding"),
                )
                if args.search_backend is not None:
                    if backend_kind == "keenable-public":
                        search_backend_obj = KeenableAirlockBackend(
                            api_key="", allow_public_fallback=True, budget=budget, killswitch=ks,
                        )
                    else:
                        search_backend_obj = create_search_backend(
                            backend_kind,
                            keenable_api_key=cfg.keenable_api_key,
                            gemini_api_key=cfg.gemini_api_key,
                            model=cfg.model,
                            killswitch=ks,
                            budget=budget,
                        )
                if args.monitor_id:
                    if isinstance(search_backend_obj, KeenableAirlockBackend) and search_backend_obj.tier == "keyed":
                        monitor_backend_obj = search_backend_obj
                    else:
                        monitor_backend_obj = KeenableAirlockBackend(
                            api_key=cfg.keenable_api_key or None,
                            env_file=env_file_path,
                            workspace_root=cfg_root,
                            allow_public_fallback=False,
                            budget=budget,
                            killswitch=ks,
                        )

            report = run_check_falsifiers(
                memory_dir=args.memory_dir,
                feed_dir=args.feed_dir,
                search_backend=search_backend_obj,
                approved_queries=approved_q,
                monitor_id=args.monitor_id,
                monitor_backend=monitor_backend_obj,
                extra_secrets=extra_secrets,
                state_dir=args.state_dir,
                repo_root=args.repo_root or Path.cwd(),
                min_overlap=args.min_overlap,
                trigger_threshold=args.trigger_threshold,
                include_reversed=args.include_reversed,
            )
        except KillSwitchTripped as exc:
            msg = redact_secrets(str(exc))
            if args.json:
                print(json.dumps({"ok": False, "status": "KILLED", "error": msg}, indent=2, sort_keys=True))
            else:
                print(f"CHECK-FALSIFIERS KILLED: {msg}")
            return 130
        except BudgetExceededError as exc:
            msg = redact_secrets(str(exc))
            if args.json:
                print(json.dumps({"ok": False, "status": "BUDGET_EXCEEDED", "error": msg}, indent=2, sort_keys=True))
            else:
                print(f"CHECK-FALSIFIERS BUDGET_EXCEEDED: {msg}")
            return 42
        except OfflineNetworkBlockedError:
            raise
        except (ValueError, OSError, MemoryIntegrityError, AirlockViolation, FirewallBlocked, RuntimeError) as exc:
            msg = redact_secrets(str(exc))
            if args.json:
                print(json.dumps({"ok": False, "error": msg}, indent=2, sort_keys=True))
            else:
                print(f"CHECK-FALSIFIERS ERROR: {msg}")
            return 1

        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(
                f"CHECK-FALSIFIERS · checked={report['positions_checked']} · "
                f"triggers={report['trigger_candidates']} · watch={report['watch_count']} · "
                f"blocked={report['blocked_predicates']} · search_errors={report['search_errors']} · "
                f"quarantined_feed={len(report['quarantined_feed_sources'])}"
            )
            for alert in report["alerts"]:
                print(
                    f"  [{alert['status']}] {alert['run_id']} ({alert['topic']}) · "
                    f"query={alert['predicate']['query_text']!r} · cov={alert['best_coverage']:.2f}"
                )
        return 3 if (args.exit_on_trigger and report["trigger_candidates"] > 0) else 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
