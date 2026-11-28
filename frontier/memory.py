"""Append-only, hash-chained Editorial Memory & Mind Map (pure stdlib, fail-closed)."""

import hashlib
import html
import math
import os
import re
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from frontier._files import (
    assert_non_symlink_dir,
    atomic_write,
    canonical_json,
    directory_fd,
    file_lock,
    read_file,
    strict_json,
)
from frontier.config import BEATS
from frontier.freshness import normalize_as_of_utc
from frontier.safety.audit import GENESIS, redact_secrets
from frontier.safety.discourse import KNOWN_TRANSFORMATIONS
from frontier.safety.guardrails import (
    contains_private_leak,
    contains_sensitive_or_canary_tokens,
    inspect_untrusted_text,
    is_invisible_char,
)

_RUN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ACTIVE_MARKDOWN_RE = re.compile(r"(?is)<[^>]*>|!?\[[^\]]*\]\s*\(|!\[|^\s*\[[^\]]+\]:", re.M)
_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9'-]{2,}")
_MAX_MEMORY_BYTES = 8 * 1024 * 1024
_MAX_MEMORY_RECORDS = 5000
_VALID_SHIFTS = frozenset({"held", "refined", "reversed"})
_VALID_BEATS = frozenset(b for b in BEATS if b != "auto")
_STOPWORDS = frozenset({
    "the", "and", "for", "that", "with", "from", "this", "have", "were", "been",
    "into", "over", "under", "about", "their", "there", "which", "while", "where",
    "when", "what", "should", "would", "could", "after", "before", "between", "more",
    "than", "only", "does", "also", "other", "such", "some", "most", "each", "they",
    "them", "then", "will", "not", "but", "are", "was", "its", "can", "may", "must",
    "claim", "record", "source", "sources", "evidence", "thesis", "editorial", "run",
    "report", "reports", "study", "analysis", "review", "note", "notes", "based",
})
_REVERSAL_CUES = re.compile(
    r"\b(?:overturns?|revers(?:e[sd]?|ing)|refut(?:e[sd]?|ing)|falsif(?:y|ies|ied)|"
    r"abandon(?:s|ed|ing)?|reject(?:s|ed|ing)?|no\s+longer|prior\s+view\s+(?:fails?|wrong)|"
    r"contradict(?:s|ed|ing)|disprov(?:e[sd]?|ing))\b",
    re.I,
)
_NEGATION_RE = re.compile(
    r"\b(?:not|never|no|cannot|can't|won't|don't|doesn't|didn't|shouldn't|fail(?:s|ed)?|without)\b",
    re.I,
)


class MemoryIntegrityError(ValueError):
    """Raised fail-closed when editorial memory fails hash-chain, schema, or safety verification."""


@dataclass(frozen=True)
class MemoryPosition:
    seq: int
    prev_hash: str
    entry_hash: str
    run_id: str
    as_of_utc: str
    beat: str
    topic: str
    title: str
    thesis: str
    key_evidence_hashes: tuple[str, ...]
    falsifier: str
    concepts: tuple[str, ...]

    def as_dict(self) -> dict:
        return {
            "seq": self.seq,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "run_id": self.run_id,
            "as_of_utc": self.as_of_utc,
            "beat": self.beat,
            "topic": self.topic,
            "title": self.title,
            "thesis": self.thesis,
            "key_evidence_hashes": list(self.key_evidence_hashes),
            "falsifier": self.falsifier,
            "concepts": list(self.concepts),
        }


@dataclass(frozen=True, slots=True)
class PriorReview:
    """Validated Stage-3 review of a prior editorial memory position (M11 §4.2)."""

    run_id: str
    verdict: str  # must be in _VALID_SHIFTS = {"held", "refined", "reversed"}
    basis_quote_ids: tuple[str, ...]
    what_changed: str


@dataclass(frozen=True)
class MemoryRevision:
    seq: int
    prev_hash: str
    entry_hash: str
    run_id: str
    as_of_utc: str
    prior_run_id: str
    prior_as_of_utc: str
    prior_thesis: str
    new_thesis: str
    shift: str
    similarity: float
    rationale: str
    basis_quote_ids: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        data = {
            "seq": self.seq,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "run_id": self.run_id,
            "as_of_utc": self.as_of_utc,
            "prior_run_id": self.prior_run_id,
            "prior_as_of_utc": self.prior_as_of_utc,
            "prior_thesis": self.prior_thesis,
            "new_thesis": self.new_thesis,
            "shift": self.shift,
            "similarity": self.similarity,
            "rationale": self.rationale,
        }
        if self.basis_quote_ids:
            data["basis_quote_ids"] = list(self.basis_quote_ids)
        return data


@dataclass(frozen=True)
class MemoryRecordResult:
    position: MemoryPosition
    revision: MemoryRevision | None
    mind_map_nodes: int
    mind_map_edges: int


def compute_entry_hash(unsigned: dict) -> str:
    """Compute canonical SHA-256 digest over an unsigned memory ledger entry."""
    return hashlib.sha256(canonical_json(unsigned)).hexdigest()


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _norm_phrase(text: str) -> str:
    """M11 §3.6 + P1 #5 + P2 #4: NFKC+casefold, drop Cf & invisible chars, keep alnum+Mn/Mc, punct -> space."""
    norm = unicodedata.normalize("NFKC", text or "").casefold()
    out: list[str] = []
    for ch in norm:
        cat = unicodedata.category(ch)
        if cat == "Cf" or is_invisible_char(ch):
            continue
        if ch.isalnum() or cat in {"Mn", "Mc"}:
            out.append(ch)
        else:
            out.append(" ")
    return " ".join("".join(out).split())


def is_private_source(src) -> bool:
    """M11 §3.6: Unified private-source predicate shared by evidence hashes & text eligibility."""
    return bool(getattr(src, "private_brief_only", False)) or getattr(src, "source_tier", "free") == "subscription"


def source_memory_eligible(src) -> bool:
    """M11 §3.6 + P2 #15: Known-transformation provenance gate for editorial memory eligibility."""
    status = getattr(src, "status", "")
    findings = getattr(src, "guardrail_findings", ()) or ()
    if status == "CLEAN":
        return not findings
    if status == "SANITIZED":
        transforms = frozenset(getattr(src, "transformations", ()) or ())
        prov_ok = bool(getattr(src, "quote_provenance_verified", False))
        finding_set = {str(f).strip() for f in findings if str(f).strip()}
        if not (finding_set <= {"specimen_defanged"}):
            return False
        return bool(transforms) and transforms <= KNOWN_TRANSFORMATIONS and prov_ok
    return False


def build_private_phrase_needles(phrases: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Normalize private subscription titles/headings (>=12 chars or >=3 words) for leak blocking."""
    result: list[str] = []
    for raw in phrases:
        if not isinstance(raw, str):
            continue
        cleaned = _norm_phrase(raw)
        if not cleaned:
            continue
        if len(cleaned) >= 12 or len(cleaned.split()) >= 3:
            if cleaned not in result:
                result.append(cleaned)
    return tuple(result)


def _contains_private_phrase(text: str, private_phrases: tuple[str, ...]) -> bool:
    if not private_phrases:
        return False
    norm = _norm_phrase(text)
    if not norm:
        return False
    return any(phrase in norm for phrase in private_phrases)


def _validate_text(
    value: object,
    field_name: str,
    *,
    max_len: int,
    private_needles: tuple[tuple[str, ...], tuple[str, ...]] = ((), ()),
    private_phrases: tuple[str, ...] = (),
    error_cls: type[ValueError] = ValueError,
) -> str:
    if not isinstance(value, str):
        raise error_cls(f"Editorial memory field {field_name} must be a string")
    if _has_surrogate(value) or _CONTROL_RE.search(value) or "\n" in value or "\r" in value:
        raise error_cls(f"Editorial memory field {field_name} contains invalid control characters")
    cleaned = " ".join(value.strip().split())
    if not cleaned or len(cleaned) > max_len:
        raise error_cls(f"Editorial memory field {field_name} must be 1–{max_len} characters")
    if contains_sensitive_or_canary_tokens(cleaned) or redact_secrets(cleaned) != cleaned:
        raise error_cls(f"Editorial memory field {field_name} blocked: contains sensitive or canary token")
    if _ACTIVE_MARKDOWN_RE.search(cleaned):
        raise error_cls(f"Editorial memory field {field_name} blocked: contains active HTML or Markdown syntax")
    inspection = inspect_untrusted_text(f"editorial_memory:{field_name}", cleaned)
    if inspection.status == "QUARANTINED":
        raise error_cls(
            f"Editorial memory field {field_name} blocked by guardrail: {', '.join(inspection.findings)}"
        )
    safe = inspection.sanitized_text.strip()
    if not safe or len(safe) > max_len:
        raise error_cls(f"Editorial memory field {field_name} failed sanitization bounds")
    if contains_sensitive_or_canary_tokens(safe) or redact_secrets(safe) != safe:
        raise error_cls(f"Editorial memory field {field_name} blocked: contains sensitive or canary token")
    if _ACTIVE_MARKDOWN_RE.search(safe):
        raise error_cls(f"Editorial memory field {field_name} blocked: contains active HTML or Markdown syntax")
    if (private_needles[0] or private_needles[1]) and contains_private_leak(safe, private_needles):
        raise error_cls(
            f"Editorial memory field {field_name} blocked: leaks verbatim Private-Brief-Only subscription text"
        )
    if _contains_private_phrase(safe, private_phrases):
        raise error_cls(
            f"Editorial memory field {field_name} blocked: leaks Private-Brief-Only title or heading"
        )
    return safe


def _validate_run_id(value: object, field_name: str, *, error_cls: type[ValueError] = ValueError) -> str:
    if not isinstance(value, str) or not _RUN_ID_RE.fullmatch(value):
        raise error_cls(f"Editorial memory field {field_name} must be a valid run ID")
    if contains_sensitive_or_canary_tokens(value) or redact_secrets(value) != value:
        raise error_cls(f"Editorial memory field {field_name} blocked: contains sensitive or canary token")
    return value


def _validate_timestamp(value: object, field_name: str, *, error_cls: type[ValueError] = ValueError) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise error_cls(f"Editorial memory field {field_name} must be a non-empty ISO-8601 UTC string")
    if _has_surrogate(value) or _CONTROL_RE.search(value) or "\n" in value or "\r" in value:
        raise error_cls(f"Editorial memory field {field_name} contains invalid control characters")
    try:
        return normalize_as_of_utc(value)
    except (ValueError, TypeError, AttributeError):
        raise error_cls(f"Invalid {field_name} in editorial memory") from None


def _validate_hashes(
    hashes: object, *, error_cls: type[ValueError] = ValueError,
) -> tuple[str, ...]:
    if not isinstance(hashes, (list, tuple)) or len(hashes) > 32:
        raise error_cls("Editorial memory key_evidence_hashes must be a sequence of <=32 SHA-256 digests")
    cleaned: list[str] = []
    for digest in hashes:
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise error_cls("Editorial memory key_evidence_hashes must contain 64-hex SHA-256 digests")
        if digest not in cleaned:
            cleaned.append(digest)
    return tuple(cleaned)


def _tokenize(text: str) -> list[str]:
    return [
        tok for tok in (m.group(0).casefold() for m in _WORD_RE.finditer(text or ""))
        if tok not in _STOPWORDS and not tok.isdigit()
    ]


def _extract_concepts(topic: str, title: str, thesis: str, *, max_concepts: int = 8) -> tuple[str, ...]:
    counts = Counter(_tokenize(f"{topic} {topic} {title} {thesis}"))
    ranked = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    concepts = [tok for tok, _ in ranked if 4 <= len(tok) <= 64][:max_concepts]
    return tuple(concepts)


def _bm25_similarity_scores(corpus_tokens: list[list[str]], query_tokens: list[str]) -> list[float]:
    n_docs = len(corpus_tokens)
    if not n_docs or not query_tokens:
        return [0.0] * n_docs
    df: Counter[str] = Counter()
    for doc in corpus_tokens:
        df.update(set(doc))
    avgdl = sum(len(doc) for doc in corpus_tokens) / max(1, n_docs)
    q_terms = list(dict.fromkeys(query_tokens))
    k1, b = 1.5, 0.75
    scores: list[float] = []
    for doc in corpus_tokens:
        tf = Counter(doc)
        dl = len(doc)
        score = 0.0
        for term in q_terms:
            freq = tf.get(term, 0)
            if not freq:
                continue
            idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
            denom = freq + k1 * (1.0 - b + b * dl / max(1.0, avgdl))
            score += idf * (freq * (k1 + 1.0)) / denom
        scores.append(score)
    return scores


def _token_jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def _classify_shift(prior_thesis: str, new_thesis: str) -> str:
    p_tokens = set(_tokenize(prior_thesis))
    n_tokens = set(_tokenize(new_thesis))
    jaccard = _token_jaccard(p_tokens, n_tokens)
    p_neg = bool(_NEGATION_RE.search(prior_thesis))
    n_neg = bool(_NEGATION_RE.search(new_thesis))
    if _REVERSAL_CUES.search(new_thesis) or (p_neg != n_neg and jaccard >= 0.35):
        return "reversed"
    if jaccard >= 0.72 and p_neg == n_neg:
        return "held"
    return "refined"


def _md_escape(text: str) -> str:
    return re.sub(r"([\\`#*!\[\]|_])", r"\\\1", html.escape(text, quote=False))


def _build_mind_map(positions: list[MemoryPosition], revisions: list[MemoryRevision]) -> dict:
    nodes_map: dict[str, dict] = {}
    edges_map: dict[tuple[str, str, str], set[str]] = defaultdict(set)

    def _add_node(node_id: str, label: str, kind: str, beat: str, run_id: str) -> None:
        if node_id not in nodes_map:
            nodes_map[node_id] = {
                "id": node_id,
                "label": label,
                "kind": kind,
                "beats": set(),
                "run_ids": set(),
                "count": 0,
            }
        entry = nodes_map[node_id]
        entry["beats"].add(beat)
        entry["run_ids"].add(run_id)
        entry["count"] += 1

    for pos in positions:
        beat_id = f"beat:{pos.beat}"
        pos_id = f"run:{pos.run_id}"
        _add_node(beat_id, pos.beat, "beat", pos.beat, pos.run_id)
        _add_node(pos_id, pos.title, "position", pos.beat, pos.run_id)
        edges_map[(pos_id, beat_id, "on_beat")].add(pos.run_id)
        concepts = list(pos.concepts)
        for concept in concepts:
            c_id = f"concept:{concept}"
            _add_node(c_id, concept, "concept", pos.beat, pos.run_id)
            edges_map[(pos_id, c_id, "covers_concept")].add(pos.run_id)
            edges_map[(c_id, beat_id, "appears_in_beat")].add(pos.run_id)
        for idx, left in enumerate(concepts):
            for right in concepts[idx + 1:]:
                src, dst = (
                    (f"concept:{left}", f"concept:{right}")
                    if left < right else (f"concept:{right}", f"concept:{left}")
                )
                edges_map[(src, dst, "co_occurs")].add(pos.run_id)

    for rev in revisions:
        edges_map[(f"run:{rev.run_id}", f"run:{rev.prior_run_id}", f"revision_{rev.shift}")].add(rev.run_id)

    nodes = [
        {
            "id": node["id"],
            "label": node["label"],
            "kind": node["kind"],
            "beats": sorted(node["beats"]),
            "run_ids": sorted(node["run_ids"]),
            "count": node["count"],
        }
        for _, node in sorted(nodes_map.items())
    ]
    edges = [
        {
            "source": src,
            "target": dst,
            "relation": rel,
            "run_ids": sorted(rids),
            "weight": len(rids),
        }
        for (src, dst, rel), rids in sorted(edges_map.items())
    ]
    unsigned_graph = {
        "schema_version": 1,
        "positions_count": len(positions),
        "revisions_count": len(revisions),
        "positions_head_hash": positions[-1].entry_hash if positions else GENESIS,
        "revisions_head_hash": revisions[-1].entry_hash if revisions else GENESIS,
        "nodes": nodes,
        "edges": edges,
    }
    return {
        **unsigned_graph,
        "graph_sha256": hashlib.sha256(canonical_json(unsigned_graph)).hexdigest(),
    }


def _render_mind_map_md(graph: dict, positions: list[MemoryPosition], revisions: list[MemoryRevision]) -> str:
    lines = [
        "# Editorial Mind Map",
        "",
        f"- Positions recorded: {graph['positions_count']}",
        f"- View revisions recorded: {graph['revisions_count']}",
        f"- Graph nodes: {len(graph['nodes'])} · Graph edges: {len(graph['edges'])}",
        f"- Graph SHA-256: `{graph['graph_sha256']}`",
        "",
        "## Cross-Beat Concepts",
        "",
    ]
    concept_nodes = [n for n in graph["nodes"] if n["kind"] == "concept"]
    if concept_nodes:
        for node in sorted(concept_nodes, key=lambda item: (-len(item["beats"]), -item["count"], item["label"]))[:40]:
            beats = ", ".join(node["beats"])
            lines.append(
                f"- **{_md_escape(node['label'])}** ({node['count']} run(s) · beats: {_md_escape(beats)})"
            )
    else:
        lines.append("- None recorded yet.")

    lines.extend(["", "## Positions Ledger", ""])
    if positions:
        for pos in positions:
            lines.append(
                f"- `{pos.run_id}` ({pos.as_of_utc} · {_md_escape(pos.beat)}): "
                f"**{_md_escape(pos.title)}** — {_md_escape(pos.thesis)}"
            )
    else:
        lines.append("- None recorded yet.")

    lines.extend(["", "## View Shifts (Held / Refined / Reversed)", ""])
    if revisions:
        for rev in revisions:
            lines.append(
                f"- `{rev.run_id}` vs `{rev.prior_run_id}` (**{rev.shift}**, similarity {rev.similarity:.2f}): "
                f"{_md_escape(rev.rationale)}"
            )
    else:
        lines.append("- None recorded yet.")
    lines.append("")
    return "\n".join(lines)


class EditorialMemory:
    """Confined, hash-chained editorial memory store with read+write anti-poisoning validation."""

    def __init__(self, memory_dir: Path):
        self.root = assert_non_symlink_dir(Path(memory_dir))
        self.positions_path = self.root / "positions.jsonl"
        self.revisions_path = self.root / "revisions.jsonl"
        self.mind_map_json_path = self.root / "mind_map.json"
        self.mind_map_md_path = self.root / "mind_map.md"
        self.lock_path = self.root / ".memory.lock"

    def _read_bounded_bytes(self, path: Path) -> bytes | None:
        try:
            with read_file(path) as handle:
                raw = handle.read(_MAX_MEMORY_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise MemoryIntegrityError(f"Failed to read confined memory file {path.name}: {error}") from None
        if len(raw) > _MAX_MEMORY_BYTES:
            raise MemoryIntegrityError(f"Memory file {path.name} exceeds {_MAX_MEMORY_BYTES} bytes")
        return raw

    def _parse_jsonl(self, path: Path, raw: bytes | None) -> list[dict]:
        if raw is None:
            return []
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise MemoryIntegrityError(f"Memory file {path.name} is not valid UTF-8") from None
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) > _MAX_MEMORY_RECORDS:
            raise MemoryIntegrityError(f"Memory file {path.name} exceeds {_MAX_MEMORY_RECORDS} records")
        entries: list[dict] = []
        for idx, line in enumerate(lines, 1):
            try:
                parsed = strict_json(line)
            except (ValueError, RecursionError):
                raise MemoryIntegrityError(f"Invalid JSON in {path.name} at line {idx}") from None
            if not isinstance(parsed, dict):
                raise MemoryIntegrityError(f"Expected JSON object in {path.name} at line {idx}")
            entries.append(parsed)
        return entries

    def _verify_position_entry(self, entry: dict, expected_seq: int, expected_prev: str) -> MemoryPosition:
        expected_keys = {
            "seq", "prev_hash", "entry_hash", "run_id", "as_of_utc", "beat",
            "topic", "title", "thesis", "key_evidence_hashes", "falsifier", "concepts",
        }
        if set(entry.keys()) != expected_keys:
            raise MemoryIntegrityError("Unexpected or missing fields in positions.jsonl")
        if type(entry["seq"]) is not int or entry["seq"] != expected_seq or entry["prev_hash"] != expected_prev:
            raise MemoryIntegrityError("Hash-chain sequence or prev_hash mismatch in positions.jsonl")
        recorded_hash = entry["entry_hash"]
        if not isinstance(recorded_hash, str) or not _SHA256_RE.fullmatch(recorded_hash):
            raise MemoryIntegrityError("Invalid entry_hash in positions.jsonl")
        unsigned = {k: v for k, v in entry.items() if k != "entry_hash"}
        try:
            computed = compute_entry_hash(unsigned)
        except (TypeError, ValueError, OverflowError):
            raise MemoryIntegrityError("Unserializable entry in positions.jsonl") from None
        if computed != recorded_hash:
            raise MemoryIntegrityError("Entry SHA-256 mismatch in positions.jsonl")
        run_id = _validate_run_id(entry["run_id"], "run_id", error_cls=MemoryIntegrityError)
        as_of = _validate_timestamp(entry["as_of_utc"], "as_of_utc", error_cls=MemoryIntegrityError)
        beat = entry["beat"]
        if not isinstance(beat, str) or beat not in _VALID_BEATS:
            raise MemoryIntegrityError("Invalid beat in positions.jsonl")
        topic = _validate_text(entry["topic"], "topic", max_len=500, error_cls=MemoryIntegrityError)
        title = _validate_text(entry["title"], "title", max_len=200, error_cls=MemoryIntegrityError)
        thesis = _validate_text(entry["thesis"], "thesis", max_len=1000, error_cls=MemoryIntegrityError)
        falsifier = _validate_text(entry["falsifier"], "falsifier", max_len=1000, error_cls=MemoryIntegrityError)
        hashes = _validate_hashes(entry["key_evidence_hashes"], error_cls=MemoryIntegrityError)
        raw_concepts = entry["concepts"]
        if not isinstance(raw_concepts, list) or len(raw_concepts) > 16:
            raise MemoryIntegrityError("Invalid concepts list in positions.jsonl")
        concepts = tuple(
            _validate_text(c, "concept", max_len=64, error_cls=MemoryIntegrityError)
            for c in raw_concepts
        )
        return MemoryPosition(
            seq=expected_seq,
            prev_hash=expected_prev,
            entry_hash=recorded_hash,
            run_id=run_id,
            as_of_utc=as_of,
            beat=beat,
            topic=topic,
            title=title,
            thesis=thesis,
            key_evidence_hashes=hashes,
            falsifier=falsifier,
            concepts=concepts,
        )

    def _verify_revision_entry(self, entry: dict, expected_seq: int, expected_prev: str) -> MemoryRevision:
        required_keys = {
            "seq", "prev_hash", "entry_hash", "run_id", "as_of_utc", "prior_run_id",
            "prior_as_of_utc", "prior_thesis", "new_thesis", "shift", "similarity", "rationale",
        }
        entry_keys = set(entry.keys())
        if not (required_keys <= entry_keys <= (required_keys | {"basis_quote_ids"})):
            raise MemoryIntegrityError("Unexpected or missing fields in revisions.jsonl")
        if type(entry["seq"]) is not int or entry["seq"] != expected_seq or entry["prev_hash"] != expected_prev:
            raise MemoryIntegrityError("Hash-chain sequence or prev_hash mismatch in revisions.jsonl")
        recorded_hash = entry["entry_hash"]
        if not isinstance(recorded_hash, str) or not _SHA256_RE.fullmatch(recorded_hash):
            raise MemoryIntegrityError("Invalid entry_hash in revisions.jsonl")
        unsigned = {k: v for k, v in entry.items() if k != "entry_hash"}
        try:
            computed = compute_entry_hash(unsigned)
        except (TypeError, ValueError, OverflowError):
            raise MemoryIntegrityError("Unserializable entry in revisions.jsonl") from None
        if computed != recorded_hash:
            raise MemoryIntegrityError("Entry SHA-256 mismatch in revisions.jsonl")
        run_id = _validate_run_id(entry["run_id"], "run_id", error_cls=MemoryIntegrityError)
        prior_run_id = _validate_run_id(entry["prior_run_id"], "prior_run_id", error_cls=MemoryIntegrityError)
        as_of = _validate_timestamp(entry["as_of_utc"], "as_of_utc", error_cls=MemoryIntegrityError)
        prior_as_of = _validate_timestamp(entry["prior_as_of_utc"], "prior_as_of_utc", error_cls=MemoryIntegrityError)
        shift = entry["shift"]
        if not isinstance(shift, str) or shift not in _VALID_SHIFTS:
            raise MemoryIntegrityError("Invalid shift in revisions.jsonl")
        sim = entry["similarity"]
        if type(sim) not in {int, float} or isinstance(sim, bool):
            raise MemoryIntegrityError("Invalid similarity type in revisions.jsonl")
        if isinstance(sim, float) and not math.isfinite(sim):
            raise MemoryIntegrityError("Non-finite similarity in revisions.jsonl")
        if not 0 <= sim <= 1:
            raise MemoryIntegrityError("Similarity out of [0, 1] range in revisions.jsonl")
        sim_float = round(float(sim), 4)
        prior_thesis = _validate_text(entry["prior_thesis"], "prior_thesis", max_len=1000, error_cls=MemoryIntegrityError)
        new_thesis = _validate_text(entry["new_thesis"], "new_thesis", max_len=1000, error_cls=MemoryIntegrityError)
        rationale = _validate_text(entry["rationale"], "rationale", max_len=1000, error_cls=MemoryIntegrityError)
        basis_quote_ids: tuple[str, ...] = ()
        if "basis_quote_ids" in entry:
            raw_bq = entry["basis_quote_ids"]
            if not isinstance(raw_bq, list) or not (1 <= len(raw_bq) <= 16):
                raise MemoryIntegrityError("Invalid basis_quote_ids in revisions.jsonl")
            cleaned_bq: list[str] = []
            for qid in raw_bq:
                q_str = _validate_text(qid, "basis_quote_id", max_len=64, error_cls=MemoryIntegrityError)
                if q_str not in cleaned_bq:
                    cleaned_bq.append(q_str)
            basis_quote_ids = tuple(cleaned_bq)
        return MemoryRevision(
            seq=expected_seq,
            prev_hash=expected_prev,
            entry_hash=recorded_hash,
            run_id=run_id,
            as_of_utc=as_of,
            prior_run_id=prior_run_id,
            prior_as_of_utc=prior_as_of,
            prior_thesis=prior_thesis,
            new_thesis=new_thesis,
            shift=shift,
            similarity=sim_float,
            rationale=rationale,
            basis_quote_ids=basis_quote_ids,
        )

    def _verify_all_unlocked(
        self,
    ) -> tuple[list[MemoryPosition], list[MemoryRevision], dict, bytes | None, bytes | None, bytes | None, bytes | None]:
        assert_non_symlink_dir(self.root)
        pos_raw = self._read_bounded_bytes(self.positions_path)
        rev_raw = self._read_bounded_bytes(self.revisions_path)
        mm_json_raw = self._read_bounded_bytes(self.mind_map_json_path)
        mm_md_raw = self._read_bounded_bytes(self.mind_map_md_path)

        pos_entries = self._parse_jsonl(self.positions_path, pos_raw)
        prev = GENESIS
        positions: list[MemoryPosition] = []
        pos_by_id: dict[str, MemoryPosition] = {}
        for idx, entry in enumerate(pos_entries, 1):
            pos = self._verify_position_entry(entry, idx, prev)
            if pos.run_id in pos_by_id:
                raise MemoryIntegrityError("Duplicate run_id in positions.jsonl")
            pos_by_id[pos.run_id] = pos
            positions.append(pos)
            prev = pos.entry_hash

        rev_entries = self._parse_jsonl(self.revisions_path, rev_raw)
        prev_rev = GENESIS
        revisions: list[MemoryRevision] = []
        for idx, entry in enumerate(rev_entries, 1):
            rev = self._verify_revision_entry(entry, idx, prev_rev)
            cur_pos = pos_by_id.get(rev.run_id)
            prior_pos = pos_by_id.get(rev.prior_run_id)
            if cur_pos is None or prior_pos is None or prior_pos.seq >= cur_pos.seq:
                raise MemoryIntegrityError("Revision references unknown or out-of-order position")
            if (rev.as_of_utc != cur_pos.as_of_utc or rev.prior_as_of_utc != prior_pos.as_of_utc
                    or rev.prior_thesis != prior_pos.thesis or rev.new_thesis != cur_pos.thesis):
                raise MemoryIntegrityError("Revision fields do not match positions.jsonl")
            revisions.append(rev)
            prev_rev = rev.entry_hash

        expected_graph = _build_mind_map(positions, revisions)
        expected_md = _render_mind_map_md(expected_graph, positions, revisions).encode("utf-8")

        has_any_artifact = any(raw is not None for raw in (pos_raw, rev_raw, mm_json_raw, mm_md_raw))
        if has_any_artifact:
            if mm_json_raw is None or mm_md_raw is None:
                raise MemoryIntegrityError("Missing mind_map.json or mind_map.md alongside memory ledgers")
            try:
                stored_graph = strict_json(mm_json_raw)
            except (ValueError, RecursionError, UnicodeDecodeError):
                raise MemoryIntegrityError("Invalid JSON in mind_map.json") from None
            if not isinstance(stored_graph, dict):
                raise MemoryIntegrityError("mind_map.json must be a JSON object")
            recorded_graph_sha = stored_graph.get("graph_sha256")
            if not isinstance(recorded_graph_sha, str) or not _SHA256_RE.fullmatch(recorded_graph_sha):
                raise MemoryIntegrityError("Invalid graph_sha256 in mind_map.json")
            unsigned_stored = {k: v for k, v in stored_graph.items() if k != "graph_sha256"}
            try:
                computed_stored_sha = hashlib.sha256(canonical_json(unsigned_stored)).hexdigest()
            except (TypeError, ValueError, OverflowError):
                raise MemoryIntegrityError("Unserializable mind_map.json") from None
            if computed_stored_sha != recorded_graph_sha or stored_graph != expected_graph:
                raise MemoryIntegrityError("mind_map.json does not match verified ledgers")
            if mm_md_raw != expected_md:
                raise MemoryIntegrityError("mind_map.md does not match verified mind_map.json")

        return positions, revisions, expected_graph, pos_raw, rev_raw, mm_json_raw, mm_md_raw

    def _verify_all(self) -> tuple[list[MemoryPosition], list[MemoryRevision], dict]:
        assert_non_symlink_dir(self.root)
        if not self.root.exists():
            return [], [], _build_mind_map([], [])
        with file_lock(self.lock_path):
            positions, revisions, graph, _, _, _, _ = self._verify_all_unlocked()
            return positions, revisions, graph

    def load_positions(self) -> list[MemoryPosition]:
        positions, _, _ = self._verify_all()
        return positions

    def load_revisions(self) -> list[MemoryRevision]:
        _, revisions, _ = self._verify_all()
        return revisions

    def _rank_relevant(
        self,
        positions: list[MemoryPosition],
        query_text: str,
        *,
        beat: str | None = None,
        top_k: int = 3,
    ) -> list[dict]:
        if not positions or top_k <= 0:
            return []
        q_tokens = _tokenize(query_text)
        docs = [_tokenize(f"{p.topic} {p.title} {p.thesis} {' '.join(p.concepts)}") for p in positions]
        scores = _bm25_similarity_scores(docs, q_tokens)
        ranked: list[tuple[float, int, MemoryPosition]] = []
        for idx, pos in enumerate(positions):
            score = scores[idx]
            if beat and beat != "auto" and pos.beat == beat:
                score += 0.15
            if score > 0.0:
                ranked.append((score, pos.seq, pos))
        ranked.sort(key=lambda item: (-item[0], -item[1]))
        return [
            {
                "run_id": pos.run_id,
                "as_of_utc": pos.as_of_utc,
                "beat": pos.beat,
                "topic": pos.topic,
                "title": pos.title,
                "thesis": pos.thesis,
                "falsifier": pos.falsifier,
                "key_evidence_hashes": list(pos.key_evidence_hashes),
            }
            for _, _, pos in ranked[:top_k]
        ]

    def retrieve_relevant(
        self,
        query_text: str,
        *,
        beat: str | None = None,
        top_k: int = 3,
    ) -> list[dict]:
        """Retrieve up to top_k verified prior positions matching query_text (read-verified fail-closed)."""
        positions, _, _ = self._verify_all()
        return self._rank_relevant(positions, query_text, beat=beat, top_k=top_k)

    def preflight_and_retrieve(
        self,
        query_text: str,
        *,
        run_id: str,
        beat: str | None = None,
        top_k: int = 3,
    ) -> list[dict]:
        """Verify all ledgers/maps and reject duplicate run_id BEFORE spending LLM calls."""
        clean_run_id = _validate_run_id(run_id, "run_id")
        positions, _, _ = self._verify_all()
        if any(p.run_id == clean_run_id for p in positions):
            raise ValueError(f"Position for run_id {clean_run_id} already recorded in editorial memory")
        return self._rank_relevant(positions, query_text, beat=beat, top_k=top_k)

    @staticmethod
    def quote_is_clean(text: str) -> bool:
        """M11 §3.6: Strict quote cleanliness check — empty returns False; must be CLEAN & unchanged."""
        if not isinstance(text, str) or not text.strip():
            return False
        if contains_sensitive_or_canary_tokens(text) or redact_secrets(text) != text:
            return False
        res = inspect_untrusted_text("editorial_memory:quote_check", text, strict=True)
        return res.status == "CLEAN" and res.sanitized_text == text

    @staticmethod
    def validate_review_text(
        text: str,
        *,
        private_needles: tuple[tuple[str, ...], tuple[str, ...]] = ((), ()),
        private_phrases: tuple[str, ...] = (),
    ) -> str:
        """P2 #19: Full commit-time validation (incl. private needles/phrases) for Stage-3 what_changed."""
        return _validate_text(
            text,
            "what_changed",
            max_len=1000,
            private_needles=private_needles,
            private_phrases=private_phrases,
        )

    @staticmethod
    def validate_candidate(
        *,
        run_id: str,
        as_of_utc: str,
        beat: str,
        topic: str,
        title: str,
        thesis: str,
        key_evidence_hashes: tuple[str, ...] | list[str],
        falsifier: str,
        private_needles: tuple[tuple[str, ...], tuple[str, ...]] = ((), ()),
        private_phrases: tuple[str, ...] = (),
    ) -> dict:
        """Validate all candidate fields (including concepts) fail-closed before sealing or writing."""
        clean_run_id = _validate_run_id(run_id, "run_id")
        clean_as_of = _validate_timestamp(as_of_utc, "as_of_utc")
        clean_beat = beat if beat in _VALID_BEATS else "general"
        clean_topic = _validate_text(
            topic, "topic", max_len=500, private_needles=private_needles, private_phrases=private_phrases,
        )
        clean_title = _validate_text(
            title, "title", max_len=200, private_needles=private_needles, private_phrases=private_phrases,
        )
        clean_thesis = _validate_text(
            thesis, "thesis", max_len=1000, private_needles=private_needles, private_phrases=private_phrases,
        )
        clean_falsifier = _validate_text(
            falsifier, "falsifier", max_len=1000, private_needles=private_needles, private_phrases=private_phrases,
        )
        clean_hashes = _validate_hashes(key_evidence_hashes)
        raw_concepts = _extract_concepts(clean_topic, clean_title, clean_thesis)
        concepts = tuple(
            _validate_text(
                c, "concept", max_len=64, private_needles=private_needles, private_phrases=private_phrases,
            )
            for c in raw_concepts
        )
        return {
            "run_id": clean_run_id,
            "as_of_utc": clean_as_of,
            "beat": clean_beat,
            "topic": clean_topic,
            "title": clean_title,
            "thesis": clean_thesis,
            "key_evidence_hashes": clean_hashes,
            "falsifier": clean_falsifier,
            "concepts": concepts,
        }

    def record_position(
        self,
        *,
        run_id: str,
        as_of_utc: str,
        beat: str,
        topic: str,
        title: str,
        thesis: str,
        key_evidence_hashes: tuple[str, ...] | list[str],
        falsifier: str,
        private_needles: tuple[tuple[str, ...], tuple[str, ...]] = ((), ()),
        private_phrases: tuple[str, ...] = (),
        kill_check: Callable[[], None] | None = None,
        review: PriorReview | None = None,
        reviews: tuple[PriorReview, ...] | list[PriorReview] = (),
        allow_heuristic_revision: bool = True,
    ) -> MemoryRecordResult:
        """Atomically append a verified position, compute any view revision, and refresh mind_map."""
        clean = self.validate_candidate(
            run_id=run_id,
            as_of_utc=as_of_utc,
            beat=beat,
            topic=topic,
            title=title,
            thesis=thesis,
            key_evidence_hashes=key_evidence_hashes,
            falsifier=falsifier,
            private_needles=private_needles,
            private_phrases=private_phrases,
        )
        assert_non_symlink_dir(self.root)
        with file_lock(self.lock_path):
            positions, revisions, _, pos_raw, rev_raw, mm_json_raw, mm_md_raw = self._verify_all_unlocked()
            if any(p.run_id == clean["run_id"] for p in positions):
                raise ValueError(f"Position for run_id {clean['run_id']} already recorded in editorial memory")

            prev_pos_hash = positions[-1].entry_hash if positions else GENESIS
            next_pos_seq = len(positions) + 1
            unsigned_pos = {
                "seq": next_pos_seq,
                "prev_hash": prev_pos_hash,
                "run_id": clean["run_id"],
                "as_of_utc": clean["as_of_utc"],
                "beat": clean["beat"],
                "topic": clean["topic"],
                "title": clean["title"],
                "thesis": clean["thesis"],
                "key_evidence_hashes": list(clean["key_evidence_hashes"]),
                "falsifier": clean["falsifier"],
                "concepts": list(clean["concepts"]),
            }
            pos_hash = compute_entry_hash(unsigned_pos)
            new_pos = MemoryPosition(
                seq=next_pos_seq,
                prev_hash=prev_pos_hash,
                entry_hash=pos_hash,
                run_id=clean["run_id"],
                as_of_utc=clean["as_of_utc"],
                beat=clean["beat"],
                topic=clean["topic"],
                title=clean["title"],
                thesis=clean["thesis"],
                key_evidence_hashes=clean["key_evidence_hashes"],
                falsifier=clean["falsifier"],
                concepts=clean["concepts"],
            )

            new_revisions: list[MemoryRevision] = []
            if positions:
                q_set = set(_tokenize(f"{new_pos.topic} {new_pos.title} {new_pos.thesis}"))
                explicit_reviews: list[PriorReview] = list(reviews)
                if review is not None and all(r.run_id != review.run_id for r in explicit_reviews):
                    explicit_reviews.insert(0, review)

                rev_entries_to_build: list[tuple[MemoryPosition, str, float, str, tuple[str, ...]]] = []
                if explicit_reviews:
                    seen_prior_ids: set[str] = set()
                    for rev_item in explicit_reviews:
                        if rev_item.run_id in seen_prior_ids:
                            continue
                        seen_prior_ids.add(rev_item.run_id)
                        if rev_item.verdict not in _VALID_SHIFTS:
                            raise ValueError(f"Invalid prior review verdict {rev_item.verdict!r}")
                        if not rev_item.basis_quote_ids:
                            raise ValueError("Prior review must cite at least one locked basis_quote_id")
                        best_prior = next((p for p in positions if p.run_id == rev_item.run_id), None)
                        if best_prior is None:
                            raise ValueError(f"Prior review references unknown run_id {rev_item.run_id!r}")
                        p_set = set(_tokenize(f"{best_prior.topic} {best_prior.title} {best_prior.thesis}"))
                        best_sim = _token_jaccard(q_set, p_set)
                        basis_qids = tuple(
                            _validate_text(
                                qid, "basis_quote_id", max_len=64,
                                private_needles=private_needles, private_phrases=private_phrases,
                            )
                            for qid in dict.fromkeys(rev_item.basis_quote_ids)
                        )
                        rationale = _validate_text(
                            rev_item.what_changed,
                            "rationale",
                            max_len=1000,
                            private_needles=private_needles,
                            private_phrases=private_phrases,
                        )
                        rev_entries_to_build.append((best_prior, rev_item.verdict, best_sim, rationale, basis_qids))
                elif allow_heuristic_revision:
                    best_prior = None
                    best_sim = 0.0
                    for prior in reversed(positions):
                        p_set = set(_tokenize(f"{prior.topic} {prior.title} {prior.thesis}"))
                        overlap = len(q_set & p_set)
                        containment = overlap / max(1, min(len(q_set), len(p_set)))
                        sim = _token_jaccard(q_set, p_set)
                        if (overlap >= 2 and containment >= 0.22) or sim >= 0.25:
                            if sim > best_sim:
                                best_sim = sim
                                best_prior = prior
                    if best_prior is not None:
                        shift = _classify_shift(best_prior.thesis, new_pos.thesis)
                        rationale = _validate_text(
                            f"Compared run {new_pos.run_id} ({new_pos.beat}, {len(new_pos.key_evidence_hashes)} "
                            f"evidence hash(es)) against prior run {best_prior.run_id} ({best_prior.as_of_utc}); "
                            f"classified view shift as {shift} (overlap {best_sim:.2f}).",
                            "rationale",
                            max_len=1000,
                            private_needles=private_needles,
                            private_phrases=private_phrases,
                        )
                        rev_entries_to_build.append((best_prior, shift, best_sim, rationale, ()))

                prev_rev_hash = revisions[-1].entry_hash if revisions else GENESIS
                next_rev_seq = len(revisions) + 1
                for best_prior, shift, best_sim, rationale, basis_quote_ids in rev_entries_to_build:
                    unsigned_rev = {
                        "seq": next_rev_seq,
                        "prev_hash": prev_rev_hash,
                        "run_id": new_pos.run_id,
                        "as_of_utc": new_pos.as_of_utc,
                        "prior_run_id": best_prior.run_id,
                        "prior_as_of_utc": best_prior.as_of_utc,
                        "prior_thesis": best_prior.thesis,
                        "new_thesis": new_pos.thesis,
                        "shift": shift,
                        "similarity": round(best_sim, 4),
                        "rationale": rationale,
                    }
                    if basis_quote_ids:
                        unsigned_rev["basis_quote_ids"] = list(basis_quote_ids)
                    rev_hash = compute_entry_hash(unsigned_rev)
                    rev_obj = MemoryRevision(
                        seq=next_rev_seq,
                        prev_hash=prev_rev_hash,
                        entry_hash=rev_hash,
                        run_id=new_pos.run_id,
                        as_of_utc=new_pos.as_of_utc,
                        prior_run_id=best_prior.run_id,
                        prior_as_of_utc=best_prior.as_of_utc,
                        prior_thesis=best_prior.thesis,
                        new_thesis=new_pos.thesis,
                        shift=shift,
                        similarity=round(best_sim, 4),
                        rationale=rationale,
                        basis_quote_ids=basis_quote_ids,
                    )
                    new_revisions.append(rev_obj)
                    prev_rev_hash = rev_hash
                    next_rev_seq += 1

            new_revision = new_revisions[0] if new_revisions else None

            # Re-validate prior thesis and every mind-map label against current restrictions before write (M11 §3.6).
            for rev_obj in new_revisions:
                _validate_text(
                    rev_obj.prior_thesis,
                    "prior_thesis",
                    max_len=1000,
                    private_needles=private_needles,
                    private_phrases=private_phrases,
                )

            pos_line = canonical_json(new_pos.as_dict()) + b"\n"
            rev_lines = b"".join(canonical_json(r.as_dict()) + b"\n" for r in new_revisions)
            next_pos_bytes = (pos_raw or b"") + pos_line
            next_rev_bytes = (rev_raw or b"") + rev_lines

            # Enforce read-cap bounds BEFORE writing a single byte to either ledger!
            if next_pos_seq > _MAX_MEMORY_RECORDS or len(next_pos_bytes) > _MAX_MEMORY_BYTES:
                raise ValueError("Editorial memory positions.jsonl would exceed size or record cap")
            if new_revisions:
                if new_revisions[-1].seq > _MAX_MEMORY_RECORDS or len(next_rev_bytes) > _MAX_MEMORY_BYTES:
                    raise ValueError("Editorial memory revisions.jsonl would exceed size or record cap")

            updated_positions = positions + [new_pos]
            updated_revisions = revisions + new_revisions
            graph = _build_mind_map(updated_positions, updated_revisions)
            for node in graph["nodes"]:
                _validate_text(
                    node["label"],
                    "mind_map_label",
                    max_len=200,
                    private_needles=private_needles,
                    private_phrases=private_phrases,
                )
            mm_json_bytes = canonical_json(graph) + b"\n"
            mm_md_bytes = _render_mind_map_md(graph, updated_positions, updated_revisions).encode("utf-8")
            if len(mm_json_bytes) > _MAX_MEMORY_BYTES or len(mm_md_bytes) > _MAX_MEMORY_BYTES:
                raise ValueError("Editorial memory mind_map would exceed size cap")

            # Invoke kill switch check INSIDE the memory lock right before committing!
            if kill_check is not None:
                kill_check()

            # Snapshot all 4 files and restore/unlink all 4 unconditionally on ANY exception.
            prior_files = (
                (self.positions_path, pos_raw),
                (self.revisions_path, rev_raw),
                (self.mind_map_json_path, mm_json_raw),
                (self.mind_map_md_path, mm_md_raw),
            )
            try:
                atomic_write(self.positions_path, next_pos_bytes)
                if new_revision is not None:
                    atomic_write(self.revisions_path, next_rev_bytes)
                atomic_write(self.mind_map_json_path, mm_json_bytes)
                atomic_write(self.mind_map_md_path, mm_md_bytes)
            except BaseException:
                for target_path, prior_bytes in prior_files:
                    try:
                        if prior_bytes is not None:
                            atomic_write(target_path, prior_bytes)
                        else:
                            with directory_fd(self.root) as dfd:
                                os.unlink(target_path.name, dir_fd=dfd)
                    except OSError:
                        pass
                raise

            return MemoryRecordResult(
                position=new_pos,
                revision=new_revision,
                mind_map_nodes=len(graph["nodes"]),
                mind_map_edges=len(graph["edges"]),
            )

    def status(self) -> dict:
        """Verify all ledgers + mind maps and summarize positions, view shifts, and graph."""
        positions, revisions, graph = self._verify_all()
        shift_counts = {"held": 0, "refined": 0, "reversed": 0}
        for rev in revisions:
            shift_counts[rev.shift] += 1
        beats = sorted({p.beat for p in positions})
        return {
            "verified": True,
            "memory_dir": str(self.root),
            "positions_count": len(positions),
            "revisions_count": len(revisions),
            "shifts": shift_counts,
            "beats": beats,
            "mind_map_nodes": len(graph["nodes"]),
            "mind_map_edges": len(graph["edges"]),
            "positions_head_hash": positions[-1].entry_hash if positions else GENESIS,
            "revisions_head_hash": revisions[-1].entry_hash if revisions else GENESIS,
            "recent_positions": [asdict(p) for p in positions[-5:]],
            "recent_revisions": [asdict(r) for r in revisions[-5:]],
        }
