"""Append-only, hash-chained Editorial Memory & Mind Map (pure stdlib, fail-closed)."""

import hashlib
import html
import math
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

from frontier._files import (
    append_bytes,
    atomic_write,
    canonical_json,
    file_lock,
    read_file,
    resolve_trusted_root,
    strict_json,
)
from frontier.config import BEATS
from frontier.freshness import normalize_as_of_utc
from frontier.safety.audit import GENESIS, redact_secrets
from frontier.safety.guardrails import (
    contains_private_leak,
    contains_sensitive_or_canary_tokens,
    inspect_untrusted_text,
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

    def as_dict(self) -> dict:
        return {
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


def _validate_text(
    value: object,
    field_name: str,
    *,
    max_len: int,
    private_needles: tuple[tuple[str, ...], tuple[str, ...]] = ((), ()),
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
    return safe


def _validate_run_id(value: object, field_name: str, *, error_cls: type[ValueError] = ValueError) -> str:
    if not isinstance(value, str) or not _RUN_ID_RE.fullmatch(value):
        raise error_cls(f"Editorial memory field {field_name} must be a valid run ID")
    if contains_sensitive_or_canary_tokens(value) or redact_secrets(value) != value:
        raise error_cls(f"Editorial memory field {field_name} blocked: contains sensitive or canary token")
    return value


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
    concepts = [tok for tok, _ in ranked[:max_concepts] if len(tok) >= 4]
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
                src, dst = (f"concept:{left}", f"concept:{right}") if left < right else (f"concept:{right}", f"concept:{left}")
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
        self.root = resolve_trusted_root(Path(memory_dir))
        self.positions_path = self.root / "positions.jsonl"
        self.revisions_path = self.root / "revisions.jsonl"
        self.mind_map_json_path = self.root / "mind_map.json"
        self.mind_map_md_path = self.root / "mind_map.md"
        self.lock_path = self.root / ".memory.lock"

    def _read_jsonl_lines(self, path: Path) -> list[dict]:
        try:
            with read_file(path) as handle:
                raw = handle.read(_MAX_MEMORY_BYTES + 1)
        except FileNotFoundError:
            return []
        except OSError as error:
            raise MemoryIntegrityError(f"Failed to read confined memory file {path.name}: {error}") from None
        if len(raw) > _MAX_MEMORY_BYTES:
            raise MemoryIntegrityError(f"Memory file {path.name} exceeds {_MAX_MEMORY_BYTES} bytes")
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
        if entry["seq"] != expected_seq or entry["prev_hash"] != expected_prev:
            raise MemoryIntegrityError("Hash-chain sequence or prev_hash mismatch in positions.jsonl")
        recorded_hash = entry["entry_hash"]
        if not isinstance(recorded_hash, str) or not _SHA256_RE.fullmatch(recorded_hash):
            raise MemoryIntegrityError("Invalid entry_hash in positions.jsonl")
        unsigned = {k: v for k, v in entry.items() if k != "entry_hash"}
        if compute_entry_hash(unsigned) != recorded_hash:
            raise MemoryIntegrityError("Entry SHA-256 mismatch in positions.jsonl")
        run_id = _validate_run_id(entry["run_id"], "run_id", error_cls=MemoryIntegrityError)
        try:
            as_of = normalize_as_of_utc(entry["as_of_utc"])
        except ValueError:
            raise MemoryIntegrityError("Invalid as_of_utc in positions.jsonl") from None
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
        expected_keys = {
            "seq", "prev_hash", "entry_hash", "run_id", "as_of_utc", "prior_run_id",
            "prior_as_of_utc", "prior_thesis", "new_thesis", "shift", "similarity", "rationale",
        }
        if set(entry.keys()) != expected_keys:
            raise MemoryIntegrityError("Unexpected or missing fields in revisions.jsonl")
        if entry["seq"] != expected_seq or entry["prev_hash"] != expected_prev:
            raise MemoryIntegrityError("Hash-chain sequence or prev_hash mismatch in revisions.jsonl")
        recorded_hash = entry["entry_hash"]
        if not isinstance(recorded_hash, str) or not _SHA256_RE.fullmatch(recorded_hash):
            raise MemoryIntegrityError("Invalid entry_hash in revisions.jsonl")
        unsigned = {k: v for k, v in entry.items() if k != "entry_hash"}
        if compute_entry_hash(unsigned) != recorded_hash:
            raise MemoryIntegrityError("Entry SHA-256 mismatch in revisions.jsonl")
        run_id = _validate_run_id(entry["run_id"], "run_id", error_cls=MemoryIntegrityError)
        prior_run_id = _validate_run_id(entry["prior_run_id"], "prior_run_id", error_cls=MemoryIntegrityError)
        try:
            as_of = normalize_as_of_utc(entry["as_of_utc"])
            prior_as_of = normalize_as_of_utc(entry["prior_as_of_utc"])
        except ValueError:
            raise MemoryIntegrityError("Invalid timestamp in revisions.jsonl") from None
        shift = entry["shift"]
        if not isinstance(shift, str) or shift not in _VALID_SHIFTS:
            raise MemoryIntegrityError("Invalid shift in revisions.jsonl")
        sim = entry["similarity"]
        if type(sim) not in {int, float} or not math.isfinite(sim) or not 0.0 <= float(sim) <= 1.0:
            raise MemoryIntegrityError("Invalid similarity in revisions.jsonl")
        prior_thesis = _validate_text(entry["prior_thesis"], "prior_thesis", max_len=1000, error_cls=MemoryIntegrityError)
        new_thesis = _validate_text(entry["new_thesis"], "new_thesis", max_len=1000, error_cls=MemoryIntegrityError)
        rationale = _validate_text(entry["rationale"], "rationale", max_len=600, error_cls=MemoryIntegrityError)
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
            similarity=round(float(sim), 4),
            rationale=rationale,
        )

    def load_positions(self) -> list[MemoryPosition]:
        entries = self._read_jsonl_lines(self.positions_path)
        prev = GENESIS
        verified: list[MemoryPosition] = []
        for idx, entry in enumerate(entries, 1):
            pos = self._verify_position_entry(entry, idx, prev)
            verified.append(pos)
            prev = pos.entry_hash
        return verified

    def load_revisions(self) -> list[MemoryRevision]:
        entries = self._read_jsonl_lines(self.revisions_path)
        prev = GENESIS
        verified: list[MemoryRevision] = []
        for idx, entry in enumerate(entries, 1):
            rev = self._verify_revision_entry(entry, idx, prev)
            verified.append(rev)
            prev = rev.entry_hash
        return verified

    def retrieve_relevant(
        self,
        query_text: str,
        *,
        beat: str | None = None,
        top_k: int = 3,
    ) -> list[dict]:
        """Retrieve up to top_k verified prior positions matching query_text (read-verified fail-closed)."""
        positions = self.load_positions()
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

    @staticmethod
    def quote_is_clean(text: str) -> bool:
        """Return True iff drafted quote text has zero active-injection or canary/secret hits."""
        if not text:
            return True
        if contains_sensitive_or_canary_tokens(text):
            return False
        return inspect_untrusted_text("editorial_memory:quote_check", text).status != "QUARANTINED"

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
    ) -> dict:
        """Validate all candidate fields fail-closed before sealing or writing to disk."""
        clean_run_id = _validate_run_id(run_id, "run_id")
        clean_as_of = normalize_as_of_utc(as_of_utc)
        clean_beat = beat if beat in _VALID_BEATS else "general"
        clean_topic = _validate_text(topic, "topic", max_len=500, private_needles=private_needles)
        clean_title = _validate_text(title, "title", max_len=200, private_needles=private_needles)
        clean_thesis = _validate_text(thesis, "thesis", max_len=1000, private_needles=private_needles)
        clean_falsifier = _validate_text(falsifier, "falsifier", max_len=1000, private_needles=private_needles)
        clean_hashes = _validate_hashes(key_evidence_hashes)
        concepts = _extract_concepts(clean_topic, clean_title, clean_thesis)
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
        )
        with file_lock(self.lock_path):
            positions = self.load_positions()
            revisions = self.load_revisions()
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

            # Match against prior verified positions to detect held/refined/reversed shift
            new_revision: MemoryRevision | None = None
            if positions:
                q_set = set(_tokenize(f"{new_pos.topic} {new_pos.title} {new_pos.thesis}"))
                best_prior: MemoryPosition | None = None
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
                        max_len=600,
                        private_needles=private_needles,
                    )
                    prev_rev_hash = revisions[-1].entry_hash if revisions else GENESIS
                    next_rev_seq = len(revisions) + 1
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
                    rev_hash = compute_entry_hash(unsigned_rev)
                    new_revision = MemoryRevision(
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
                    )

            append_bytes(self.positions_path, canonical_json(new_pos.as_dict()) + b"\n")
            updated_positions = positions + [new_pos]
            updated_revisions = revisions
            if new_revision is not None:
                append_bytes(self.revisions_path, canonical_json(new_revision.as_dict()) + b"\n")
                updated_revisions = revisions + [new_revision]

            graph = _build_mind_map(updated_positions, updated_revisions)
            atomic_write(self.mind_map_json_path, canonical_json(graph) + b"\n")
            atomic_write(
                self.mind_map_md_path,
                _render_mind_map_md(graph, updated_positions, updated_revisions).encode("utf-8"),
            )
            return MemoryRecordResult(
                position=new_pos,
                revision=new_revision,
                mind_map_nodes=len(graph["nodes"]),
                mind_map_edges=len(graph["edges"]),
            )

    def status(self) -> dict:
        """Verify and summarize editorial memory positions, view shifts, and mind map."""
        positions = self.load_positions()
        revisions = self.load_revisions()
        graph = _build_mind_map(positions, revisions)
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
