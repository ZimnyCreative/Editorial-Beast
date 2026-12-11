"""Citation-origin normalization, deduplication, and Time Machine claim dating."""

import datetime
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from frontier.contracts import ResearchSource

_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
_ARXIV = re.compile(r"(?:arxiv\.org/(?:abs|pdf)/|arxiv:)(\d{4}\.\d{4,5})(?:v\d+)?", re.I)
_DOI = re.compile(r"(?:doi\.org/|doi:)(10\.\d{4,9}/[^\s?#]+)", re.I)
_TRACKING_PARAMS = frozenset({
    "ref", "ref_src", "fbclid", "gclid", "mc_cid", "mc_eid", "source", "s", "si",
})


def validate_iso_date(value: str | None, name: str = "date") -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not _ISO_DATE.fullmatch(cleaned):
        raise ValueError(f"{name} must use YYYY-MM-DD format")
    try:
        parsed = datetime.date.fromisoformat(cleaned)
    except ValueError:
        raise ValueError(f"{name} is not a valid calendar date") from None
    if not 1900 <= parsed.year <= 2100:
        raise ValueError(f"{name} is outside valid calendar bounds")
    return cleaned


def _normalize_url(url: str) -> str:
    cleaned = url.strip()
    if "://" not in cleaned and not cleaned.startswith("//"):
        # Scheme-less URLs otherwise parse with no hostname, skipping host/www normalization.
        cleaned = "//" + cleaned
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return cleaned.casefold()
    host = (parsed.hostname or "").rstrip(".").casefold().removeprefix("www.")
    path = re.sub(r"/{2,}", "/", parsed.path or "/").rstrip("/") or "/"
    pairs = parse_qsl(parsed.query, keep_blank_values=False, max_num_fields=64)
    kept_query = [
        (k, v) for k, v in pairs
        if not k.casefold().startswith("utm_") and k.casefold() not in _TRACKING_PARAMS
    ]
    kept_query.sort()
    query = urlencode(kept_query)
    return urlunsplit(("", host, path, query, "")).lstrip("/")


def canonical_origin_id(record) -> str:
    """Resolve a record to its canonical independent origin ID so copies count once."""
    explicit = getattr(record, "origin_id", None)
    if explicit and str(explicit).strip():
        return str(explicit).strip().casefold()

    target = (getattr(record, "origin_url", None) or getattr(record, "url", "")).strip()
    if not target:
        raise ValueError("Research record requires a url or origin_id")

    arxiv = _ARXIV.search(target)
    if arxiv:
        return f"arxiv:{arxiv.group(1).casefold()}"

    doi = _DOI.search(target)
    if doi:
        return f"doi:{doi.group(1).rstrip('/').casefold()}"

    normalized = _normalize_url(target)
    return f"url:{normalized}"


def resolve_origin_chain(record, by_norm_url: dict[str, object], *, max_hops: int = 4):
    """Follow origin_url links across records (cycle-safe, bounded hops) to the root origin."""
    current = record
    visited: set[str] = set()
    for _ in range(max_hops):
        origin_url = getattr(current, "origin_url", None)
        if not origin_url:
            break
        norm = _normalize_url(origin_url)
        if norm in visited:
            break
        visited.add(norm)
        nxt = by_norm_url.get(norm)
        if nxt is None or nxt is current:
            break
        current = nxt
    return current


def deduplicate_sources(
    sub_question: str,
    records,
    *,
    start_index: int = 1,
    existing_keys: set[tuple[str, str, str]] | None = None,
) -> tuple[ResearchSource, ...]:
    """Convert raw research records into ResearchSource items with canonical origin IDs."""
    seen = set() if existing_keys is None else existing_keys
    record_list = list(records)
    by_norm_url = {_normalize_url(rec.url): rec for rec in record_list if getattr(rec, "url", "")}
    sources: list[ResearchSource] = []
    counter = start_index
    for record in record_list:
        root_record = resolve_origin_chain(record, by_norm_url)
        origin_id = canonical_origin_id(root_record)
        role = record.role.strip().casefold()
        dedup_key = (sub_question, origin_id, role)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        published = validate_iso_date(record.published_date, "published_date")
        source_id = f"S{counter:03d}"
        counter += 1
        sources.append(
            ResearchSource(
                source_id=source_id,
                sub_question=sub_question,
                origin_id=origin_id,
                url=record.url,
                role=role,
                published_date=published,
            )
        )
    return tuple(sources)


def date_claims_from_sources(
    sources: tuple[ResearchSource, ...],
    *,
    as_of_date: str | None = None,
) -> dict[str, object]:
    """Time Machine dating: compute earliest/latest dates and flag post-cutoff or undated sources."""
    cutoff = validate_iso_date(as_of_date, "as_of_date")
    dated = [(src.published_date, src.source_id, src.origin_id) for src in sources if src.published_date]
    undated = tuple(src.source_id for src in sources if not src.published_date)
    dated.sort(key=lambda item: item[0])
    earliest = dated[0][0] if dated else None
    latest = dated[-1][0] if dated else None
    post_cutoff = (
        tuple(src_id for pub, src_id, _ in dated if cutoff and pub > cutoff)
        if cutoff else ()
    )
    dated_origins = len({origin for _, _, origin in dated})
    return {
        "as_of_date": cutoff,
        "earliest_date": earliest,
        "latest_date": latest,
        "dated_origin_count": dated_origins,
        "post_cutoff_sources": post_cutoff,
        "undated_sources": undated,
    }
