"""Always-current knowledge & citation freshness verification (Current | Stale | Missing)."""

from __future__ import annotations

import hashlib
import re
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from frontier._files import read_file, resolve_trusted_root, strict_json
from frontier.safety.audit import utc_now

_ISO_DATETIME = re.compile(
    r"\b(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\b"
)
_ISO_DATE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_HEADER_DATE = re.compile(
    r"(?im)^(?:published(?:_at|_date)?|date|updated|last[-_ ]updated|issued)[ \t]*:[ \t]*([^\r\n]{4,80})$"
)
_JSON_DATE = re.compile(
    r'"(?:published_at|published_date|date|updated)"\s*:\s*"([^"]{8,40})"'
)
_XML_DATE = re.compile(r"<(?:pubDate|published|updated)>([^<]{8,60})</(?:pubDate|published|updated)>", re.I)
_EMBARGO_RELEASE_DATE = re.compile(
    r"(?im)^Transmission\s+of\s+material\s+in\s+this\s+(?:news\s+)?release\s+is\s+embargoed\s+until\b"
    r"[^\n]{0,40}\r?\n[^\n]{0,60}?\b"
    r"(January|February|March|April|May|June|July|August|September|October|November|December)\s+(\d{1,2}),\s+(\d{4})\b"
)
_MONTH_MAP = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11, "december": 12,
}


def normalize_as_of_utc(value: str | None) -> str:
    """Normalize an explicit --as-of timestamp/date to canonical ISO-8601 UTC."""
    if value is None or not value.strip():
        return utc_now()
    raw = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        date.fromisoformat(raw)
        return f"{raw}T00:00:00Z"
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_any_date(candidate: str) -> str | None:
    cleaned = candidate.strip().strip("\"'")
    if not cleaned:
        return None
    iso_dt = _ISO_DATETIME.search(cleaned)
    if iso_dt:
        try:
            dt = datetime.fromisoformat(iso_dt.group(1).replace("Z", "+00:00"))
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    iso = _ISO_DATE.search(cleaned)
    if iso:
        try:
            date.fromisoformat(iso.group(1))
            return iso.group(1)
        except ValueError:
            pass
    try:
        dt = parsedate_to_datetime(cleaned)
        if dt is not None:
            return dt.date().isoformat()
    except (TypeError, ValueError, IndexError, OverflowError):
        pass
    return None


def is_published_after_as_of(published_at: str | None, as_of_utc: str) -> bool:
    """Return True strictly when an explicit source published_at timestamp/date postdates as_of_utc."""
    if not published_at:
        return False
    ref_dt = datetime.fromisoformat(normalize_as_of_utc(as_of_utc).replace("Z", "+00:00"))
    raw = published_at.strip()
    if "T" in raw:
        try:
            pub_dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if pub_dt.tzinfo is None:
                pub_dt = pub_dt.replace(tzinfo=timezone.utc)
            return pub_dt.astimezone(timezone.utc) > ref_dt
        except ValueError:
            pass
    try:
        pub_date = date.fromisoformat(raw[:10])
    except ValueError:
        return False
    return pub_date > ref_dt.date()


def extract_published_at(text: str) -> str | None:
    """Extract an explicit publication date from source metadata/headers; never fake with capture time."""
    head = text[:4096]
    for pattern in (_HEADER_DATE, _JSON_DATE, _XML_DATE):
        match = pattern.search(head)
        if match:
            parsed = _parse_any_date(match.group(1))
            if parsed:
                return parsed
    embargo = _EMBARGO_RELEASE_DATE.search(head)
    if embargo:
        month = _MONTH_MAP.get(embargo.group(1).casefold())
        day = int(embargo.group(2))
        year = int(embargo.group(3))
        if month is not None:
            try:
                return date(year, month, day).isoformat()
            except ValueError:
                pass
    return None


def classify_date_freshness(published_at: str | None, *, as_of_utc: str, stale_days: int = 30) -> tuple[str, int | None]:
    """Return (Current | Stale | Missing, age_days) for an explicit publication date."""
    if not published_at:
        return "Missing", None
    try:
        pub_date = date.fromisoformat(published_at[:10])
        ref_date = datetime.fromisoformat(normalize_as_of_utc(as_of_utc).replace("Z", "+00:00")).date()
    except ValueError:
        return "Missing", None
    age_days = (ref_date - pub_date).days
    if age_days < 0:
        return "Missing", age_days
    if age_days > stale_days:
        return "Stale", age_days
    return "Current", age_days


_MAX_HASH_BYTES = 4 * 1024 * 1024


def _infer_project_root(start_dir: Path) -> Path | None:
    """Walk upward from start_dir for a repository/project anchor (.git or pyproject.toml)."""
    for anc in (start_dir, *start_dir.parents):
        if (anc / "pyproject.toml").is_file() or (anc / ".git").exists():
            return anc
    return None


def _resolve_confined_candidate(base: Path, rel: Path) -> Path | None:
    """Resolve base / rel strictly inside base without symlinks or parent traversal."""
    if rel.is_absolute() or ".." in rel.parts:
        return None
    base_res = base.resolve()
    cand = base_res / rel
    if cand.is_file() and not cand.is_symlink() and cand.resolve() == cand and cand.resolve().is_relative_to(base_res):
        return cand
    return None


def check_packet_freshness(
    output_run_dir: Path,
    *,
    stale_days: int = 30,
    as_of_utc: str | None = None,
    workspace_root: Path | None = None,
    source_root: Path | None = None,
) -> dict:
    """Audit every cited/clean source in a delivered packet for age and on-disk hash drift."""
    if type(stale_days) is not int or stale_days < 0:
        raise ValueError("stale_days must be a non-negative integer")
    run_dir = resolve_trusted_root(Path(output_run_dir))
    ev_path = run_dir / "evidence_packet.json"
    with read_file(ev_path) as fh:
        try:
            packet = strict_json(fh.read())
        except RecursionError:
            raise ValueError("Invalid evidence_packet.json") from None
    if not isinstance(packet, dict):
        raise ValueError("Invalid evidence_packet.json")
    clean_sources = packet.get("clean_sources")
    if not isinstance(clean_sources, list):
        clean_sources = []

    effective_as_of = normalize_as_of_utc(as_of_utc) if as_of_utc is not None else utc_now()
    inferred_root = _infer_project_root(run_dir)
    resolved_source_root = resolve_trusted_root(Path(source_root)) if source_root is not None else None
    sources_report: list[dict] = []
    counts = {"current": 0, "stale": 0, "missing": 0, "unverifiable": 0}

    for src in clean_sources:
        if not isinstance(src, dict):
            continue
        published_at = src.get("published_at")
        citation_sha = str(src.get("citation_sha256") or src.get("sha256") or "")
        source_path_str = str(src.get("source_path") or "")
        rel_path_str = str(src.get("rel_path") or "")
        status, age_days = classify_date_freshness(published_at, as_of_utc=effective_as_of, stale_days=stale_days)
        hash_drifted = False
        source_missing = False
        hash_unverifiable = False

        if source_path_str:
            is_external_placeholder = source_path_str.startswith("<external>/")
            disk_path: Path | None = None
            if is_external_placeholder:
                if resolved_source_root is None:
                    # Privacy-redacted external path without a caller-supplied source_root:
                    # report hash_unverifiable rather than falsely downgrading a Current date to Missing.
                    hash_unverifiable = True
                else:
                    ext_name = source_path_str.removeprefix("<external>/")
                    for cand_rel in (Path(rel_path_str) if rel_path_str else None, Path(ext_name) if ext_name else None):
                        if cand_rel is not None:
                            matched = _resolve_confined_candidate(resolved_source_root, cand_rel)
                            if matched is not None:
                                disk_path = matched
                                break
                    # When source_root IS supplied, a deleted or symlink-escaped file must fall through
                    # to source_missing = True (downgrading Current -> Missing), never hash_unverifiable.
            else:
                raw_disk = Path(source_path_str)
                if raw_disk.is_absolute():
                    disk_path = raw_disk
                elif ".." not in raw_disk.parts:
                    search_bases = [
                        *([] if workspace_root is None else [workspace_root]),
                        *([] if inferred_root is None else [inferred_root]),
                        run_dir.parent.parent,
                        run_dir.parent,
                        run_dir,
                        Path.cwd(),
                    ]
                    for base in search_bases:
                        matched = _resolve_confined_candidate(base, raw_disk)
                        if matched is not None:
                            disk_path = matched
                            break

            if not hash_unverifiable:
                if disk_path is not None and disk_path.is_file() and not disk_path.is_symlink():
                    try:
                        with read_file(disk_path) as fh:
                            raw_bytes = fh.read(_MAX_HASH_BYTES + 1)
                        if len(raw_bytes) > _MAX_HASH_BYTES:
                            hash_drifted = True
                            status = "Stale"
                        else:
                            current_sha = hashlib.sha256(raw_bytes).hexdigest()
                            if citation_sha and current_sha != citation_sha:
                                hash_drifted = True
                                status = "Stale"
                    except OSError:
                        source_missing = True
                        status = "Missing"
                else:
                    source_missing = True
                    if status == "Current":
                        status = "Missing"

        counts[status.lower()] += 1
        if hash_unverifiable:
            counts["unverifiable"] += 1
        sources_report.append({
            "source_id": str(src.get("source_id") or ""),
            "rel_path": rel_path_str,
            "published_at": published_at,
            "captured_at_utc": src.get("captured_at_utc"),
            "citation_sha256": citation_sha,
            "age_days": age_days,
            "hash_drifted": hash_drifted,
            "hash_unverifiable": hash_unverifiable,
            "source_missing": source_missing,
            "freshness_status": status,
        })

    return {
        "as_of_utc": effective_as_of,
        "stale_days": stale_days,
        "summary": {**counts, "total": len(sources_report)},
        "sources": sources_report,
    }
