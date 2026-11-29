"""Federal Register docket verification: pinned acquisition plus a deterministic falsifier engine.

Two domain-general components with no hardcoded dockets, agencies, document numbers, or dates:

1. Pinned acquisition fetches a Federal Register document by its document number only. The API URL
   is built from a strictly validated number, every URL must be HTTPS on an allowlisted government
   host, redirects and environment proxies are disabled, and any anomaly fails closed. Raw API and
   raw body HTML bytes are SHA-256 sealed before any text conversion.

2. The falsifier engine is offline and rule-based (no model calls). It decides whether a later
   primary filing in the same docket amended a watched comment deadline or effective date.

Trust boundary: ``parse_federal_register_filing`` classifies provenance from a document's leading
metadata header block. It cannot authenticate those headers by itself; callers establish integrity
through ``SOURCE_MANIFEST.sha256`` and the raw SHA-256 digests recorded at acquisition. Provenance
fails closed: only a caller that passes a matching ``source_sha256`` (such as the manifest digest)
gets a filing marked ``provenance_verified``, and ``evaluate_docket_falsifier`` admits only such
filings unless the caller explicitly passes ``require_verified_provenance=False``.
"""

from __future__ import annotations

import hashlib
import html
import http.client
import math
import os
import re
import threading
import time
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from queue import Empty, Queue
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import OpenerDirector, ProxyHandler, Request, build_opener
from uuid import uuid4

from frontier._files import (
    assert_non_symlink_dir,
    canonical_json,
    directory_fd,
    read_file,
    safe_component,
    strict_json,
)
from frontier.llm import _Cancellation, _HttpsTransport
from frontier.research.airlock import TAINT_EXTERNAL_WEB
from frontier.research.origin import canonical_origin_id, validate_iso_date
from frontier.safety.audit import has_canary_text, utc_now
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped
from frontier.search import _NoRedirects

DOC_NUMBER_RE = re.compile(r"^\d{4}-\d{5}$")
ALLOWED_FR_HOSTS = frozenset({
    "www.federalregister.gov",
    "federalregister.gov",
    "www.govinfo.gov",
    "govinfo.gov",
})

VERDICT_HOLD = "NO_NEW_EDITION_HELD"
VERDICT_MET = "FALSIFIER_MET"
VERDICT_INSUFFICIENT = "INSUFFICIENT_PRIMARY_EVIDENCE"

SOURCE_BACKEND = "federal-register-pinned"
RECEIPT_SCHEMA_VERSION = "m16.docket_receipt.v1"

_API_URL_TEMPLATE = "https://www.federalregister.gov/api/v1/documents/{doc_number}.json"
_USER_AGENT = "Editorial-Beast/1.0 (+federal-register-pinned)"
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024
_POLL_SECONDS = 0.05
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_PATH_DOC_EXTENSIONS = ("html", "htm", "xml")
_RECEIPT_NAME = "GATHER_RECEIPT.json"
_MANIFEST_NAME = "SOURCE_MANIFEST.sha256"
_STAGE = "research_docket"


@dataclass(frozen=True)
class PinnedFederalRegisterDoc:
    """One pinned Federal Register document with digests of the exact bytes received."""

    document_number: str
    docket_ids: tuple[str, ...]
    publication_date: str
    doc_type: str
    action: str
    title: str
    citation: str
    dates_caption: str
    effective_on: str
    comments_close_on: str
    rin: str
    html_url: str
    api_url: str
    body_html_url: str
    http_status: int
    raw_api_sha256: str
    raw_body_html_sha256: str
    clean_text: str
    acquired_at: str
    truncated: bool = False


@dataclass(frozen=True)
class DateAmendment:
    field: str  # "comment_deadline", "effective_date", or "dates_caption" (clause names neither)
    from_date: str
    to_date: str
    delta_days: int
    clause_quote: str


@dataclass(frozen=True)
class TechnicalAmendment:
    kind: str
    clause_quote: str


@dataclass(frozen=True)
class EffectiveDateStatement:
    """A sentence stating when a prior rule (not the filing's own correction) takes effect."""

    stated_date: str
    referenced_doc_numbers: tuple[str, ...]  # empty when the sentence names no document number
    clause_quote: str


@dataclass(frozen=True)
class UnresolvedEffectiveChange:
    """A clause announcing an effective-date change that yields no parsed old-to-new pair or new date."""

    referenced_doc_numbers: tuple[str, ...]  # empty when the clause names no other document
    clause_quote: str


@dataclass(frozen=True)
class DocketFiling:
    document_number: str
    docket_ids: tuple[str, ...]
    publication_date: str
    citation: str
    action: str
    source_url: str
    source_backend: str
    is_primary_gov: bool
    target_doc_numbers: tuple[str, ...]
    effective_date: str | None
    comment_deadline: str | None
    date_amendments: tuple[DateAmendment, ...]
    technical_amendments: tuple[TechnicalAmendment, ...]
    source_path: str
    source_sha256: str
    text_truncated: bool = False
    # Fail-closed: the parser sets this True only when the caller supplied a matching digest.
    provenance_verified: bool = False
    effective_date_statements: tuple[EffectiveDateStatement, ...] = ()
    unresolved_effective_date_changes: tuple[UnresolvedEffectiveChange, ...] = ()


@dataclass(frozen=True)
class DocketCommitment:
    docket_id: str
    agency: str
    baseline_doc_number: str
    baseline_publication_date: str
    baseline_citation: str
    watched_comment_deadline: str
    watched_effective_date: str
    falsifier_statement: str


@dataclass(frozen=True)
class DocketEvaluation:
    """Outcome of one falsifier evaluation.

    For ``INSUFFICIENT_PRIMARY_EVIDENCE`` the ``new_*`` dates repeat the prior values and
    ``effective_date_preserved`` is False, because preservation cannot be attested. It is also False
    on ``FALSIFIER_MET`` when an effective-date statement or change remains unresolved.
    """

    verdict: str
    falsifier_met: bool
    reason: str
    as_of_date: str | None
    docket_id: str
    baseline_doc_number: str
    evaluated_doc_numbers: tuple[str, ...]
    decisive_doc_number: str | None
    decisive_citation: str | None
    decisive_publication_date: str | None
    decisive_source_sha256: str | None
    decisive_quote: str | None
    prior_comment_deadline: str
    new_comment_deadline: str
    comment_deadline_delta_days: int
    prior_effective_date: str
    new_effective_date: str
    effective_date_preserved: bool
    llm_tokens_spent: int
    redundant_drafts_generated: int
    rejected_filings: tuple[dict, ...]


# ---------------------------------------------------------------------------
# Part 1: pinned acquisition
# ---------------------------------------------------------------------------


def validate_doc_number(doc_number: str) -> str:
    """Return a Federal Register document number unchanged, or raise ValueError."""
    if (
        not isinstance(doc_number, str)
        or not doc_number.isascii()
        or DOC_NUMBER_RE.fullmatch(doc_number) is None
    ):
        raise ValueError(f"Invalid Federal Register document number: {doc_number!r}")
    return doc_number


def _is_allowed_fr_url(url: object) -> bool:
    """Accept only plain HTTPS URLs on an allowlisted Federal Register or GovInfo host."""
    if not isinstance(url, str) or not url or not url.isascii():
        return False
    if "\\" in url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        return False
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and (parsed.hostname or "") in ALLOWED_FR_HOSTS
        and parsed.username is None
        and parsed.password is None
        and port in (None, 443)
    )


def _url_binds_document(url: str, doc_number: str, *, extensions: tuple[str, ...] = _PATH_DOC_EXTENSIONS) -> bool:
    """Require the URL path to name ``doc_number``, and no other document, as a segment or filename stem."""
    path = urlsplit(url).path
    segments = path.split("/")
    if "%" in path or "." in segments or ".." in segments:
        return False
    named: set[str] = set()
    for index, segment in enumerate(segments):
        if DOC_NUMBER_RE.fullmatch(segment):
            named.add(segment)
            continue
        stem, dot, extension = segment.rpartition(".")
        if dot and DOC_NUMBER_RE.fullmatch(stem):
            if index != len(segments) - 1 or extension.lower() not in extensions:
                return False
            named.add(stem)
    return named == {doc_number}


def validate_pinned_fr_url(url: object, doc_number: str, *, label: str = "url") -> str:
    """Return ``url`` if it is allowlisted HTTPS whose path names ``doc_number``, or raise ValueError."""
    number = validate_doc_number(doc_number)
    if not _is_allowed_fr_url(url):
        raise ValueError(f"Federal Register {label} is not HTTPS on an allowlisted host")
    if not _url_binds_document(url, number):
        raise ValueError(f"Federal Register {label} path does not name the requested document")
    return url


_SKIPPED_TAGS = ("script", "style")
_SKIPPED_OPEN_RE = re.compile(r"<(?:script|style)", re.IGNORECASE)
_BLOCK_TAGS = frozenset({
    "address", "article", "aside", "blockquote", "body", "br", "caption", "dd", "details", "div", "dl",
    "dt", "fieldset", "figcaption", "figure", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "head",
    "header", "hr", "html", "li", "main", "nav", "ol", "p", "pre", "section", "summary", "table",
    "tbody", "tfoot", "thead", "title", "tr", "ul",
})
_CELL_TAGS = frozenset({"td", "th"})
_HSPACE_RE = re.compile(r"[^\S\n]+")
_BLANK_RUN_RE = re.compile(r"\n{3,}")
_FR_TOOLTIP_RE = re.compile(
    r"^Document\s+Headings\b[\s\S]{0,4000}?See\s+the\s+Document\s+Drafting\s+Handbook\s+for\s+more\s+details\.",
    re.MULTILINE,
)


def _tag_replacement(tag_name: str) -> str:
    name = tag_name.lower()
    if name in _BLOCK_TAGS:
        return "\n"
    if name in _CELL_TAGS:
        return " "
    return ""


def _unterminated_tail_text(tail: str) -> str:
    """Return the visible part of input the parser could not finish.

    Unterminated comments and declarations are dropped. Other unfinished markup stays as literal
    text, cut at the first script or style opener so their content never reaches the output.
    """
    if tail.startswith(("<!", "<?")):
        return ""
    opener = _SKIPPED_OPEN_RE.search(tail)
    return html.unescape(tail[:opener.start()] if opener else tail)


class _FrTextExtractor(HTMLParser):
    """Collect text in document order, dropping script and style content."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._pieces: list[str] = []
        self._skipping = ""

    def handle_starttag(self, tag, attrs):
        if self._skipping:
            return
        if tag in _SKIPPED_TAGS:
            self._skipping = tag
            self._pieces.append("\n")
        else:
            self._pieces.append(_tag_replacement(tag))

    def handle_startendtag(self, tag, attrs):
        if not self._skipping:
            self._pieces.append("\n" if tag in _SKIPPED_TAGS else _tag_replacement(tag))

    def handle_endtag(self, tag):
        if not self._skipping:
            self._pieces.append(_tag_replacement(tag))
        elif tag == self._skipping:
            self._skipping = ""

    def handle_data(self, data):
        if not self._skipping:
            self._pieces.append(data)

    def handle_comment(self, data):
        if not self._skipping:
            self._pieces.append(" ")

    def extract(self, markup: str) -> str:
        """Parse ``markup`` in a single ``feed`` pass and return its text."""
        try:
            self.feed(markup)
        except AssertionError:
            raise ValueError("Federal Register body HTML has an unparseable declaration") from None
        # close() is deliberately never called. On CPython builds without the upstream fix, its
        # end-of-input recovery rescans malformed markup once per "<", which is quadratic.
        if not self._skipping:
            self._pieces.append(_unterminated_tail_text(self.rawdata))
        return "".join(self._pieces)


def _normalize_lines(text: str) -> str:
    lines = [_HSPACE_RE.sub(" ", line).strip() for line in text.split("\n")]
    return _BLANK_RUN_RE.sub("\n\n", "\n".join(lines)).strip()


def html_to_clean_fr_text(raw_html: str) -> str:
    """Convert Federal Register body HTML to plain text without rewording any document content."""
    text = (raw_html or "").replace("\r\n", "\n").replace("\r", "\n")
    text = _FrTextExtractor().extract(text)
    text = "".join(ch for ch in text if ch in "\n\t\r" or unicodedata.category(ch) not in {"Cc", "Cs"})
    text = _normalize_lines(text.replace("\r", "\n"))
    text = _FR_TOOLTIP_RE.sub("", text, count=1)
    return _normalize_lines(text)


def _truncate_at_line(text: str, max_chars: int) -> str:
    head = text[:max_chars + 1]
    cut = head.rfind("\n")
    if cut <= 0:
        cut = head.rfind(" ")
    if cut <= 0:
        cut = max_chars
    notice = (
        f"[... full Federal Register text truncated at {max_chars} chars; "
        "complete document verified by Raw-Body-HTML-SHA256 ...]"
    )
    return f"{text[:cut].rstrip()}\n\n{notice}"


def _build_default_opener(cancellation: _Cancellation) -> OpenerDirector:
    """Build the production transport: no environment proxies, no redirects, cancellable HTTPS sockets."""
    return build_opener(ProxyHandler({}), _NoRedirects(), _HttpsTransport(cancellation))


def _read_bounded(response, assert_alive: Callable[[], None]) -> bytes:
    """Read at most one byte past the size cap, polling the kill switch between and after chunks."""
    read_chunk = getattr(response, "read1", None) or response.read
    chunks: list[bytes] = []
    total = 0
    while total <= _MAX_RESPONSE_BYTES:
        assert_alive()
        chunk = read_chunk(min(_READ_CHUNK_BYTES, _MAX_RESPONSE_BYTES + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    assert_alive()
    # http.client's read1() reports an early EOF as a normal end, so check the declared length here.
    undelivered = getattr(response, "length", None)
    if total <= _MAX_RESPONSE_BYTES and isinstance(undelivered, int) and undelivered > 0:
        raise RuntimeError("Federal Register response ended before its declared length")
    return b"".join(chunks)


def _execute_cancellable(
    client,
    request: Request,
    *,
    timeout_sec: float,
    assert_alive: Callable[[], None],
    cancellation: _Cancellation,
) -> tuple[int, str, bytes]:
    """Run one request on a daemon worker while the caller polls the kill switch and deadline.

    Mirrors the Federal Register airlock transport: leaving this function seals ``cancellation``,
    which shuts down the attached socket and unblocks a worker waiting on TLS or a read.
    """
    deadline = time.monotonic() + timeout_sec
    result: Queue = Queue(maxsize=1)

    def worker() -> None:
        try:
            assert_alive()
            response = client.open(request, timeout=timeout_sec)
            try:
                status = getattr(response, "status", None)
                if status is None:
                    status = response.getcode()
                outcome = (status, response.geturl(), _read_bounded(response, assert_alive))
            finally:
                response.close()
            result.put((True, outcome))
        except Exception as error:
            result.put((False, error))

    thread = threading.Thread(target=worker, name="frontier-fedreg-docket", daemon=True)
    thread.start()
    try:
        while True:
            assert_alive()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("Federal Register request exceeded timeout")
            try:
                ok, value = result.get(timeout=min(_POLL_SECONDS, remaining))
            except Empty:
                continue
            assert_alive()
            if ok:
                return value
            raise value
    finally:
        cancellation.cancel()


@dataclass(frozen=True)
class _DiskStopState:
    """Durable traces of stops in one kill-switch state directory, as of a checkpoint."""

    state_dir: Path
    archive_names: frozenset[str]
    audit_size: int
    audit_sha256: str


@dataclass(frozen=True)
class _KillCheckpoint:
    """An in-process kill-switch generation plus the on-disk stop history it started from."""

    generation: int
    disk: tuple[_DiskStopState, ...]


_STOP_EVENT_MARKERS = (b'"kill_tripped"', b'"kill_cleared"')


def _read_tripwire_archive(state_dir: Path) -> frozenset[str]:
    try:
        with directory_fd(state_dir / "tripwire_archive") as fd:
            return frozenset(os.listdir(fd))
    except FileNotFoundError:
        return frozenset()


def _read_operator_audit(state_dir: Path) -> bytes:
    try:
        with read_file(state_dir / "operator_audit.jsonl") as handle:
            return handle.read()
    except FileNotFoundError:
        return b""


def _disk_stop_state(killswitch: KillSwitch) -> tuple[_DiskStopState, ...]:
    """Snapshot this switch's state directory and those that own its shared operator tripwires."""
    own = getattr(killswitch, "state_dir", None)
    if own is None:
        return ()
    shared = (path.parent for path in getattr(killswitch, "_shared_tripwires", ()))
    states = []
    for state_dir in dict.fromkeys((Path(own), *shared)):
        audit = _read_operator_audit(state_dir)
        states.append(_DiskStopState(
            state_dir, _read_tripwire_archive(state_dir), len(audit), hashlib.sha256(audit).hexdigest(),
        ))
    return tuple(states)


def _stopped_since(state: _DiskStopState) -> bool:
    """Report whether a stop or reset reached disk after ``state``; unreadable history counts as one."""
    try:
        if _read_tripwire_archive(state.state_dir) - state.archive_names:
            return True
        audit = _read_operator_audit(state.state_dir)
    except (OSError, ValueError):
        return True
    # The log is append-only, so a shorter or rewritten prefix also fails closed.
    if len(audit) < state.audit_size:
        return True
    if hashlib.sha256(audit[:state.audit_size]).hexdigest() != state.audit_sha256:
        return True
    appended = audit[state.audit_size:]
    return any(marker in appended for marker in _STOP_EVENT_MARKERS)


def _take_checkpoint(killswitch: KillSwitch, action: str) -> _KillCheckpoint:
    # Disk first: a stop landing between the two reads is then still seen as new.
    disk = _disk_stop_state(killswitch)
    return _KillCheckpoint(killswitch.checkpoint(_STAGE, action), disk)


def _assert_checkpoint(killswitch: KillSwitch, checkpoint: _KillCheckpoint, action: str) -> None:
    """Fail if any stop was issued after ``checkpoint``, even one another process has already reset.

    A separate process's ``kill`` then ``resume`` can fall entirely between two polls, leaving no
    tripwire and no change to this instance's generation. Its disk traces remain.
    """
    killswitch.assert_alive(_STAGE, action, since=checkpoint.generation)
    # Read after the tripwire poll, so a reset that removed the tripwire before the poll is caught.
    if any(_stopped_since(state) for state in checkpoint.disk):
        # A stop from this process that landed between the two reads keeps its own reason.
        killswitch.assert_alive(_STAGE, action, since=checkpoint.generation)
        raise KillSwitchTripped(
            "Kill switch was tripped and cleared by another process during gather",
            "filesystem", utc_now(), _STAGE, action,
        )


def _http_get(
    opener,
    url: str,
    *,
    accept: str,
    timeout_sec: float,
    killswitch: KillSwitch | None,
    checkpoint: _KillCheckpoint | None,
) -> tuple[int, bytes]:
    if not _is_allowed_fr_url(url):
        raise ValueError(f"Refusing non-allowlisted Federal Register URL: {url!r}")

    def assert_alive() -> None:
        if killswitch is not None:
            _assert_checkpoint(killswitch, checkpoint, "federal_register_http_get")

    assert_alive()
    request = Request(url, headers={"User-Agent": _USER_AGENT, "Accept": accept}, method="GET")
    cancellation = _Cancellation()
    if killswitch is not None:
        cancellation.set_kill_check(killswitch, checkpoint.generation)
    client = opener if opener is not None else _build_default_opener(cancellation)
    try:
        status, final_url, raw = _execute_cancellable(
            client, request, timeout_sec=timeout_sec, assert_alive=assert_alive, cancellation=cancellation,
        )
    except HTTPError as exc:
        raise ValueError(f"Federal Register request returned HTTP {exc.code}") from None
    except (OSError, http.client.HTTPException) as exc:
        assert_alive()
        raise RuntimeError(f"Federal Register transport failed: {type(exc).__name__}") from None
    if status != 200:
        raise ValueError(f"Federal Register request returned HTTP {status}")
    if not _is_allowed_fr_url(final_url) or urlsplit(final_url).path != urlsplit(url).path:
        raise ValueError("Federal Register response came from a non-allowlisted or unrequested URL")
    if len(raw) > _MAX_RESPONSE_BYTES:
        raise ValueError("Federal Register response exceeds the size limit")
    return status, raw


def _one_line(value: object) -> str:
    if value is None:
        return ""
    cleaned = "".join(" " if unicodedata.category(ch) in {"Cc", "Cs", "Zl", "Zp"} else ch for ch in str(value))
    return " ".join(cleaned.split())


_DOCKET_PREFIX_RE = re.compile(
    r"^(?:agency\s+)?(?:docket\s+(?:id|nos|no|numbers|number)\b\.?|docket\b)\s*[:#]?\s*",
    re.IGNORECASE,
)


def _normalize_docket_ids(values: Sequence[object]) -> tuple[str, ...]:
    """Split compound docket strings and drop label prefixes such as 'Docket No.'."""
    found: list[str] = []
    for value in values:
        for piece in re.split(r"[;,]", _one_line(value)):
            cleaned = _DOCKET_PREFIX_RE.sub("", piece.strip()).strip(" .[]")
            if cleaned and cleaned.casefold() != "unknown" and cleaned not in found:
                found.append(cleaned)
    return tuple(found)


def _check_max_chars(max_text_chars: int | None) -> None:
    if max_text_chars is not None and (type(max_text_chars) is not int or max_text_chars < 1):
        raise ValueError("max_text_chars must be a positive integer or None")


def _body_binds_document(clean_text: str, doc_number: str) -> bool:
    """Require the body to identify itself as ``doc_number``.

    A bare "FR Doc. N" mention is not enough, because corrections cite the document they correct.
    The filing footer is authoritative when present; otherwise an explicit self-marker is required.
    """
    flat = " ".join(_PAGE_MARKER_RE.sub(" ", clean_text).split())
    footers = set(_FOOTER_DOC_RE.findall(flat))
    if footers:
        return footers == {doc_number}
    escaped = re.escape(doc_number)
    return bool(
        re.search(rf"\[ ?(?:FR Doc\.? )?{escaped} ?\]", flat)
        or re.search(rf"^Document[- ]Number:? {escaped}$", clean_text, re.MULTILINE)
    )


def fetch_pinned_federal_register_document(
    doc_number: str,
    *,
    timeout_sec: float = 25.0,
    killswitch: KillSwitch | None = None,
    opener=None,
    max_text_chars: int | None = None,
    killswitch_checkpoint: int | _KillCheckpoint | None = None,
) -> PinnedFederalRegisterDoc:
    """Fetch one document by pinned number, failing closed on any validation anomaly.

    ``opener`` is a trusted test seam, not a configuration point: it must offer
    ``open(request, timeout=...)`` like urllib's OpenerDirector, and it replaces the default
    transport together with that transport's protections. The default transport disables
    environment proxies and refuses redirects fail-closed. Pass ``None`` in production.
    ``max_text_chars`` bounds the retained text only; both raw digests always cover the full bytes.
    ``killswitch_checkpoint`` joins this fetch to a caller's longer run: a stop issued after that
    checkpoint, even one already reset, aborts before any request. Without it, one is taken here.
    A bare generation number cannot show a reset made by another process before this call;
    ``gather_pinned_docket`` passes a checkpoint that also records the on-disk stop history.
    """
    number = validate_doc_number(doc_number)
    if not math.isfinite(timeout_sec) or timeout_sec <= 0:
        raise ValueError("timeout_sec must be finite and positive")
    _check_max_chars(max_text_chars)
    if killswitch is None:
        if killswitch_checkpoint is not None:
            raise ValueError("killswitch_checkpoint requires a killswitch")
        checkpoint = None
    elif killswitch_checkpoint is None:
        checkpoint = _take_checkpoint(killswitch, "federal_register_fetch")
    else:
        checkpoint = (
            killswitch_checkpoint if isinstance(killswitch_checkpoint, _KillCheckpoint)
            else _KillCheckpoint(killswitch_checkpoint, _disk_stop_state(killswitch))
        )
        _assert_checkpoint(killswitch, checkpoint, "federal_register_fetch")

    api_url = _API_URL_TEMPLATE.format(doc_number=number)
    _, raw_api = _http_get(
        opener, api_url, accept="application/json", timeout_sec=timeout_sec,
        killswitch=killswitch, checkpoint=checkpoint,
    )
    payload = strict_json(raw_api)
    if not isinstance(payload, dict):
        raise ValueError("Federal Register API payload must be a JSON object")
    if payload.get("document_number") != number:
        raise ValueError("Federal Register API returned a different document number than the pinned one")
    publication_date = validate_iso_date(_one_line(payload.get("publication_date")), "publication_date")
    title = _one_line(payload.get("title"))
    if not title:
        raise ValueError("Federal Register API payload has no title")
    html_url = validate_pinned_fr_url(payload.get("html_url"), number, label="html_url")
    body_html_url = validate_pinned_fr_url(payload.get("body_html_url"), number, label="body_html_url")

    http_status, raw_body = _http_get(
        opener, body_html_url, accept="text/html", timeout_sec=timeout_sec,
        killswitch=killswitch, checkpoint=checkpoint,
    )
    clean_text = html_to_clean_fr_text(raw_body.decode("utf-8", errors="strict"))
    if not clean_text:
        raise ValueError("Federal Register body HTML produced no text")
    if not _body_binds_document(clean_text, number):
        raise ValueError("Federal Register body does not identify itself as the requested document")
    if has_canary_text(clean_text) or has_canary_text(title):
        raise ValueError("Federal Register document quarantined: canary token present")
    truncated = max_text_chars is not None and len(clean_text) > max_text_chars
    if truncated:
        clean_text = _truncate_at_line(clean_text, max_text_chars)

    raw_dockets = payload.get("docket_ids")
    raw_rins = payload.get("regulation_id_numbers")
    if killswitch is not None:
        _assert_checkpoint(killswitch, checkpoint, "federal_register_fetch_complete")
    return PinnedFederalRegisterDoc(
        document_number=number,
        docket_ids=_normalize_docket_ids(raw_dockets if isinstance(raw_dockets, list) else []),
        publication_date=publication_date,
        doc_type=_one_line(payload.get("type")),
        action=_one_line(payload.get("action")),
        title=title,
        citation=_one_line(payload.get("citation")),
        dates_caption=_one_line(payload.get("dates")),
        effective_on=_one_line(payload.get("effective_on")),
        comments_close_on=_one_line(payload.get("comments_close_on")),
        rin=", ".join(_one_line(item) for item in raw_rins if item) if isinstance(raw_rins, list) else "",
        html_url=html_url,
        api_url=api_url,
        body_html_url=body_html_url,
        http_status=http_status,
        raw_api_sha256=hashlib.sha256(raw_api).hexdigest(),
        raw_body_html_sha256=hashlib.sha256(raw_body).hexdigest(),
        clean_text=clean_text,
        acquired_at=utc_now(),
        truncated=truncated,
    )


def render_pinned_fr_markdown(doc: PinnedFederalRegisterDoc) -> str:
    """Render a pinned document as Markdown with a contiguous provenance header block."""
    docket_ids = tuple(_one_line(item) for item in doc.docket_ids)
    headers = (
        ("Published", f"{doc.publication_date}T00:00:00Z"),
        ("Source-URL", doc.html_url),
        ("Source-Backend", SOURCE_BACKEND),
        ("Acquired-At", doc.acquired_at),
        ("Origin-ID", canonical_origin_id(SimpleNamespace(url=doc.html_url))),
        ("Document-Number", doc.document_number),
        ("Docket-ID", docket_ids[0] if docket_ids else "unknown"),
        ("Docket-IDs", ", ".join(docket_ids)),
        ("FR-Citation", doc.citation),
        ("FR-Action", doc.action),
        ("FR-Dates", doc.dates_caption),
        ("RIN", doc.rin),
        ("HTTP-Status", doc.http_status),
        ("Raw-API-SHA256", doc.raw_api_sha256),
        ("Raw-Body-HTML-SHA256", doc.raw_body_html_sha256),
        ("Taint", TAINT_EXTERNAL_WEB),
    )
    lines = [f"# {_one_line(doc.title)}", ""]
    lines.extend(f"{key}: {_one_line(value)}" for key, value in headers)
    lines.extend(["", doc.clean_text, ""])
    return "\n".join(lines)


def _require_empty_or_missing(directory: Path) -> None:
    try:
        with directory_fd(directory) as fd:
            if os.listdir(fd):
                raise ValueError("docket out_dir must be a new or empty directory")
    except FileNotFoundError:
        return


def _write_new_file_at(dir_fd: int, name: str, data: bytes, assert_alive: Callable[[], None]) -> None:
    """Durably publish ``name`` inside an already-open directory without resolving the directory's path.

    The caller has verified the directory is empty. ``assert_alive`` runs before the temporary file
    is created and again immediately before it is renamed into place.
    """
    assert_alive()
    tmp_name = f".frontier-{uuid4().hex}.tmp"
    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        assert_alive()
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    finally:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass


def gather_pinned_docket(
    doc_specs: Sequence[tuple[str, str]],
    out_dir: Path,
    *,
    timeout_sec: float = 25.0,
    killswitch: KillSwitch | None = None,
    opener=None,
    max_text_chars_by_doc: dict[str, int] | None = None,
) -> dict:
    """Fetch pinned documents into a new or empty directory with a portable receipt and manifest.

    All inputs are validated before the first request, and all documents are fetched before the first
    write, so a failed acquisition leaves no partial corpus. ``SOURCE_MANIFEST.sha256`` is written
    last, so a run stopped mid-write never leaves a manifest behind. One kill-switch checkpoint covers
    every fetch and write. All writes go through a single directory descriptor, so a path swapped
    after it is opened cannot redirect them. The returned dict is the receipt plus ``receipt_sha256``
    and ``manifest_sha256``.

    ``opener`` is a trusted test seam; see ``fetch_pinned_federal_register_document``. The default
    transport disables environment proxies and refuses redirects fail-closed.
    """
    specs = [(validate_doc_number(number), name) for number, name in doc_specs]
    if not specs:
        raise ValueError("gather_pinned_docket requires at least one document spec")
    reserved = {_RECEIPT_NAME.casefold(), _MANIFEST_NAME.casefold()}
    seen_numbers: set[str] = set()
    seen_names: set[str] = set()
    for number, name in specs:
        if not isinstance(name, str):
            raise ValueError("Output filename must be a string")
        safe_component(name)
        if (
            name.startswith(".")
            or not name.endswith(".md")
            or name.casefold() in reserved
            or any(unicodedata.category(ch).startswith("C") for ch in name)
        ):
            raise ValueError(f"Output filename must be a plain .md filename: {name!r}")
        if number in seen_numbers or name.casefold() in seen_names:
            raise ValueError("Document numbers and output filenames must be unique")
        seen_numbers.add(number)
        seen_names.add(name.casefold())
    limits = dict(max_text_chars_by_doc or {})
    if set(limits) - seen_numbers:
        raise ValueError("max_text_chars_by_doc names a document that is not in doc_specs")

    raw_out = Path(out_dir)
    if ".." in raw_out.parts:
        raise ValueError("Parent traversal is not allowed in docket out_dir")
    # Early refusal only. The path it resolves is not used: the later opens walk the unresolved
    # path with O_NOFOLLOW, so a component swapped for a symlink fails closed.
    assert_non_symlink_dir(raw_out)
    target = raw_out.absolute()
    _require_empty_or_missing(target)
    checkpoint = (
        _take_checkpoint(killswitch, "gather_pinned_docket") if killswitch is not None else None
    )

    def assert_alive(action: str) -> None:
        if killswitch is not None:
            _assert_checkpoint(killswitch, checkpoint, action)

    fetched: list[tuple[str, PinnedFederalRegisterDoc]] = []
    for number, name in specs:
        assert_alive("before_filing_fetch")
        doc = fetch_pinned_federal_register_document(
            number,
            timeout_sec=timeout_sec,
            killswitch=killswitch,
            opener=opener,
            max_text_chars=limits.get(number),
            killswitch_checkpoint=checkpoint,
        )
        fetched.append((name, doc))

    assert_alive("before_write_outputs")
    # directory_fd walks and creates each component relative to its parent descriptor with O_NOFOLLOW.
    with directory_fd(target, create=True) as out_fd:
        if os.listdir(out_fd):
            raise ValueError("docket out_dir must be a new or empty directory")

        def write_output(name: str, data: bytes, action: str) -> None:
            _write_new_file_at(out_fd, name, data, lambda: assert_alive(action))

        records: list[dict] = []
        manifest_entries: list[tuple[str, str]] = []
        for name, doc in fetched:
            rendered = render_pinned_fr_markdown(doc).encode("utf-8")
            write_output(name, rendered, "write_source")
            digest = hashlib.sha256(rendered).hexdigest()
            manifest_entries.append((name, digest))
            record = asdict(doc)
            del record["clean_text"]
            record.update({
                "docket_ids": list(doc.docket_ids),
                "rel_path": name,
                "sha256": digest,
                "origin_id": canonical_origin_id(SimpleNamespace(url=doc.html_url)),
                "source_backend": SOURCE_BACKEND,
                "taint": TAINT_EXTERNAL_WEB,
            })
            records.append(record)

        receipt = {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "captured_at_utc": utc_now(),
            "backend": SOURCE_BACKEND,
            "admitted_count": len(records),
            "estimated_cost_usd": 0.0,
            "documents": records,
        }
        receipt_bytes = canonical_json(receipt) + b"\n"
        receipt_sha256 = hashlib.sha256(receipt_bytes).hexdigest()
        write_output(_RECEIPT_NAME, receipt_bytes, "before_write_receipt")
        manifest_entries.append((_RECEIPT_NAME, receipt_sha256))

        manifest_bytes = "".join(f"{digest}  {rel}\n" for rel, digest in sorted(manifest_entries)).encode("utf-8")
        write_output(_MANIFEST_NAME, manifest_bytes, "before_write_manifest")
    return {
        **receipt,
        "receipt_sha256": receipt_sha256,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Part 2: deterministic parser
# ---------------------------------------------------------------------------

_MONTHS = (
    "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december",
)
_DATE = rf"(?:{'|'.join(_MONTHS)})\s+\d{{1,2}}\s*,\s*\d{{4}}"
_DATE_RE = re.compile(rf"\b({_DATE})\b", re.IGNORECASE)

_HEADER_LINE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):(?:[ \t]+(.*))?$")
_PUBLISHED_RE = re.compile(r"(\d{4}-\d{2}-\d{2})(?:T[0-9:.]+(?:Z|[+-]\d{2}:\d{2})?)?")
_FOOTER_DOC_RE = re.compile(r"\bFR\s+Doc\.?\s+(\d{4}-\d{5})\s+Filed\b", re.IGNORECASE)
_TARGET_DOC_RE = re.compile(
    r"\b(?:FR\s+(?:Rule\s+)?Doc(?:ument|\.)?(?:\s+No\.)?|rule\s+document)\s+(\d{4}-\d{5})\b(?!\s+Filed\b)",
    re.IGNORECASE,
)
_BODY_DOCKET_RE = re.compile(r"\[([^\[\]]{3,200})\]")
# Docket tokens are split on separators and checked part by part, which stays linear on hostile input.
_DOCKET_CANDIDATE_RE = re.compile(r"[\w-]+")
_DOCKET_SEPARATOR_RE = re.compile(r"([-_])")
_DOCKET_PART_RE = re.compile(r"[A-Z0-9]+")
_DOCKET_YEAR_RE = re.compile(r"(?:19|20)\d{2}")
_DOCKET_SERIAL_RE = re.compile(r"\d{3,6}")
_PREAMBLE_END_RE = re.compile(r"\bSUMMARY\s*:|\bSUPPLEMENTARY\s+INFORMATION\b")
_TRUNCATION_RE = re.compile(r"^\[\.\.\. full Federal Register text truncated at \d+ chars;", re.MULTILINE)

_TOKEN_RE = re.compile(r"\S+")
_PAGE_MARKER_RE = re.compile(r"Start\s+Printed\s+Page\s+\d+")
_PARAGRAPH_GAP_RE = re.compile(r"\n[ \t]*\n")
_ABBREVIATIONS = frozenset({
    "doc.", "no.", "nos.", "u.s.", "u.s.c.", "c.f.r.", "p.m.", "a.m.", "e.g.", "i.e.", "sec.", "secs.",
    "pp.", "p.", "st.", "mr.", "ms.", "mrs.", "dr.", "vol.", "pub.", "l.", "fed.", "reg.", "inc.", "v.",
})
_CLOSERS = "\"'”’)]"
_OPENERS = "\"'“‘([§"

_QUOTED = (
    r"(?:“[^“”]{1,240}”"
    r'|"[^"]{1,240}"'
    r"|‘[^‘’]{1,240}’"
    r"|(?<!\w)'[^']{1,240}'(?!\w))"
)
_REPLACEMENT_RE = re.compile(
    rf"(?P<old>{_QUOTED})\s*,?\s*(?:"
    r"(?:is|are)\s+(?:hereby\s+)?(?:corrected|revised|changed|amended)\s+to\s+(?:read|say)(?:\s+as\s+follows)?"
    r"|should\s+(?:instead\s+)?(?:read|be)"
    r"|to\s+read"
    r"|and\s+add(?:ing)?(?:\s+in\s+(?:its|their)\s+place)?"
    rf")\s*[:,]?\s*(?P<new>{_QUOTED})",
    re.IGNORECASE,
)
_CHANGE_VERB_RE = re.compile(
    r"\b(?:extend(?:ed|s|ing)?|reopen(?:ed|s|ing)?|delay(?:ed|s|ing)?|postpon(?:e|ed|es|ing)"
    r"|defer(?:red|s|ring)?|pushed|changed|moved|corrected\s+to\s+read|(?:corrected|revised|amended)\s+from)\b",
    re.IGNORECASE,
)
# A date amendment needs wording that itself makes the change. History and suggestions do not qualify.
_OPERATIVE_RE = re.compile(
    r"\b(?:is|are|has\s+been|have\s+been|is\s+being|are\s+being|will\s+be|shall\s+be)\s+"
    r"(?:hereby\s+)?(?:further\s+)?"
    r"(?:(?:corrected|revised|changed|amended)\s+(?:to\s+(?:read|say)|from)\b"
    r"|(?:extended|reopened|delayed|postponed|moved|stayed|changed|suspended|deferred|pushed)\b)"
    # A newly announced effective date is itself operative wording.
    r"|\beffective\s+date\b.{0,200}?\b(?:(?:is|will\s+be|shall\s+be)\s+(?:hereby\s+)?"
    rf"(?:now\b|(?:on\s+)?{_DATE}\s*,?\s*(?:instead\s+of|rather\s+than)\b)|(?:will|shall)\s+now\s+be\b)"
    r"|\bnew\s+effective\s+date\b.{0,200}?\b(?:is|will\s+be|shall\s+be)\b"
    r"|\bhereby\s+(?:extends?|reopens?|delays?|postpones?|amends?|corrects?|changes?|moves?|stays?)\b"
    r"|\b(?:is|are)\s+(?:hereby\s+)?"
    r"(?:extending|reopening|delaying|postponing|amending|correcting|changing|moving|staying)\b"
    r"|\b(?:this\s+(?:document|notice|action|rule|correction|amendment)|we|the\s+(?:agency|department))\s+"
    r"(?:also\s+)?(?:extends?|reopens?|delays?|postpones?)\b"
    r"|(?-i:\b[A-Z]{2,10}\s+(?:extends|reopens|delays|postpones)\b)"
    r"|\bamends\b.{0,120}?\bDATES\b",
    re.IGNORECASE,
)
_PROPOSABLE_VERBS = r"(?:extend|reopen|delay|postpone|change|move|amend|revise|correct|stay|remove|replace)"
_PROPOSABLE_PARTICIPLES = (
    r"(?:extending|reopening|delaying|postponing|changing|moving|amending|revising|correcting|staying"
    r"|removing|replacing)"
)
_PROPOSAL_RE = re.compile(
    r"\bpropos(?:es|ed|ing)\s+to\b"
    r"|\bpropos(?:es|ing)\s+(?:an?\s+)?(?:extension|delay|postponement|reopening)\b"
    rf"|\b(?:would|could|might|may)\s+(?:be\s+)?(?:further\s+)?{_PROPOSABLE_VERBS}(?:d|ed|s)?\b"
    rf"|\bconsider(?:s|ed|ing)?\s+(?:whether\s+to\s+{_PROPOSABLE_VERBS}|{_PROPOSABLE_PARTICIPLES})\b"
    r"|\bnotice\s+of\s+proposed\s+rule[\s-]?making\b",
    re.IGNORECASE,
)
# Any of these in a clause bars it from amending a date, even beside operative wording. They are kept
# out of _PROPOSAL_RE because that pattern also classifies whole filings from their ACTION line.
_PROPOSAL_CLAUSE_RE = re.compile(
    r"\bproposed[\s-]+rule"
    r"|\bin\s+the\s+proposed\b"
    r"|\bpropos(?:es|ed|ing)\s+to\b"
    r"|\bwould\s+(?:extend|reopen|delay)"
    r"|\bproposals?\b",
    re.IGNORECASE,
)
_PROPOSAL_ACTION_PREFIXES = ("proposed rule", "notice of proposed rulemaking", "proposal")
_BODY_ACTION_RE = re.compile(r"^ACTION:[ \t]*(?:\n[ \t]*){0,3}(\S.*)$", re.MULTILINE)
_FROM_TO_RE = re.compile(rf"\bfrom\s+({_DATE})\s*,?\s*(?:to|until|through)\s+({_DATE})", re.IGNORECASE)
_NEW_DATE_RE = re.compile(rf"\b(?:to\s+read|to|until|through)\s*:?\s*[\"'“‘]?\s*({_DATE})", re.IGNORECASE)
_PRIOR_DATE_RE = re.compile(
    r"(?:\b(?:scheduled|set|due|slated)\s+to\s+(?:close|end|expire|take\s+effect|become\s+effective)\s+(?:on\s+)?"
    r"|\boriginally\s+(?:scheduled\s+for|set\s+for|closing|ending|due|effective)\s+(?:on\s+|by\s+)?"
    r"|\b(?:which|that)\s+(?:was\s+to\s+)?(?:close[sd]?|end(?:s|ed)?)\s+(?:on\s+)?"
    r"|\b(?:instead\s+of|rather\s+than)\s+)"
    rf"({_DATE})",
    re.IGNORECASE,
)
_RECEIVED_BY_RE = re.compile(
    r"\bcomments?\b.{0,200}?\b(?:must\s+(?:now\s+)?be\s+(?:received|submitted|postmarked)"
    r"|(?:are|is)(?:\s+now)?\s+due|should\s+be\s+(?:received|submitted)|will\s+be\s+accepted)\b"
    rf".{{0,60}}?\b({_DATE})",
    re.IGNORECASE,
)
_SUBMIT_BY_RE = re.compile(
    r"\bsubmit\s+(?:your\s+|written\s+)?comments\b.{0,80}?\b(?:on\s+or\s+before|by|no\s+later\s+than)\s+"
    rf"({_DATE})",
    re.IGNORECASE,
)
_ASSERTED_CHANGE_RE = re.compile(
    r"\bcomment\s+(?:period|deadline)\b.{0,300}?\b(?:is|has\s+been|is\s+being|will\s+be)\s+(?:hereby\s+)?"
    r"(?:extended|reopened)\b"
    r"|\beffective\s+date\b.{0,300}?\b(?:is|has\s+been|is\s+being|will\s+be)\s+(?:hereby\s+)?(?:further\s+)?"
    r"(?:delayed|postponed|stayed|extended)\b"
    r"|\b(?:is|are)\s+(?:hereby\s+)?(?:extending|reopening)\s+the\s+(?:public\s+)?comment\s+period\b"
    r"|\b(?:is|are)\s+(?:hereby\s+)?(?:delaying|postponing|staying)\s+the\s+effective\s+date\b",
    re.IGNORECASE,
)
_EFFECTIVE_RES = (
    re.compile(
        r"\b(?:rule|correction|amendment|amendments|regulation|regulations|action)\s+(?:is|are|will\s+be|becomes?)\s+"
        rf"effective\s+(?:on\s+|as\s+of\s+|beginning\s+)?({_DATE})",
        re.IGNORECASE,
    ),
    re.compile(
        rf"^(?:DATES?\s*:\s*)?Effective(?:\s+dates?)?\s*:?\s*(?:on\s+)?({_DATE})",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\beffective\s+date\s*(?::|is|of\s+this\s+(?:rule|correction)\s+is)\s*({_DATE})",
        re.IGNORECASE,
    ),
)

# How a sentence refers to a rule other than the correction it appears in. "the final rule corrections"
# names the corrections, so a following "correction" or "amendment" disqualifies the rule reference.
_RULE_REF = (
    r"\b(?:(?:the\s+)?(?:FR\s+(?:Rule\s+)?Doc(?:ument|\.)?(?:\s+No\.)?|rule\s+document)\s+\d{4}-\d{5}"
    r"|(?:the|this)\s+(?:interim\s+final\s+|interim\s+|final\s+)?rule\b"
    r"(?!\s+(?:corrections?|amendments?|document)\b))"
)
_RULE_REF_RE = re.compile(_RULE_REF, re.IGNORECASE)
_CORRECTION_OF_RULE_RE = re.compile(
    r"\b(?:corrections?|correcting\s+amendments?|technical\s+(?:amendments?|corrections?))\s+"
    rf"(?:to|of|for|in)\s+{_RULE_REF}",
    re.IGNORECASE,
)
_EFFECTIVE_DATE_OF_RE = re.compile(
    r"\beffective\s+date\s+(?:of|for)\s+(?P<subject>.{1,200}?)"
    r"(?::|\s(?:is|will\s+(?:now\s+)?be|shall\s+(?:now\s+)?be|has\s+been|remains?|becomes?))\s+"
    r"(?:(?:hereby|now|instead|set\s+(?:as|at|for|to))\s+){0,3}(?:on\s+)?"
    rf"(?P<date>{_DATE})",
    re.IGNORECASE,
)
# A new effective date announced with or without naming the rule it belongs to.
_EFFECTIVE_ANNOUNCEMENT_RE = re.compile(
    r"\b(?:new|revised|updated|amended)\s+effective\s+dates?\b"
    r"|\beffective\s+date\b.{0,200}?\b(?:(?:is|are|will\s+be|shall\s+be)\s+(?:hereby\s+)?now\b"
    r"|(?:will|shall)\s+now\s+be\b"
    r"|(?:is|will\s+be|shall\s+be|has\s+been)\s+(?:hereby\s+)?(?:(?:re)?set|established)\s+(?:as|at|for|to)\b)",
    re.IGNORECASE,
)
_EFFECTIVE_DATE_OF_REF_RE = re.compile(rf"\beffective\s+date\s+(?:of|for)\s+{_RULE_REF}", re.IGNORECASE)
# The baseline's effective date is stated to be something, whether or not a parseable date follows.
_EFFECTIVE_DATE_OF_IS_RE = re.compile(
    rf"\beffective\s+date\s+(?:of|for)\s+{_RULE_REF}.{{0,200}}?\s(?:is|will\s+(?:now\s+)?be|shall\s+(?:now\s+)?be)\s",
    re.IGNORECASE,
)
_EFFECTIVE_UNCHANGED_RE = re.compile(
    r"\b(?:unchanged|unaffected|not\s+(?:being\s+)?(?:changed|affected|altered|amended|modified|revised)"
    r"|(?:does|do|will)\s+not\s+(?:change|affect|alter|modify|amend)|remains?\s+the\s+same)\b",
    re.IGNORECASE,
)
# The correction's own timing says nothing about when the corrected rule takes effect.
_OWN_EFFECTIVE_RE = re.compile(
    r"\beffective\s+dates?\s+(?:of|for)\s+(?:(?:this|these|the)\s+){1,2}"
    r"(?:corrections?|correcting\s+amendments?|technical\s+(?:amendments?|corrections?))\b",
    re.IGNORECASE,
)

# Relative shifts, stays, and suspensions of an effective date or of the rule itself.
_EFFECTIVE_SUBJECT = r"(?<![\w-])(?:effective\s+dates?|effectiveness)\b"
_EFFECTIVE_GAP = r"(?:(?!\b(?:unchanged|unaffected)\b).){0,200}?"
_BE_FORMS = r"(?:is|are|has\s+been|have\s+been|is\s+being|are\s+being|will\s+be|shall\s+be)"
_SHIFT_PARTICIPLE = (
    r"(?:delayed|postponed|stayed|suspended|deferred|extended|moved|pushed|changed|revised|reset|amended"
    r"|rescheduled|tolled)"
)
_SHIFT_FINITE = (
    r"(?:delays|delayed|postpones|postponed|stays|stayed|suspends|suspended|defers|deferred|extends|extended"
    r"|moves|moved|pushes|pushed|changes|changed|reschedules|rescheduled|tolls|tolled)"
)
_SHIFT_PROGRESSIVE = (
    r"(?:delaying|postponing|staying|suspending|deferring|extending|moving|pushing|changing|rescheduling|tolling)"
)
_SHIFT_BARE = r"(?:delay|postpone|stay|suspend|defer|extend|move|push|change|reschedule|toll)"
_EFFECTIVE_OBJECT = r"\s+(?:back\s+)?(?:the|its)\s+(?:[\w-]+\s+){0,3}?(?:effective\s+dates?|effectiveness)\b"
_EFFECTIVE_SHIFT_RE = re.compile(
    "|".join((
        rf"{_EFFECTIVE_SUBJECT}{_EFFECTIVE_GAP}\b{_BE_FORMS}\s+"
        rf"(?:(?:hereby|further|now|also|temporarily|indefinitely)\s+){{0,3}}{_SHIFT_PARTICIPLE}\b",
        rf"{_EFFECTIVE_SUBJECT}{_EFFECTIVE_GAP}\b(?:delayed|postponed|deferred|extended|moved|pushed)\s+"
        r"(?:back|out|forward|up|by|for|until|pending|indefinitely)\b",
        rf"{_EFFECTIVE_SUBJECT}{_EFFECTIVE_GAP}\b(?:stayed|suspended)\b",
        rf"{_EFFECTIVE_SUBJECT}{_EFFECTIVE_GAP}\b(?:is|will\s+be|shall\s+be)\s+(?:hereby\s+)?"
        r"(?:to\s+be\s+(?:determined|announced|established)|indefinite)\b",
        rf"\b{_SHIFT_FINITE}{_EFFECTIVE_OBJECT}",
        rf"\b(?:is|are)\s+(?:hereby\s+)?{_SHIFT_PROGRESSIVE}{_EFFECTIVE_OBJECT}",
        rf"\b(?:hereby|we|the\s+(?:agency|department)|(?-i:[A-Z]{{2,10}}))\s+(?:also\s+)?{_SHIFT_BARE}"
        rf"{_EFFECTIVE_OBJECT}",
        r"\b(?:announces|announcing|issues|issuing)\s+(?:an?|the)\s+(?:(?!without\b)[\w-]+\s+){0,3}?"
        r"(?:delay|postponement|stay|suspension)\s+(?:of|in)\s+(?:(?:the|its)\s+)?(?:[\w-]+\s+){0,3}?"
        r"(?:effective\s+date|effectiveness)\b",
        rf"{_RULE_REF}.{{0,200}}?\b{_BE_FORMS}\s+(?:(?:hereby|temporarily|indefinitely)\s+)?(?:suspended|stayed)\b",
        r"\b(?:hereby\s+(?:suspends?|stays?)|suspends|(?:is|are)\s+(?:hereby\s+)?(?:suspending|staying))\s+"
        rf"{_RULE_REF}",
    )),
    re.IGNORECASE,
)
# Federal Register wording for a rule having force or effect.
_FORCE_VERB = (
    r"(?:takes?\s+effect"
    r"|(?:go|goes|come|comes|enter|enters)\s+into\s+(?:effect|force)"
    r"|(?:is|are|be|becomes?|remains?)\s+(?:(?:now|then|instead)\s+)?"
    r"(?:(?:in\s+)?(?:effect|force)|effective|operative))"
)
_RULE_EFFECTIVE_RE = re.compile(
    rf"(?P<subject>{_RULE_REF})(?P<gap>.{{0,200}}?)"
    # The modal belongs to the verb, so that it stays out of the gap read for the subject.
    rf"(?:\b(?:(?:will|shall|may)\s+(?:(?:now|then|instead)\s+)?)?{_FORCE_VERB}\b"
    r"|(?:'s|’s)\s+effective\s+date\s+(?:is|will\s+be))"
    rf"\s+(?:on\s+|as\s+of\s+|beginning\s+)?(?P<date>{_DATE})",
    re.IGNORECASE,
)
# The correction's own noun phrase sitting directly before the verb makes it the subject.
_OWN_SUBJECT_TAIL_RE = re.compile(
    r"\b(?:this\s+(?:correction|document|action|notice)|(?:the|these|this)\s+corrections?"
    r"|correcting\s+amendments?|technical\s+(?:amendments?|corrections?))\s*$",
    re.IGNORECASE,
)

# An announcement that leads with its date: "Effective September 1, 2025, the interim final rule ...".
_DATE_FIRST_RE = re.compile(
    r"(?:^|[:;,.(—–]|\b(?:that|and)\b)\s*"
    r"(?P<lead>effective(?:\s+dates?)?(?:\s*:)?|as\s+of|beginning|starting|on)\s+"
    rf"(?:(?:on|as\s+of|beginning|starting)\s+)?(?P<date>{_DATE})",
    re.IGNORECASE,
)
# "On <date>" and similar also open plain history, so only an "Effective" lead stands without one of these.
_TAKES_EFFECT_RE = re.compile(rf"\b{_FORCE_VERB}\b", re.IGNORECASE)
_RULE_MENTION_RE = re.compile(
    r"\b(?:(?:(?:the|this|that)\s+)?(?:interim\s+final|interim|final)\s+rule|(?:the|this|that)\s+rule)\b"
    r"(?!\s+(?:corrections?|amendments?|document)\b)",
    re.IGNORECASE,
)
# A document number directly qualifying a rule mention says which rule the mention means.
_BOUND_DOC_RE = re.compile(
    r"(?:['’]s)?\s*[,(]?\s*(?:(?:(?:published|issued)\s+)?(?:in|at|as|under)\s+)?\(?\s*"
    rf"(?:{_TARGET_DOC_RE.pattern})",
    re.IGNORECASE,
)
# Directly after the date, the filing acting on its own behalf is giving its own timing.
_DATE_FIRST_OWN_ACTION_RE = re.compile(
    r"\s*[,:;—–-]?\s*(?:this\s+(?:document|action|notice)"
    r"|(?:(?:the|these|this)\s+){0,2}"
    r"(?:corrections?|correcting\s+amendments?|technical\s+(?:amendments?|corrections?)))"
    r"\s+(?:corrects?|fix(?:es)?|makes?\s+(?:the\s+following\s+|technical\s+)?corrections?"
    r"|(?:is|are)\s+effective|takes?\s+effect|becomes?\s+effective)\b",
    re.IGNORECASE,
)


def _docket_tokens(text: str) -> list[str]:
    """Return docket-shaped tokens: an uppercase prefix, then a year part and a 3-6 digit serial."""
    tokens: list[str] = []
    for candidate in _DOCKET_CANDIDATE_RE.findall(text):
        pieces = _DOCKET_SEPARATOR_RE.split(candidate)  # words at even indexes, separators between them
        words = pieces[::2]
        start = end = None
        for index, word in enumerate(words):
            if _DOCKET_PART_RE.fullmatch(word) is None:
                if end is not None:
                    break
                start = None
            elif start is None:
                if word[0].isalpha():
                    start = index
            elif (
                index >= start + 2
                and _DOCKET_YEAR_RE.fullmatch(words[index - 1])
                and _DOCKET_SERIAL_RE.fullmatch(word)
            ):
                end = index
        if start is not None and end is not None:
            tokens.append("".join(pieces[2 * start:2 * end + 1]))
    return tokens


def _to_iso(english_date: str) -> str | None:
    month_name, day, year = re.split(r"[\s,]+", english_date.strip())
    try:
        return date(int(year), _MONTHS.index(month_name.lower()) + 1, int(day)).isoformat()
    except ValueError:
        return None


def _valid_iso(value: str) -> str | None:
    try:
        return validate_iso_date(value) if value else None
    except ValueError:
        return None


def _split_sentences(text: str) -> list[tuple[str, str]]:
    """Return ``(whitespace_collapsed_sentence, verbatim_source_slice)`` pairs.

    Matching runs on the collapsed form so line wraps never matter; quotes come from the source.
    """
    markers = [match.span() for match in _PAGE_MARKER_RE.finditer(text)]
    tokens: list[re.Match] = []
    marker_index = 0
    for token in _TOKEN_RE.finditer(text):
        while marker_index < len(markers) and markers[marker_index][1] <= token.start():
            marker_index += 1
        if marker_index < len(markers) and markers[marker_index][0] <= token.start():
            continue
        tokens.append(token)

    sentences: list[tuple[str, str]] = []
    first = 0
    for index, token in enumerate(tokens):
        boundary = index == len(tokens) - 1
        if not boundary:
            word = token.group(0)
            following = tokens[index + 1].group(0)
            bare = word.rstrip(_CLOSERS)
            if (
                bare.endswith(".")
                and bare.lstrip(_OPENERS).lower() not in _ABBREVIATIONS
                and not re.fullmatch(r"[A-Z]\.", bare)
                and (following[0].isupper() or following[0].isdigit() or following[0] in _OPENERS)
            ):
                boundary = True
            elif (
                _PARAGRAPH_GAP_RE.search(text, token.end(), tokens[index + 1].start())
                and not word.endswith(",")
                and not (following[0].islower() or following[0] in "\"'“‘")
            ):
                boundary = True
        if boundary:
            flat = " ".join(item.group(0) for item in tokens[first:index + 1])
            sentences.append((flat, text[tokens[first].start():token.end()]))
            first = index + 1
    return sentences


def _classify_field(context: str) -> str:
    lowered = context.lower()
    comment_at = lowered.rfind("comment")
    effective_at = lowered.rfind("effective")
    if comment_at > effective_at:
        return "comment_deadline"
    if effective_at > comment_at:
        return "effective_date"
    return "dates_caption"


def _date_amendment(field: str, from_text: str, to_text: str, quote: str) -> DateAmendment | None:
    from_date, to_date = _to_iso(from_text), _to_iso(to_text)
    if from_date is None or to_date is None:
        return None
    delta = (date.fromisoformat(to_date) - date.fromisoformat(from_date)).days
    return DateAmendment(field, from_date, to_date, delta, quote)


def _parse_replacements(flat: str, quote: str) -> tuple[list[DateAmendment], list[TechnicalAmendment], bool]:
    """Parse quoted old-to-new replacement clauses; the final flag reports whether any clause matched."""
    dated: list[DateAmendment] = []
    technical: list[TechnicalAmendment] = []
    previous_end = 0
    matched = False
    for match in _REPLACEMENT_RE.finditer(flat):
        matched = True
        old, new = match.group("old")[1:-1], match.group("new")[1:-1]
        old_dates = list(_DATE_RE.finditer(old))
        new_dates = [item.group(1) for item in _DATE_RE.finditer(new)]
        lead = flat[previous_end:match.start()]
        previous_end = match.end()
        changed = 0
        if old_dates and len(old_dates) == len(new_dates):
            for old_date, new_date in zip(old_dates, new_dates):
                if _to_iso(old_date.group(1)) == _to_iso(new_date):
                    continue
                field = _classify_field(f"{lead} {old[:old_date.start()]}")
                amendment = _date_amendment(field, old_date.group(1), new_date, quote)
                if amendment is None:
                    technical.append(TechnicalAmendment("unresolved_date_change", quote))
                else:
                    dated.append(amendment)
                changed += 1
        elif old_dates or new_dates:
            technical.append(TechnicalAmendment("unresolved_date_change", quote))
            changed += 1
        if not changed:
            if "heading" in lead.lower():
                kind = "heading_number_correction" if old.strip().isdigit() else "heading_correction"
            else:
                kind = "text_correction"
            technical.append(TechnicalAmendment(kind, quote))
    return dated, technical, matched


def _parse_narrative_change(
    flat: str, quote: str, previous_flat: str,
) -> tuple[DateAmendment | None, TechnicalAmendment | None]:
    """Parse unquoted extension or delay language about a comment period or effective date."""
    lowered = flat.lower()
    if "comment" not in lowered and "effective" not in lowered:
        return None, None
    verb = _CHANGE_VERB_RE.search(flat)
    if verb is not None:
        span = _FROM_TO_RE.search(flat)
        if span is not None:
            field = _classify_field(flat[:span.start()])
            if field == "dates_caption":
                field = _classify_field(flat)
            return _date_amendment(field, span.group(1), span.group(2), quote), None

    received = _RECEIVED_BY_RE.search(flat)
    prior = _PRIOR_DATE_RE.search(flat)
    if received is not None and prior is not None and received.group(1) != prior.group(1):
        return _date_amendment("comment_deadline", prior.group(1), received.group(1), quote), None

    # "The effective date is now B instead of A" is an unambiguous pair without any change verb.
    if (
        prior is not None
        and "comment" not in lowered
        and (_EFFECTIVE_ANNOUNCEMENT_RE.search(flat) or _EFFECTIVE_DATE_OF_RE.search(flat))
    ):
        others = {_to_iso(item.group(1)): item.group(1) for item in _DATE_RE.finditer(flat)}
        others.pop(_to_iso(prior.group(1)), None)
        if len(others) == 1:
            new_text = next(iter(others.values()))
            amendment = _date_amendment("effective_date", prior.group(1), new_text, quote)
            if amendment is not None:
                return amendment, None

    if verb is not None:
        target = _NEW_DATE_RE.search(flat, verb.end())
        if target is not None:
            prior = prior or _PRIOR_DATE_RE.search(previous_flat)
            field = _classify_field(flat[:verb.start()])
            if field == "dates_caption":
                field = _classify_field(flat)
            if prior is not None:
                amendment = _date_amendment(field, prior.group(1), target.group(1), quote)
                if amendment is not None:
                    return amendment, None
            return None, TechnicalAmendment("unresolved_date_change", quote)

    if _ASSERTED_CHANGE_RE.search(flat):
        return None, TechnicalAmendment("unresolved_date_change", quote)
    return None, None


def _gate_operative_changes(
    flat: str,
    quote: str,
    dated: list[DateAmendment],
    technical: list[TechnicalAmendment],
    *,
    narrative: bool,
    proposal_filing: bool,
) -> tuple[list[DateAmendment], list[TechnicalAmendment]]:
    """Withhold date amendments that the sentence does not actually put into operation.

    A clause with any proposal wording never amends a date. Pure proposal language becomes a
    non-operative note. Proposal framing mixed with operative wording, or a narrative date change
    without operative wording, is left unresolved for review.
    """
    unresolved = any(note.kind == "unresolved_date_change" for note in technical)
    if not dated and not unresolved:
        return dated, technical
    operative = bool(_OPERATIVE_RE.search(flat) or _RECEIVED_BY_RE.search(flat))
    proposal = proposal_filing or bool(_PROPOSAL_RE.search(flat) or _PROPOSAL_CLAUSE_RE.search(flat))
    if not proposal and (operative or not narrative or not dated):
        return dated, technical
    kind = "proposed_date_change_non_operative" if proposal and not operative else "unresolved_date_change"
    others = [note for note in technical if note.kind != "unresolved_date_change"]
    return [], [*others, TechnicalAmendment(kind, quote)]


def _scrub_effective_clause(flat: str) -> str:
    """Remove quoted replacements and the correction's own timing before effective-date matching."""
    scrubbed = _REPLACEMENT_RE.sub(" ", flat)
    scrubbed = _CORRECTION_OF_RULE_RE.sub("this correction", scrubbed)
    return _OWN_EFFECTIVE_RE.sub("own timing", scrubbed)


def _is_prospective_only(flat: str, proposal_filing: bool) -> bool:
    """Report whether a clause only proposes a change, with no operative wording."""
    return bool(proposal_filing or _PROPOSAL_RE.search(flat)) and _OPERATIVE_RE.search(flat) is None


def _unresolved_effective_change(
    flat: str,
    quote: str,
    dated: Sequence[DateAmendment],
    *,
    document_number: str,
    proposal_filing: bool,
) -> UnresolvedEffectiveChange | None:
    """Mark a relative shift, or an effective-date announcement with no parseable new date.

    A clause that already produced an effective-date amendment is explained by that pair. Announced
    dates that do parse are collected by ``_effective_date_statements`` instead.
    """
    if any(item.field == "effective_date" for item in dated) or _is_prospective_only(flat, proposal_filing):
        return None
    scrubbed = _scrub_effective_clause(flat)
    if _EFFECTIVE_SHIFT_RE.search(scrubbed) is None:
        if _EFFECTIVE_UNCHANGED_RE.search(scrubbed):
            return None
        undated_announcement = (
            _EFFECTIVE_ANNOUNCEMENT_RE.search(scrubbed) is not None and _DATE_RE.search(scrubbed) is None
        )
        undated_statement = (
            _EFFECTIVE_DATE_OF_IS_RE.search(scrubbed) is not None
            and _EFFECTIVE_DATE_OF_RE.search(scrubbed) is None
        )
        if not (undated_announcement or undated_statement):
            return None
    referenced = tuple(dict.fromkeys(
        number for number in _TARGET_DOC_RE.findall(flat) if number != document_number
    ))
    return UnresolvedEffectiveChange(referenced, quote)


def _date_first_statements(
    flat: str, quote: str, *, document_number: str, publication_date: str,
) -> list[EffectiveDateStatement]:
    """Read date-first announcements in a sentence that mentions a rule or cites a rule document.

    A cited document number scopes the statement to that document. A rule mention that no number
    directly qualifies also yields an unscoped statement, so a number cited elsewhere in the
    sentence (such as a prior correction) cannot move the date away from the baseline.
    """
    scrubbed = _scrub_effective_clause(flat)
    mentions = list(_RULE_MENTION_RE.finditer(scrubbed))
    others = tuple(dict.fromkeys(
        number for number in _TARGET_DOC_RE.findall(scrubbed) if number != document_number
    ))
    unbound = [item.group(0).casefold() for item in mentions if _BOUND_DOC_RE.match(scrubbed, item.end()) is None]
    statements: list[EffectiveDateStatement] = []
    for match in _DATE_FIRST_RE.finditer(scrubbed):
        stated = _to_iso(match.group("date"))
        if stated is None:
            continue
        if not match.group("lead").casefold().startswith("effective") and not _TAKES_EFFECT_RE.search(scrubbed):
            continue
        if _DATE_FIRST_OWN_ACTION_RE.match(scrubbed, match.end()) and "effective date" not in scrubbed.casefold():
            continue
        scopes = [others] if others else []
        # "Effective <publication date>, this rule ..." is how a filing dates itself.
        dates_itself = stated == publication_date and all(text.startswith("this ") for text in unbound)
        if unbound and not dates_itself:
            scopes.append(())
        statements.extend(EffectiveDateStatement(stated, scope, quote) for scope in scopes)
    return statements


def _effective_date_statements(
    sentences: Sequence[tuple[str, str]], *, document_number: str, publication_date: str, proposal_filing: bool,
) -> tuple[EffectiveDateStatement, ...]:
    """Collect effective dates stated for a prior rule, ignoring the filing's own effective date."""
    found: dict[tuple[str, tuple[str, ...], str], EffectiveDateStatement] = {}
    for flat, quote in sentences:
        announced = _scrub_effective_clause(flat)
        if _EFFECTIVE_ANNOUNCEMENT_RE.search(announced) and not _is_prospective_only(flat, proposal_filing):
            # Scope by the announcement's subject only; a document cited elsewhere does not narrow it.
            subject_ref = _EFFECTIVE_DATE_OF_REF_RE.search(announced)
            named = _TARGET_DOC_RE.findall(subject_ref.group(0)) if subject_ref else []
            others = tuple(dict.fromkeys(number for number in named if number != document_number))
            if others or not named:
                # Every date is recorded; the evaluator discounts the watched and amended-to dates.
                for item in _DATE_RE.finditer(announced):
                    stated = _to_iso(item.group(1))
                    if stated is not None:
                        found.setdefault((stated, others, quote), EffectiveDateStatement(stated, others, quote))
        if not _is_prospective_only(flat, proposal_filing):
            for item in _date_first_statements(
                flat, quote, document_number=document_number, publication_date=publication_date,
            ):
                found.setdefault((item.stated_date, item.referenced_doc_numbers, quote), item)
        if _REPLACEMENT_RE.search(flat):
            continue
        scrubbed = _CORRECTION_OF_RULE_RE.sub("this correction", flat)
        matches: list[tuple[str, re.Match]] = []
        for match in _EFFECTIVE_DATE_OF_RE.finditer(scrubbed):
            reference = _RULE_REF_RE.match(match.group("subject"))
            if reference is not None:
                matches.append((reference.group(0), match))
        matches.extend(
            (match.group("subject"), match)
            for match in _RULE_EFFECTIVE_RE.finditer(scrubbed)
            if not _OWN_SUBJECT_TAIL_RE.search(match.group("gap"))
        )
        for subject, match in matches:
            stated = _to_iso(match.group("date"))
            named = _TARGET_DOC_RE.findall(match.group(0))
            others = tuple(dict.fromkeys(number for number in named if number != document_number))
            if stated is None or (named and not others):
                continue
            # "This rule is effective <publication date>" is how a filing dates itself.
            if subject.casefold().startswith("this ") and stated == publication_date:
                continue
            found.setdefault((stated, others, quote), EffectiveDateStatement(stated, others, quote))
    return tuple(found.values())


def _extract_amendments(
    body: str, dates_caption: str, *, document_number: str, proposal_filing: bool,
) -> tuple[
    tuple[DateAmendment, ...], tuple[TechnicalAmendment, ...], tuple[UnresolvedEffectiveChange, ...],
]:
    dated: dict[tuple[str, str, str], DateAmendment] = {}
    technical: dict[tuple[str, str], TechnicalAmendment] = {}
    effective_changes: dict[str, UnresolvedEffectiveChange] = {}
    for section in (body, dates_caption):
        previous_flat = ""
        for flat, quote in _split_sentences(section):
            found_dated, found_technical, matched = _parse_replacements(flat, quote)
            if not matched:
                amendment, note = _parse_narrative_change(flat, quote, previous_flat)
                found_dated = [amendment] if amendment is not None else []
                found_technical = [note] if note is not None else []
            found_dated, found_technical = _gate_operative_changes(
                flat, quote, found_dated, found_technical,
                narrative=not matched, proposal_filing=proposal_filing,
            )
            if re.search(r"\bredesignat(?:e|ed|es|ing|ion)\b.*?\bas\b", flat, re.IGNORECASE):
                found_technical.append(TechnicalAmendment("cfr_redesignation", quote))
            for item in found_dated:
                dated.setdefault((item.field, item.from_date, item.to_date), item)
            for note in found_technical:
                technical.setdefault((note.kind, " ".join(note.clause_quote.split())), note)
            change = _unresolved_effective_change(
                flat, quote, found_dated, document_number=document_number, proposal_filing=proposal_filing,
            )
            if change is not None:
                effective_changes.setdefault(" ".join(quote.split()), change)
            previous_flat = flat
    return tuple(dated.values()), tuple(technical.values()), tuple(effective_changes.values())


def _first_stated_date(sentences: Sequence[str], patterns: Sequence[re.Pattern]) -> str | None:
    for flat in sentences:
        if _REPLACEMENT_RE.search(flat) or _PRIOR_DATE_RE.search(flat):
            continue
        for pattern in patterns:
            match = pattern.search(flat)
            if match is not None:
                iso = _to_iso(match.group(1))
                if iso is not None:
                    return iso
    return None


def _split_header_block(text: str) -> tuple[dict[str, str], str]:
    """Read headers only from the leading block so body text can never spoof provenance."""
    lines = text.split("\n")
    index = 0
    while index < len(lines) and not lines[index].strip():
        index += 1
    if index < len(lines) and lines[index].startswith("# "):
        index += 1
        while index < len(lines) and not lines[index].strip():
            index += 1
    headers: dict[str, str] = {}
    start = index
    while index < len(lines):
        match = _HEADER_LINE_RE.match(lines[index].rstrip())
        if match is None:
            break
        key, value = match.group(1).lower(), (match.group(2) or "").strip()
        if headers.get(key, value) != value:
            raise ValueError(f"Conflicting duplicate metadata header: {match.group(1)}")
        headers[key] = value
        index += 1
    if "source-url" not in headers and "document-number" not in headers:
        return {}, "\n".join(lines[start:])
    return headers, "\n".join(lines[index:])


def parse_federal_register_filing(
    text: str,
    *,
    source_path: str = "",
    source_sha256: str = "",
    provenance_verified: bool | None = None,
) -> DocketFiling:
    """Parse rendered or raw Federal Register text into a structured filing without any model call.

    A non-empty ``source_sha256`` must equal the SHA-256 of ``text`` as UTF-8. Pass a digest obtained
    independently of ``text`` (for example from a source manifest) to mark the filing
    ``provenance_verified``. Without one, the digest is computed here and the filing is unverified.
    ``provenance_verified=False`` withholds the mark; True cannot grant it without a matching digest.
    """
    actual_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if source_sha256 and source_sha256.lower() != actual_sha256:
        raise ValueError("source_sha256 does not match filing text")
    normalized = text.lstrip("﻿").replace("\r\n", "\n").replace("\r", "\n")
    headers, body = _split_header_block(normalized)
    flat_body = " ".join(_PAGE_MARKER_RE.sub(" ", body).split())

    document_number = headers.get("document-number", "")
    if not document_number:
        footers = set(_FOOTER_DOC_RE.findall(flat_body))
        document_number = footers.pop() if len(footers) == 1 else ""

    docket_ids = _normalize_docket_ids([headers.get("docket-id", ""), headers.get("docket-ids", "")])
    if not docket_ids:
        # Only the heading area is trusted; later bracketed mentions may cite unrelated dockets.
        end = _PREAMBLE_END_RE.search(body)
        preamble = body[:end.start()] if end else body[:4000]
        docket_ids = _normalize_docket_ids([
            token
            for bracket in _BODY_DOCKET_RE.findall(preamble)
            for token in _docket_tokens(bracket)
        ])

    published = _PUBLISHED_RE.fullmatch(headers.get("published", ""))
    publication_date = (_valid_iso(published.group(1)) if published else None) or ""
    source_url = headers.get("source-url", "")
    is_primary_gov = bool(
        _is_allowed_fr_url(source_url)
        and DOC_NUMBER_RE.fullmatch(document_number)
        and _url_binds_document(source_url, document_number)
        and publication_date
    )

    targets = tuple(dict.fromkeys(
        number for number in _TARGET_DOC_RE.findall(flat_body) if number != document_number
    ))

    action = headers.get("fr-action", "")
    action_line = _BODY_ACTION_RE.search(body)
    body_action = action_line.group(1).strip() if action_line else ""
    proposal_filing = any(
        value.casefold().startswith(_PROPOSAL_ACTION_PREFIXES) or _PROPOSAL_RE.search(value) is not None
        for value in (action, body_action)
    )
    action = action or body_action

    dates_caption = headers.get("fr-dates", "")
    sentences = [*_split_sentences(dates_caption), *_split_sentences(body)]
    stated = [flat for flat, _ in sentences]
    date_amendments, technical_amendments, effective_changes = _extract_amendments(
        body, dates_caption, document_number=document_number, proposal_filing=proposal_filing,
    )

    return DocketFiling(
        document_number=document_number,
        docket_ids=docket_ids,
        publication_date=publication_date,
        citation=headers.get("fr-citation", ""),
        action=action,
        source_url=source_url,
        source_backend=headers.get("source-backend", ""),
        is_primary_gov=is_primary_gov,
        target_doc_numbers=targets,
        effective_date=_first_stated_date(stated, _EFFECTIVE_RES),
        comment_deadline=_first_stated_date(stated, (_RECEIVED_BY_RE, _SUBMIT_BY_RE)),
        date_amendments=date_amendments,
        technical_amendments=technical_amendments,
        source_path=source_path,
        source_sha256=actual_sha256,
        text_truncated=_TRUNCATION_RE.search(body) is not None,
        provenance_verified=bool(source_sha256) and provenance_verified is not False,
        effective_date_statements=_effective_date_statements(
            sentences,
            document_number=document_number,
            publication_date=publication_date,
            proposal_filing=proposal_filing,
        ),
        unresolved_effective_date_changes=effective_changes,
    )


# ---------------------------------------------------------------------------
# Part 2: deterministic falsifier
# ---------------------------------------------------------------------------


def _watched_matches(
    filing: DocketFiling, watched: str, excluded_field: str,
) -> list[DateAmendment]:
    return [
        item for item in filing.date_amendments
        if item.from_date == watched and item.to_date != watched and item.field != excluded_field
    ]


def _unattested_effective_dates(
    filing: DocketFiling,
    commitment: DocketCommitment,
    *,
    targets_baseline: bool,
    effective_hits: Sequence[DateAmendment],
) -> list[str]:
    """Quote clauses giving the baseline another effective date that no from-to amendment explains."""
    watched = commitment.watched_effective_date
    baseline = commitment.baseline_doc_number
    explained = {watched, *(hit.to_date for hit in effective_hits)}
    quotes = [
        statement.clause_quote
        for statement in filing.effective_date_statements
        if statement.stated_date not in explained
        and (
            baseline in statement.referenced_doc_numbers
            or (targets_baseline and not statement.referenced_doc_numbers)
        )
    ]
    if targets_baseline:
        quotes.extend(
            item.clause_quote
            for item in filing.date_amendments
            if item.field == "effective_date"
            and watched not in (item.from_date, item.to_date)
            and item.from_date != item.to_date
            and item.to_date not in explained
        )
    return list(dict.fromkeys(quotes))


def evaluate_docket_falsifier(
    commitment: DocketCommitment,
    filings: Sequence[DocketFiling],
    *,
    as_of_date: str | None = None,
    require_primary_gov: bool = True,
    require_candidate_filing: bool = False,
    require_verified_provenance: bool = True,
) -> DocketEvaluation:
    """Decide whether any eligible later same-docket filing amended a watched date.

    The first decisive filing in ``(publication_date, document_number)`` order wins. Without a
    decisive filing, a same-docket filing that cannot be fully resolved (truncated text, an
    unresolved or restated date change, or self-conflicting amendments) yields INSUFFICIENT rather
    than a hold. An ``as_of_date`` before the baseline's publication is always INSUFFICIENT.
    ``require_candidate_filing`` is satisfied by any eligible filing published after the baseline,
    wrong-docket controls included. ``require_verified_provenance``, on by default, also rejects
    filings that were parsed without a matching external ``source_sha256``. If one of those is a
    later same-docket filing and no admitted filing meets the falsifier, the result is INSUFFICIENT,
    never a hold. An effective-date change with no parsed outcome is never a hold, and no verdict
    then attests the date was preserved.
    """
    validate_doc_number(commitment.baseline_doc_number)
    if not commitment.docket_id.strip():
        raise ValueError("DocketCommitment requires a docket_id")
    for name in ("baseline_publication_date", "watched_comment_deadline", "watched_effective_date"):
        value = getattr(commitment, name)
        if validate_iso_date(value, name) != value:
            raise ValueError(f"{name} must use YYYY-MM-DD format")
    cutoff = validate_iso_date(as_of_date, "as_of_date")
    prior_comment = commitment.watched_comment_deadline
    prior_effective = commitment.watched_effective_date

    rejected: list[dict] = []
    evaluated: list[str] = []
    # Once set, no later outcome may attest that the effective date was preserved.
    effective_unattested = False

    def reject(filing: DocketFiling, reason: str, **extra: object) -> None:
        rejected.append({"document_number": filing.document_number, "reason": reason, **extra})

    def result(
        verdict: str,
        reason: str,
        *,
        decisive: DocketFiling | None = None,
        quote: str | None = None,
        new_comment: str = prior_comment,
        new_effective: str = prior_effective,
    ) -> DocketEvaluation:
        return DocketEvaluation(
            verdict=verdict,
            falsifier_met=verdict == VERDICT_MET,
            reason=reason,
            as_of_date=cutoff,
            docket_id=commitment.docket_id,
            baseline_doc_number=commitment.baseline_doc_number,
            evaluated_doc_numbers=tuple(evaluated),
            decisive_doc_number=decisive.document_number if decisive else None,
            decisive_citation=decisive.citation if decisive else None,
            decisive_publication_date=decisive.publication_date if decisive else None,
            decisive_source_sha256=decisive.source_sha256 if decisive else None,
            decisive_quote=quote,
            prior_comment_deadline=prior_comment,
            new_comment_deadline=new_comment,
            comment_deadline_delta_days=(date.fromisoformat(new_comment) - date.fromisoformat(prior_comment)).days,
            prior_effective_date=prior_effective,
            new_effective_date=new_effective,
            effective_date_preserved=(
                verdict != VERDICT_INSUFFICIENT
                and new_effective == prior_effective
                and not effective_unattested
            ),
            llm_tokens_spent=0,
            redundant_drafts_generated=0,
            rejected_filings=tuple(rejected),
        )

    if cutoff and cutoff < commitment.baseline_publication_date:
        return result(VERDICT_INSUFFICIENT, "as_of_date_precedes_baseline")

    def is_subsequent(filing: DocketFiling) -> bool:
        published = _valid_iso(filing.publication_date)
        return published is not None and published > commitment.baseline_publication_date

    eligible: list[DocketFiling] = []
    # A later same-docket filing set aside only for provenance could be the one that moves a date.
    unverified_subsequent = False
    for filing in sorted(filings, key=lambda f: (f.publication_date, f.document_number, f.source_sha256)):
        if cutoff and not _valid_iso(filing.publication_date):
            reject(filing, "undated_with_as_of")
        elif cutoff and filing.publication_date > cutoff:
            reject(filing, "future_after_as_of")
        elif require_primary_gov and not filing.is_primary_gov:
            reject(filing, "non_primary_source")
        elif require_verified_provenance and not (
            filing.provenance_verified and _SHA256_HEX_RE.fullmatch(filing.source_sha256)
        ):
            reject(filing, "unverified_provenance")
            if commitment.docket_id in filing.docket_ids and is_subsequent(filing):
                unverified_subsequent = True
        else:
            eligible.append(filing)

    if not eligible:
        return result(VERDICT_INSUFFICIENT, "missing_primary_gov_evidence")
    candidates = [f for f in eligible if f.document_number != commitment.baseline_doc_number]
    if require_candidate_filing and not any(is_subsequent(f) for f in candidates):
        for filing in candidates:
            reject(filing, "not_subsequent_to_baseline")
        return result(
            VERDICT_INSUFFICIENT,
            "unverified_subsequent_same_docket_filing" if unverified_subsequent
            else "no_primary_subsequent_filing_available",
        )

    same_docket_inspected = False
    wrong_docket_inspected = False
    unreadable_reason = ""
    for filing in candidates:
        evaluated.append(filing.document_number)
        if not is_subsequent(filing):
            reject(filing, "not_subsequent_to_baseline")
            continue
        if commitment.docket_id not in filing.docket_ids:
            wrong_docket_inspected = True
            reject(filing, "docket_mismatch", docket_ids=list(filing.docket_ids))
            continue
        same_docket_inspected = True
        targets_baseline = (
            not filing.target_doc_numbers or commitment.baseline_doc_number in filing.target_doc_numbers
        )
        comment_hits: list[DateAmendment] = []
        effective_hits: list[DateAmendment] = []
        if targets_baseline:
            comment_hits = _watched_matches(filing, prior_comment, "effective_date")
            effective_hits = _watched_matches(filing, prior_effective, "comment_deadline")
            if prior_comment == prior_effective:
                # A clause naming neither date cannot be assigned to both; read it as the comment deadline.
                effective_hits = [item for item in effective_hits if item.field == "effective_date"]
        restated_effective = _unattested_effective_dates(
            filing, commitment, targets_baseline=targets_baseline, effective_hits=effective_hits,
        )
        unresolved = [n for n in filing.technical_amendments if n.kind == "unresolved_date_change"]
        effective_changes = [
            change.clause_quote
            for change in filing.unresolved_effective_date_changes
            if targets_baseline or commitment.baseline_doc_number in change.referenced_doc_numbers
        ]
        if restated_effective or effective_changes or (targets_baseline and (
            filing.text_truncated or any("effective" in n.clause_quote.lower() for n in unresolved)
        )):
            effective_unattested = True
        if targets_baseline or restated_effective or effective_changes:
            if (
                len({h.to_date for h in comment_hits}) > 1
                or len({h.to_date for h in effective_hits}) > 1
                or (effective_hits and restated_effective)
            ):
                unreadable_reason = "conflicting_date_amendments_require_review"
                reject(filing, unreadable_reason)
                continue
            if comment_hits or effective_hits:
                return result(
                    VERDICT_MET,
                    "watched_comment_deadline_amended" if comment_hits else "watched_effective_date_amended",
                    decisive=filing,
                    quote=(comment_hits or effective_hits)[0].clause_quote,
                    new_comment=comment_hits[0].to_date if comment_hits else prior_comment,
                    new_effective=effective_hits[0].to_date if effective_hits else prior_effective,
                )
            # A filing naming the baseline that states a different deadline without the old one is not a hold.
            restated_comment = (
                commitment.baseline_doc_number in filing.target_doc_numbers
                and filing.comment_deadline not in (None, prior_comment)
            )
            needs_review = targets_baseline and bool(unresolved or restated_comment)
            if needs_review or restated_effective or effective_changes or (
                targets_baseline and filing.text_truncated
            ):
                if needs_review:
                    unreadable_reason = "unresolved_date_change_requires_review"
                elif restated_effective:
                    unreadable_reason = "baseline_effective_date_restated_requires_review"
                elif effective_changes:
                    unreadable_reason = "unresolved_effective_date_change_requires_review"
                else:
                    unreadable_reason = "truncated_candidate_text_requires_full_document"
                reject(
                    filing,
                    unreadable_reason,
                    clause_quotes=list(dict.fromkeys(
                        [*(n.clause_quote for n in unresolved), *restated_effective, *effective_changes],
                    )),
                )
                continue
        reject(
            filing,
            "technical_correction_no_watched_date_change",
            technical_amendments=[asdict(note) for note in filing.technical_amendments],
            target_doc_numbers=list(filing.target_doc_numbers),
        )

    if unverified_subsequent:
        return result(VERDICT_INSUFFICIENT, "unverified_subsequent_same_docket_filing")
    if unreadable_reason:
        return result(VERDICT_INSUFFICIENT, unreadable_reason)
    if same_docket_inspected:
        return result(VERDICT_HOLD, "same_docket_technical_correction_no_deadline_change")
    if wrong_docket_inspected:
        return result(VERDICT_HOLD, "wrong_docket_control_no_match")
    return result(VERDICT_HOLD, "baseline_only_no_superseding_action")


def _jsonable(value):
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def evaluation_to_dict(ev: DocketEvaluation) -> dict:
    """Convert an evaluation to JSON-safe builtins for canonical serialization."""
    return _jsonable(asdict(ev))
