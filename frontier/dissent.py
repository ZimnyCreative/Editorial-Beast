"""Majority + Cited Dissent on a shared, cryptographically locked evidence_packet.json."""

from __future__ import annotations

import hashlib
import html
import math
import os
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, replace
from json import JSONDecodeError
from pathlib import Path
from uuid import uuid4

from frontier._files import (
    atomic_write,
    canonical_json,
    directory_fd,
    file_lock,
    read_file,
    resolve_trusted_root,
    strict_json,
)
from frontier.config import FrontierConfig
from frontier.llm import EDITORIAL_PROTOCOL, GALLEY_RULE, LLMRequest, create_backend
from frontier.memory import _contains_private_phrase, build_private_phrase_needles
from frontier.pipeline import (
    FrontierPipeline,
    _ACTIVE_MARKDOWN,
    _CITATION,
    _CONTROL,
    _PACKET_FILES,
    _PULITZER_DRAFT_GATE,
    _RUN_ID,
    _TEXT_ENTITIES,
    _is_private_non_quotable,
    _object_schema,
    _resolve_audit_trace,
    _revision_desk_spec,
    _voice_spec,
)
from frontier.safety.audit import AuditTrail, redact_secrets
from frontier.safety.budget import (
    BudgetController,
    BudgetExceededError,
    ModelPricing,
    default_pricing_for_model,
)
from frontier.safety.guardrails import (
    ExecutionGuard,
    build_private_leak_needles,
    contains_private_leak,
    contains_sensitive_or_canary_tokens,
    inspect_model_output,
    wrap_untrusted_source,
)
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped, quarantine_partial
from frontier.voice import (
    _FOOTER,
    _QUOTE_CITATIONS,
    _matches_verified_quote,
    audit_editorial_draft,
    is_ai_mind_topic,
    prose_issues,
    scaffold_leak_spans,
)
from frontier.writer.voices import load_voice_profile

DISSENT_VOICES = ("polemicist", "explainer", "critic")
_DEFAULT_OPPOSING_VOICE = {
    "critic": "polemicist",
    "polemicist": "explainer",
    "explainer": "critic",
    "frontier": "polemicist",
}
_DISSENT_FILES = frozenset({"dissent.md", "dissent_packet.json"})
_RECEIPT_KEYS = frozenset({
    "dissent_id",
    "status",
    "majority_run_id",
    "majority_receipt_sha256",
    "majority_voice",
    "dissent_voice",
    "cost_usd",
    "voice_score",
    "voice_passed",
    "artifact_hashes",
    "audit_path",
    "audit_head_hash",
})
_SEALED_RECEIPT_FIELDS = (
    "status",
    "artifact_hashes",
    "majority_run_id",
    "majority_receipt_sha256",
    "majority_voice",
    "dissent_voice",
    "cost_usd",
    "voice_score",
    "voice_passed",
)
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_ALT_QUOTE_CHARS = re.compile(r"[«»„‟「」『』‹›＂〝〞〟❝❞]")
_DOUBLE_QUOTED_SPAN = re.compile(r'“([^”]+)”|"([^"]+)"', re.S)
_TEXT_SCHEMA = {"type": "STRING"}
_QUOTE_IDS_SCHEMA = {"type": "ARRAY", "items": _TEXT_SCHEMA}
_DISSENT_SCHEMA = _object_schema(
    contested_bridge=_object_schema(
        majority_claim=_TEXT_SCHEMA,
        bridge_kind={"type": "STRING", "enum": ["inference", "standpoint"]},
        why_contested=_TEXT_SCHEMA,
        quote_ids=_QUOTE_IDS_SCHEMA,
    ),
    dissent_thesis=_object_schema(
        text=_TEXT_SCHEMA,
        basis={"type": "STRING", "enum": ["evidence", "inference", "standpoint"]},
        quote_ids=_QUOTE_IDS_SCHEMA,
    ),
    competing_falsifier=_TEXT_SCHEMA,
    title=_TEXT_SCHEMA,
    deck=_TEXT_SCHEMA,
    body=_TEXT_SCHEMA,
)


@dataclass(frozen=True)
class DissentOutcome:
    dissent_id: str
    status: str
    exit_code: int
    majority_run_id: str
    majority_voice: str
    dissent_voice: str
    output_dir: Path
    dissent_md_path: Path | None
    dissent_packet_path: Path | None
    receipt_path: Path | None
    trace_path: Path
    cost_usd: float
    voice_score: int
    voice_passed: bool
    shared_quote_count: int
    contested_bridge_kind: str


def default_opposing_voice(majority_voice: str) -> str:
    """Return a deterministic opposing voice blueprint distinct from majority_voice."""
    key = (majority_voice or "frontier").strip().casefold()
    return _DEFAULT_OPPOSING_VOICE.get(key, "polemicist")


def _clean_str(value: object, *, limit: int = 2000, multiline: bool = False) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > limit
        or _CONTROL.search(value)
        or (not multiline and len(value.splitlines()) != 1)
    ):
        raise ValueError("Dissent response contains an invalid text field")
    normed = _TEXT_ENTITIES.sub(
        lambda m: "_" if m[0].lower().endswith(("#95;", "#x5f;")) else "'",
        value.strip(),
    )
    # P1-2: Reject any remaining HTML entities (e.g., &#91;S999&#93;, &num;&num; Sources) fail-closed.
    if html.unescape(normed) != normed:
        raise ValueError("Dissent text contains disallowed HTML entities")
    if _FOOTER.search(normed):
        raise ValueError("Dissent text must not include a Sources & Provenance footer heading")
    return normed


def _clean_quote_ids(value: object, allowed: set[str], *, minimum: int = 1) -> list[str]:
    if not isinstance(value, list) or not minimum <= len(value) <= 16:
        raise ValueError("Dissent quote_ids must be a list of 1–16 locked IDs")
    ids = [_clean_str(item, limit=64) for item in value]
    if len(ids) != len(set(ids)) or set(ids) - allowed:
        raise ValueError("Dissent references unknown or duplicate quote_ids outside the locked packet")
    return ids


def _check_dissent_quotes(text: str, by_source: dict[str, set[str]], allowed_source_ids: set[str]) -> list[str]:
    """P1-3: Require every double-quoted span to match a locked quote with an adjacent [S###] tag."""
    issues: list[str] = []
    if _ALT_QUOTE_CHARS.search(text):
        issues.append("HARD: Dissent uses unsupported quotation delimiters; use straight or curly quotes only.")
    if text.count('"') % 2 != 0:
        issues.append("HARD: Dissent contains unbalanced straight quotation marks.")
    if text.count("“") != text.count("”"):
        issues.append("HARD: Dissent contains unbalanced curly quotation marks.")
    for match in _DOUBLE_QUOTED_SPAN.finditer(text):
        quoted = match.group(1) if match.group(1) is not None else match.group(2)
        if not quoted or not quoted.strip():
            issues.append("HARD: Dissent contains an empty quotation.")
            continue
        trailing = text[match.end():match.end() + 1]
        cite_match = _QUOTE_CITATIONS.match(text, match.end())
        if not cite_match:
            issues.append(f"HARD: Uncited quotation in dissent: {quoted[:80]}")
            continue
        cited_sids = _CITATION.findall(cite_match.group(1))
        if not cited_sids or set(cited_sids) - allowed_source_ids:
            issues.append(f"HARD: Quotation cites unknown source ID: {quoted[:80]}")
            continue
        if not all(_matches_verified_quote(quoted, by_source.get(sid, set()), trailing) for sid in cited_sids):
            issues.append(f"HARD: Unverified quotation in dissent: {quoted[:80]}")
    if re.search(r'["“”]', _DOUBLE_QUOTED_SPAN.sub("", text)):
        issues.append("HARD: Dissent contains unpaired or reversed quotation marks.")
    return issues


def _validate_dissent_payload(data: object, allowed_qids: set[str]) -> dict:
    expected = {"contested_bridge", "dissent_thesis", "competing_falsifier", "title", "deck", "body"}
    if not isinstance(data, dict) or set(data.keys()) != expected:
        raise ValueError("Dissent JSON object has unexpected or missing keys")
    bridge = data["contested_bridge"]
    if not isinstance(bridge, dict) or set(bridge.keys()) != {"majority_claim", "bridge_kind", "why_contested", "quote_ids"}:
        raise ValueError("contested_bridge has unexpected or missing keys")
    bridge_kind = _clean_str(bridge["bridge_kind"], limit=32)
    if bridge_kind not in {"inference", "standpoint"}:
        raise ValueError("contested_bridge.bridge_kind must be 'inference' or 'standpoint'")
    thesis = data["dissent_thesis"]
    if not isinstance(thesis, dict) or set(thesis.keys()) != {"text", "basis", "quote_ids"}:
        raise ValueError("dissent_thesis has unexpected or missing keys")
    basis = _clean_str(thesis["basis"], limit=32)
    if basis not in {"evidence", "inference", "standpoint"}:
        raise ValueError("dissent_thesis.basis must be evidence, inference, or standpoint")

    result = {
        "contested_bridge": {
            "majority_claim": _clean_str(bridge["majority_claim"], limit=1000),
            "bridge_kind": bridge_kind,
            "why_contested": _clean_str(bridge["why_contested"], limit=1500),
            "quote_ids": _clean_quote_ids(bridge["quote_ids"], allowed_qids, minimum=1),
        },
        "dissent_thesis": {
            "text": _clean_str(thesis["text"], limit=1000),
            "basis": basis,
            "quote_ids": _clean_quote_ids(thesis["quote_ids"], allowed_qids, minimum=1),
        },
        "competing_falsifier": _clean_str(data["competing_falsifier"], limit=1000),
        "title": _clean_str(data["title"], limit=140),
        "deck": _clean_str(data["deck"], limit=400),
        "body": _clean_str(data["body"], limit=16000, multiline=True),
    }
    # P1-1: Enforce active-Markdown / HTML / heading guards across ALL model-written strings.
    all_fields = (
        result["title"],
        result["deck"],
        result["body"],
        result["contested_bridge"]["majority_claim"],
        result["contested_bridge"]["why_contested"],
        result["dissent_thesis"]["text"],
        result["competing_falsifier"],
    )
    if any(_ACTIVE_MARKDOWN.search(val) for val in all_fields):
        raise ValueError("Dissent contains active Markdown links, images, or HTML")
    if any(re.match(r"^[#>*+|\-]|^\d+[.)]\s", result[k]) for k in ("title", "deck")):
        raise ValueError("Use plain text in dissent title and deck")
    return result


def _scrub_private_text(
    text: str,
    private_needles: tuple[tuple[str, ...], tuple[str, ...]],
    private_phrases: tuple[str, ...],
    fallback: str = "[Private-Brief-Only synthesis — verbatim text omitted]",
) -> str:
    if not text:
        return text
    if (private_needles[0] or private_needles[1]) and contains_private_leak(text, private_needles):
        return fallback
    if private_phrases and _contains_private_phrase(text, private_phrases):
        return fallback
    return text


def _load_verified_majority_buffers(
    packet_dir: Path,
    audit_path: Path | None,
) -> tuple[dict, bytes, dict, str, str]:
    """P2-1: Single-read TOCTOU-free verification of receipt, audit chain, and all majority artifacts."""
    with read_file(packet_dir / "receipt.json") as fh:
        maj_receipt_bytes = fh.read(64 * 1024 + 1)
    if len(maj_receipt_bytes) > 64 * 1024:
        raise ValueError("Majority receipt exceeds size limit")
    maj_receipt = strict_json(maj_receipt_bytes)
    if (
        not isinstance(maj_receipt, dict)
        or maj_receipt.get("run_id") != packet_dir.name
        or not _RUN_ID.fullmatch(packet_dir.name)
        or maj_receipt.get("status") != "COMPLETED"
        or not isinstance(maj_receipt.get("audit_path"), str)
    ):
        raise ValueError("Cannot dissent from an invalid or non-COMPLETED packet")
    expected_hashes = maj_receipt.get("artifact_hashes")
    if (
        not isinstance(expected_hashes, dict)
        or set(expected_hashes.keys()) != set(_PACKET_FILES)
        or any(not isinstance(d, str) or not _SHA256_RE.fullmatch(d) for d in expected_hashes.values())
    ):
        raise ValueError("Majority packet artifact_hashes inventory is incomplete")

    trace = _resolve_audit_trace(packet_dir, maj_receipt["audit_path"], audit_path)
    verified, records = AuditTrail(trace, packet_dir.name).read_verified(lock=False)
    if not verified.ok or not records or maj_receipt.get("audit_head_hash") != verified.head_hash:
        raise ValueError("Majority packet audit chain does not match receipt.json")
    head = records[-1]
    if (
        head.get("run_id") != packet_dir.name
        or head.get("event") != "packet_prepared"
        or head.get("data", {}).get("status") != "COMPLETED"
        or head.get("data", {}).get("artifact_hashes") != expected_hashes
    ):
        raise ValueError("Majority packet manifest does not match the audit chain")

    buffers: dict[str, bytes] = {}
    for fname in sorted(_PACKET_FILES):
        with read_file(packet_dir / fname) as fh:
            raw = fh.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError(f"Majority packet artifact {fname} exceeds size limit")
        if hashlib.sha256(raw).hexdigest() != expected_hashes[fname]:
            raise ValueError(f"Majority packet artifact SHA-256 mismatch: {fname}")
        buffers[fname] = raw

    evidence_packet = strict_json(buffers["evidence_packet.json"])
    if not isinstance(evidence_packet, dict):
        raise ValueError("Malformed evidence_packet.json")
    draft_text = buffers["draft.md"].decode("utf-8")
    memo_text = buffers["editorial_memo.md"].decode("utf-8")
    return maj_receipt, maj_receipt_bytes, evidence_packet, draft_text, memo_text


def _parse_and_validate_quotes(evidence_packet: dict) -> tuple[dict[str, dict], dict[str, dict]]:
    """P2-8: Validate verified_quotes schema fail-closed before creating any output directories."""
    raw_quotes = evidence_packet.get("verified_quotes")
    if not isinstance(raw_quotes, list) or not raw_quotes:
        raise ValueError("Majority packet must contain a non-empty list of verified_quotes")
    all_quotes: dict[str, dict] = {}
    for entry in raw_quotes:
        if not isinstance(entry, dict):
            raise ValueError("Each verified_quotes entry must be an object")
        qid = entry.get("quote_id")
        sid = entry.get("source_id")
        text = entry.get("text")
        sha = entry.get("source_sha256")
        if (
            not isinstance(qid, str) or not qid.strip() or len(qid) > 64
            or not isinstance(sid, str) or not re.fullmatch(r"S\d{3,}", sid)
            or not isinstance(text, str) or not text.strip()
            or not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha)
        ):
            raise ValueError("Malformed verified_quotes entry in majority packet")
        if qid in all_quotes:
            raise ValueError(f"Duplicate quote_id {qid!r} in majority packet")
        all_quotes[qid] = dict(entry)
    quotable = {qid: q for qid, q in all_quotes.items() if not _is_private_non_quotable(q)}
    if not quotable:
        raise ValueError("Majority packet has zero quotable verified quotes")
    return all_quotes, quotable


def _extract_majority_summary(
    packet_name: str,
    evidence_packet: dict,
    receipt: dict,
    draft_text: str,
    memo_text: str,
    private_needles: tuple[tuple[str, ...], tuple[str, ...]],
    private_phrases: tuple[str, ...],
) -> dict:
    """P1-4: Parse real _memo headings (`## Thesis and red team` / `Would defeat the thesis —`) and scrub private text."""
    title_match = re.search(r"(?m)^#\s+(.+)$", draft_text)
    raw_title = title_match.group(1).strip() if title_match else str(receipt.get("run_id", packet_name))

    raw_thesis = ""
    thesis_sec = re.search(r"(?ms)^##\s+Thesis and red team\s*\n+([^\n]+)", memo_text)
    if thesis_sec:
        cand = thesis_sec.group(1).strip()
        cand = re.sub(r"\s*\((?:evidence|inference|standpoint)[^)]*\)\s*$", "", cand).strip()
        raw_thesis = cand
    if not raw_thesis:
        legacy_t = re.search(r"(?m)^- Thesis \([^)]+\):\s*(.+)$", memo_text)
        raw_thesis = legacy_t.group(1).strip() if legacy_t else raw_title

    raw_falsifier = ""
    fals_match = re.search(r"(?m)^Would defeat the thesis\s*[—–-]\s*(.+)$", memo_text)
    if fals_match:
        raw_falsifier = fals_match.group(1).strip()
    else:
        legacy_f = re.search(r"(?m)^- Falsifier:\s*(.+)$", memo_text)
        if legacy_f:
            raw_falsifier = legacy_f.group(1).strip()

    explicit_voice = (
        receipt.get("voice")
        or (
            evidence_packet.get("assignment_brief")
            if isinstance(evidence_packet.get("assignment_brief"), dict)
            else {}
        ).get("suggested_voice")
    )
    if isinstance(explicit_voice, str) and explicit_voice.strip().casefold() in {
        "frontier", "polemicist", "explainer", "critic",
    }:
        majority_voice = explicit_voice.strip().casefold()
    else:
        majority_voice = "unknown"

    def _unescape_memo(raw: str) -> str:
        # P2-3: Reverse _md_literal backslash escapes and HTML entities BEFORE private-text scrubbing.
        return html.unescape(re.sub(r"\\([\\`#*!\[\]|_])", r"\1", raw))

    return {
        "run_id": str(receipt.get("run_id", packet_name)),
        "beat": str(evidence_packet.get("beat") or receipt.get("beat") or "general"),
        "voice": majority_voice,
        "title": _scrub_private_text(_unescape_memo(raw_title), private_needles, private_phrases, fallback=str(receipt.get("run_id", packet_name))),
        "thesis": _scrub_private_text(_unescape_memo(raw_thesis), private_needles, private_phrases),
        "falsifier": _scrub_private_text(_unescape_memo(raw_falsifier), private_needles, private_phrases),
    }


def _build_mock_dissent(majority: dict, quotable_quotes: dict[str, dict], dissent_voice: str) -> dict:
    """Deterministic $0.00 offline mock dissent strictly anchored to shared locked quotes."""
    qids = list(quotable_quotes.keys())
    lead_qid = qids[0]
    lead_q = quotable_quotes[lead_qid]
    second_qid = qids[1] if len(qids) > 1 else lead_qid
    second_q = quotable_quotes[second_qid]
    lead_sid = lead_q["source_id"]
    second_sid = second_q["source_id"]

    lead_text = str(lead_q["text"]).strip()
    second_text = str(second_q["text"]).strip()
    # Keep majority claim free of quotation marks or disallowed entities so strict quote checks pass cleanly.
    maj_claim_plain = re.sub(r'["“”«»„‟「」『』‹›]', "", majority["thesis"]).strip()
    maj_claim_plain = html.unescape(maj_claim_plain)[:850] or "The majority opinion treats the preliminary figures as settled."

    p1 = (
        f"The majority opinion reads the shared record to conclude that {maj_claim_plain} "
        f'Look first at the exact sentence the record prints: "{lead_text}" [{lead_sid}]. '
        "That figure is real, dated, and verified on the primary page. "
        "What does not follow automatically from that sentence is the majority's inferential leap "
        "about what the institutional actors owe the public next. "
        "Between a verified measurement and a durable policy verdict sits a contestable judgment "
        "about who absorbs the cost of acting on early signals versus waiting for corroboration "
        "from complete reporting cycles."
    )
    p2 = (
        "A dissenting reading starts from the second half of the very same record. "
        f'The primary filing also states: "{second_text}" [{second_sid}]. '
        "Placed beside the opening figure, the documentary record shows operational noise and "
        "revision exposure rather than settled proof of institutional failure. "
        "Public agencies, auditors, taxpayers, municipal boards, and working households pay "
        "tangible costs when decision-makers whiplash policy on noisy preliminary readings before "
        "the full reporting cycle closes. "
        "Treating every preliminary movement as a settled verdict shifts the burden of sampling "
        "error onto the people who rely on predictable rules and steady budgets."
    )
    p3 = (
        "The majority's strongest ground is undeniable: delaying scrutiny when early figures "
        "signal real strain risks leaving affected communities waiting while administrators hide "
        "behind technical caveats and methodological footnotes. That objection carries genuine "
        "weight whenever preliminary numbers clearly breach the published threshold of statistical "
        "or operational noise. "
        "Yet the same shared record does not establish that an unverified early reading justifies "
        "sweeping institutional condemnation before the revision window or independent audit "
        "completes. "
        "Calling the record bounded by its own error bar is not apologetics; it is respecting "
        "what the underlying numbers can and cannot prove on the day they print."
    )
    p4 = (
        "Responsibility here belongs to both the publishing agency and the commentators who "
        "convert preliminary tables into premature certainty. "
        "Where the majority sees a decisive indictment of institutional performance, the "
        "dissenting reading identifies a narrower, enforceable duty: print error bands beside "
        "every headline figure, keep preliminary estimates visibly separate from benchmarked "
        "series, and reserve hard reversal verdicts for movements that actually clear the "
        "published significance threshold. "
        "Readers, workers, and policymakers benefit far more from disciplined uncertainty bounds "
        "than from confident commentary that must invert itself thirty days later when late "
        "responses arrive."
    )
    p5 = (
        "Accountability in public reporting requires distinguishing what an instrument measures "
        "cleanly from what lies inside its margin of noise. "
        "When an agency revises preliminary figures across successive months, late questionnaires "
        "and seasonal recalculations routinely push borderline readings across arbitrary visual "
        "thresholds without altering the underlying trend. "
        "Treating every crossing of zero as a structural turning point rewards instant reaction "
        "over verification, penalizes long-term planners who price off stable baselines, and "
        "erodes public trust when the next scheduled release reverses the headline yet again."
    )
    p6 = (
        "This dissent stands or falls on an observable institutional test rather than rhetorical "
        "posture. "
        "Track the next three complete revision cycles under the agency's published reporting "
        "schedule and measure whether preliminary prints systematically understate final declines "
        "beyond the stated margin of error across multiple sectors. "
        "If two consecutive finalized cycles show material deterioration outside the published "
        "confidence interval while officials continue framing the series as unchanged, I will "
        "concede the majority's harder verdict. Until that empirical threshold clears, restraint "
        "remains the sterner editorial discipline."
    )
    body = "\n\n".join((p1, p2, p3, p4, p5, p6))
    return {
        "contested_bridge": {
            "majority_claim": maj_claim_plain,
            "bridge_kind": "inference",
            "why_contested": (
                "The majority moves from verified preliminary figures to a settled institutional verdict "
                "without weighting the cost of acting on noisy initial estimates before revisions settle."
            ),
            "quote_ids": list(dict.fromkeys([lead_qid, second_qid])),
        },
        "dissent_thesis": {
            "text": (
                "On the same primary record, institutional restraint and explicit uncertainty "
                "bounds are better warranted than treating preliminary movements as settled verdicts."
            ),
            "basis": "inference",
            "quote_ids": list(dict.fromkeys([lead_qid, second_qid])),
        },
        "competing_falsifier": (
            "Two consecutive finalized revision cycles showing deterioration outside the published "
            "confidence interval while official framing remains unchanged would refute this dissent."
        ),
        "title": f"The Dissenting Ledger ({dissent_voice.title()} Counterpoint)",
        "deck": (
            "Bound to the exact same primary record, a rival reading challenges the majority's "
            "inferential leap from preliminary measurements to settled verdict."
        ),
        "body": body,
    }


def _check_safety(text: str, extra_secrets: tuple[str | None, ...], *, changed: bool = False) -> str | None:
    unescaped = text.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t")
    if (
        changed
        or redact_secrets(text, extra_secrets=extra_secrets) != text
        or redact_secrets(unescaped, extra_secrets=extra_secrets) != unescaped
        or contains_sensitive_or_canary_tokens(text)
        or contains_sensitive_or_canary_tokens(unescaped)
    ):
        return "sensitive or canary material"
    insp = inspect_model_output(text)
    if insp.status == "QUARANTINED":
        return ", ".join(insp.findings) or "unsafe output"
    return None


def _artifact_hashes(output: Path, filenames: frozenset[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in sorted(filenames):
        with read_file(output / name) as fh:
            out[name] = hashlib.file_digest(fh, "sha256").hexdigest()
    return out


def verify_dissent_packet(dissent_dir: Path, *, audit_path: Path | None = None) -> dict:
    """P0-1: Cryptographically verify a dissent packet against its sealed audit chain & artifact hashes."""
    resolved = resolve_trusted_root(Path(dissent_dir))
    with read_file(resolved / "dissent_receipt.json") as fh:
        raw = fh.read(64 * 1024 + 1)
    if len(raw) > 64 * 1024:
        raise ValueError("Dissent receipt exceeds size limit")
    receipt = strict_json(raw)
    if not isinstance(receipt, dict) or set(receipt.keys()) != _RECEIPT_KEYS:
        raise ValueError("Dissent receipt has unexpected or missing keys")
    dissent_id = receipt["dissent_id"]
    if not isinstance(dissent_id, str) or not _RUN_ID.fullmatch(dissent_id):
        raise ValueError("Invalid dissent_id in dissent receipt")
    if receipt["status"] != "COMPLETED":
        raise ValueError("Dissent receipt status must be COMPLETED")
    if not isinstance(receipt["majority_run_id"], str) or not _RUN_ID.fullmatch(receipt["majority_run_id"]):
        raise ValueError("Invalid majority_run_id in dissent receipt")
    if not isinstance(receipt["majority_receipt_sha256"], str) or not _SHA256_RE.fullmatch(receipt["majority_receipt_sha256"]):
        raise ValueError("Invalid majority_receipt_sha256 in dissent receipt")
    if not isinstance(receipt["majority_voice"], str) or not receipt["majority_voice"].strip():
        raise ValueError("Invalid majority_voice in dissent receipt")
    if receipt["dissent_voice"] not in DISSENT_VOICES:
        raise ValueError("Invalid dissent_voice in dissent receipt")
    if type(receipt["cost_usd"]) not in {int, float} or isinstance(receipt["cost_usd"], bool) or not math.isfinite(float(receipt["cost_usd"])) or receipt["cost_usd"] < 0:
        raise ValueError("Invalid cost_usd in dissent receipt")
    if type(receipt["voice_score"]) is not int or not 0 <= receipt["voice_score"] <= 50:
        raise ValueError("Invalid voice_score in dissent receipt")
    if type(receipt["voice_passed"]) is not bool or not receipt["voice_passed"]:
        raise ValueError("Invalid voice_passed in dissent receipt")
    if not isinstance(receipt["audit_path"], str) or not isinstance(receipt["audit_head_hash"], str) or not _SHA256_RE.fullmatch(receipt["audit_head_hash"]):
        raise ValueError("Invalid audit metadata in dissent receipt")

    expected = receipt["artifact_hashes"]
    if (
        not isinstance(expected, dict)
        or set(expected.keys()) != set(_DISSENT_FILES)
        or any(not isinstance(v, str) or not _SHA256_RE.fullmatch(v) for v in expected.values())
    ):
        raise ValueError("Invalid artifact_hashes in dissent receipt")

    # Resolve audit trace strictly bound to dissent_id.jsonl (never arbitrary unrelated trace files).
    trace = _resolve_audit_trace(resolved.parent / dissent_id, receipt["audit_path"], audit_path)
    if trace.name != f"{dissent_id}.jsonl":
        raise ValueError("Audit trace filename must match dissent_id")
    verified, records = AuditTrail(trace, dissent_id).read_verified(lock=False)
    if not verified.ok or not records or receipt["audit_head_hash"] != verified.head_hash:
        raise ValueError("Dissent audit chain does not match dissent_receipt.json")
    head = records[-1]
    if head.get("run_id") != dissent_id or head.get("event") != "dissent_prepared":
        raise ValueError("Dissent audit head does not match dissent_prepared for this dissent_id")
    head_data = head.get("data")
    if not isinstance(head_data, dict):
        raise ValueError("Malformed dissent_prepared audit payload")
    for field in _SEALED_RECEIPT_FIELDS:
        if head_data.get(field) != receipt[field]:
            raise ValueError(f"Dissent receipt field {field!r} does not match sealed audit chain")

    # Read & verify each artifact once against sealed hashes, then cross-check dissent_packet.json.
    buffers: dict[str, bytes] = {}
    for name in sorted(_DISSENT_FILES):
        with read_file(resolved / name) as fh:
            data = fh.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024:
            raise ValueError(f"Dissent artifact {name} exceeds size limit")
        if hashlib.sha256(data).hexdigest() != expected[name]:
            raise ValueError(f"Dissent artifact SHA-256 mismatch: {name}")
        buffers[name] = data

    dpacket = strict_json(buffers["dissent_packet.json"])
    if not isinstance(dpacket, dict):
        raise ValueError("Malformed dissent_packet.json")
    for key in (
        "dissent_id",
        "majority_run_id",
        "majority_receipt_sha256",
        "majority_voice",
        "dissent_voice",
        "voice_score",
        "voice_passed",
    ):
        if dpacket.get(key) != receipt[key]:
            raise ValueError(f"dissent_packet.json mismatch on {key!r}")
    if dpacket.get("galley_sha256") != expected["dissent.md"]:
        raise ValueError("dissent_packet.json galley_sha256 does not match dissent.md")
    return receipt


def _check_out_dir_confinement(
    target_dir: Path,
    cfg: FrontierConfig,
    resolved_packet: Path,
) -> None:
    """P2-6: Reject output paths overlapping runtime control dirs, KILL_SWITCH, or existing packets."""
    forbidden = [cfg.state_dir, cfg.traces_dir, cfg.site_dir, resolved_packet]
    if cfg.effective_memory_dir is not None:
        forbidden.append(cfg.effective_memory_dir)
    for base in forbidden:
        b = base.resolve()
        t = target_dir.resolve()
        if t == b or t.is_relative_to(b) or b.is_relative_to(t):
            raise ValueError(f"Dissent output directory must not overlap {b.name}")
    if "KILL_SWITCH" in target_dir.parts or (target_dir / "KILL_SWITCH").exists():
        raise ValueError("Dissent output directory must not collide with KILL_SWITCH")
    for anc in target_dir.resolve().parents:
        if (anc / "receipt.json").exists() or (anc / "dissent_receipt.json").exists():
            raise ValueError("Dissent output directory must not nest inside an existing packet")


def run_dissent(
    *,
    packet_dir: Path | None = None,
    corpus_dir: Path | None = None,
    config: FrontierConfig | None = None,
    voice: str | None = None,
    allow_same_voice: bool = False,
    out_dir: Path | None = None,
    dissent_id: str | None = None,
    audit_trace: Path | None = None,
    replay_file: Path | None = None,
    record_file: Path | None = None,
    as_of_utc: str | None = None,
    brief: str | None = None,
    majority_replay_file: Path | None = None,
    majority_record_file: Path | None = None,
    majority_run_id: str | None = None,
    killswitch: KillSwitch | None = None,
    backend=None,
) -> DissentOutcome:
    """Produce a cited dissenting editorial bound strictly to a verified majority packet's locked quotes."""
    if (packet_dir is None) == (corpus_dir is None):
        raise ValueError("Pass exactly one of packet_dir or corpus_dir")
    # P2-4: Reject ignored flag combinations fail-closed.
    if packet_dir is not None and any(x is not None for x in (brief, as_of_utc, majority_replay_file, majority_record_file)):
        raise ValueError("--brief, --as-of, and --majority-replay-file are only valid with --corpus")
    if corpus_dir is not None and audit_trace is not None:
        raise ValueError("--audit-trace is only valid with --packet")

    cfg = config or FrontierConfig.load()
    if cfg.backend == "replay" and replay_file is None and backend is None:
        raise ValueError("Use --replay-file with --backend replay")
    if backend is None and cfg.backend != "replay" and (replay_file is not None or majority_replay_file is not None):
        raise ValueError("--replay-file and --majority-replay-file require --backend replay")
    if corpus_dir is not None and cfg.backend == "replay" and majority_replay_file is None and backend is None:
        raise ValueError("Use --majority-replay-file with --corpus and --backend replay")
    if record_file is not None and cfg.backend != "gemini-api":
        raise ValueError("--record-file requires --backend gemini-api")

    ks = killswitch or KillSwitch(cfg.state_dir, cfg.workspace_root)
    resolved_packet: Path
    resolved_audit: Path | None = resolve_trusted_root(audit_trace) if audit_trace is not None else None
    corpus_maj_voice: str | None = None
    if corpus_dir is not None:
        maj_id = majority_run_id or f"majority-{uuid4().hex[:10]}"
        maj_out = FrontierPipeline(cfg, killswitch=ks).run(
            corpus_dir,
            run_id=maj_id,
            replay_file=majority_replay_file,
            record_file=majority_record_file,
            as_of_utc=as_of_utc,
            brief=brief,
        )
        if maj_out.status == "KILLED":
            return DissentOutcome(
                dissent_id=dissent_id or f"dissent-{maj_id[:64]}",
                status="KILLED",
                exit_code=130,
                majority_run_id=maj_id,
                majority_voice=cfg.voice,
                dissent_voice=(voice or default_opposing_voice(cfg.voice)).strip().casefold(),
                output_dir=maj_out.output_dir,
                dissent_md_path=None,
                dissent_packet_path=None,
                receipt_path=None,
                trace_path=maj_out.trace_path,
                cost_usd=maj_out.cost_usd,
                voice_score=0,
                voice_passed=False,
                shared_quote_count=0,
                contested_bridge_kind="",
            )
        if maj_out.status != "COMPLETED":
            raise ValueError(f"Majority run {maj_id} did not complete (status={maj_out.status})")
        resolved_packet = maj_out.output_dir
        resolved_audit = maj_out.trace_path
        corpus_maj_voice = cfg.voice
    else:
        resolved_packet = resolve_trusted_root(Path(packet_dir))

    # P2-1 & P2-8: Fail-closed verification & single-read validation BEFORE creating any output directory!
    maj_receipt, maj_receipt_bytes, evidence_packet, draft_text, memo_text = _load_verified_majority_buffers(
        resolved_packet, resolved_audit,
    )
    majority_receipt_sha256 = hashlib.sha256(maj_receipt_bytes).hexdigest()
    all_quotes, quotable_quotes = _parse_and_validate_quotes(evidence_packet)

    # P1-4: Build private leak needles & phrase needles BEFORE extracting majority memo fields!
    private_texts = [
        str(q["text"]) for q in all_quotes.values() if _is_private_non_quotable(q) and q.get("text")
    ]
    private_titles: list[str] = []
    for src in (evidence_packet.get("clean_sources") or []):
        if isinstance(src, dict) and (src.get("private_brief_only") or src.get("source_tier") == "subscription"):
            rel = str(src.get("rel_path", "") or "").strip()
            if rel:
                private_titles.append(rel)
                stem = Path(rel).stem.replace("_", " ").strip()
                if stem:
                    private_titles.append(stem)
            src_title = str(src.get("title", "") or "").strip()
            if src_title:
                private_titles.append(src_title)
    private_needles = build_private_leak_needles(private_texts)
    private_phrases = build_private_phrase_needles(private_titles)

    majority = _extract_majority_summary(
        resolved_packet.name,
        evidence_packet,
        maj_receipt,
        draft_text,
        memo_text,
        private_needles,
        private_phrases,
    )

    if majority["voice"] == "unknown" and corpus_maj_voice in {"frontier", "polemicist", "explainer", "critic"}:
        majority["voice"] = corpus_maj_voice

    # P1-4 & P2-2: Fail-closed opposing voice enforcement (including unknown-voice legacy packets even when voice is omitted).
    if voice is None:
        selected_voice = default_opposing_voice(majority["voice"])
    else:
        selected_voice = voice.strip().casefold()
    if selected_voice not in DISSENT_VOICES:
        raise ValueError(f"Dissent voice must be one of {DISSENT_VOICES}, got {selected_voice!r}")
    if not allow_same_voice:
        if majority["voice"] == "unknown":
            raise ValueError(
                "Majority packet does not record its voice; pass --allow-same-voice to proceed against an unknown-voice packet"
            )
        if majority["voice"] in DISSENT_VOICES and selected_voice == majority["voice"]:
            raise ValueError(
                f"Dissent voice ({selected_voice!r}) must differ from majority voice ({majority['voice']!r})"
            )

    run_id = dissent_id or f"dissent-{majority['run_id'][:64]}-{selected_voice}"
    if not _RUN_ID.fullmatch(run_id) or redact_secrets(run_id) != run_id:
        raise ValueError("Invalid dissent_id")

    target_dir = (
        cfg.workspace_path(out_dir) if out_dir is not None
        else cfg.workspace_path(cfg.output_dir / run_id)
    )
    _check_out_dir_confinement(target_dir, cfg, resolved_packet)

    trace_path = cfg.trace_path(cfg.traces_dir / f"{run_id}.jsonl")
    if replay_file is not None:
        rc = Path(replay_file)
        replay_file = resolve_trusted_root(rc) if rc.is_absolute() else cfg.workspace_path(rc)
    if record_file is not None:
        record_file = cfg.workspace_path(record_file)
        if record_file.suffix != ".jsonl" or record_file.is_relative_to(cfg.state_dir) or record_file.is_relative_to(target_dir):
            raise ValueError("Keep dissent recording separate from state and output with .jsonl extension")
        if record_file.exists():
            raise ValueError("Dissent recording path already exists; use a new path")

    guard = ExecutionGuard(cfg.max_steps)

    with ks.install_signal_handlers(), file_lock(cfg.state_dir / ".run.lock", blocking=False):
        if trace_path.exists() or trace_path.with_name(trace_path.name + ".head").exists():
            raise ValueError("Dissent audit trace already exists. Use a new dissent_id")
        with directory_fd(target_dir.parent, create=True) as parent_fd:
            os.mkdir(target_dir.name, 0o700, dir_fd=parent_fd)
            os.fsync(parent_fd)

        audit = AuditTrail(trace_path, run_id)
        pricing = cfg.pricing or (
            default_pricing_for_model(cfg.model)
            if cfg.backend == "gemini-api"
            else ModelPricing(0, 0, 0, 0)
        )
        budget = BudgetController(
            cfg.state_dir,
            run_id,
            cfg.max_run_cost_usd,
            cfg.max_total_cost_usd,
            cfg.max_run_tokens,
            cfg.max_llm_calls,
            pricing,
            use_model_schedule=cfg.pricing is None,
        )

        allowed_qids = set(quotable_quotes.keys())
        allowed_source_ids = {str(q["source_id"]) for q in quotable_quotes.values()}
        by_source: dict[str, set[str]] = defaultdict(set)
        for q in quotable_quotes.values():
            by_source[str(q["source_id"])].add(str(q["text"]))

        try:
            checkpoint = ks.checkpoint("dissent", "start dissent")
            audit.append("dissent", "dissent_started", "frontier", {
                "majority_run_id": majority["run_id"],
                "majority_receipt_sha256": majority_receipt_sha256,
                "majority_voice": majority["voice"],
                "dissent_voice": selected_voice,
                "shared_quote_count": len(quotable_quotes),
            })

            voice_profile = load_voice_profile(selected_voice)
            spec = _voice_spec()
            ai_mind_flag = is_ai_mind_topic(f"{majority['title']} {majority['thesis']}")

            if backend is None and cfg.backend != "mock":
                backend = create_backend(
                    cfg, ks, budget, audit,
                    replay_path=replay_file, recording_path=record_file,
                )
            galley_strict = bool(getattr(backend, "galley_strict", False)) if backend is not None else False

            def _assess(parsed: dict):
                full_md = f"# {parsed['title']}\n\n{parsed['deck']}\n\n{parsed['body']}"
                meta_fields = (
                    parsed["contested_bridge"]["majority_claim"],
                    parsed["contested_bridge"]["why_contested"],
                    parsed["dissent_thesis"]["text"],
                    parsed["competing_falsifier"],
                )
                combined_all = full_md + "\n\n" + "\n\n".join(meta_fields)
                spans = (
                    scaffold_leak_spans(combined_all, by_source, ai_mind_topic=ai_mind_flag)
                    if galley_strict else []
                )
                res = audit_editorial_draft(
                    full_md,
                    by_source,
                    galley_strict=galley_strict,
                    leak_spans=spans if galley_strict else None,
                )
                issues = prose_issues(parsed["body"])
                if galley_strict:
                    for sp in spans:
                        if sp.severity == "HARD":
                            issues.append(f"Galley: {sp.label}")
                # P1-1 & P1-3: Strict quote-lock, citation allowlist, private-leak & safety checks across ALL fields!
                for text_field in (parsed["title"], parsed["deck"], parsed["body"], *meta_fields):
                    issues.extend(_check_dissent_quotes(text_field, by_source, allowed_source_ids))
                    if set(_CITATION.findall(text_field)) - allowed_source_ids:
                        issues.append("HARD: Cite only source IDs present in the locked majority packet.")
                if (private_needles[0] or private_needles[1]) and contains_private_leak(combined_all, private_needles):
                    issues.append("HARD: Dissent leaks verbatim Private-Brief-Only subscription text.")
                if private_phrases and _contains_private_phrase(combined_all, private_phrases):
                    issues.append("HARD: Dissent leaks Private-Brief-Only title or path.")
                if re.search(r"(?m)^\s*#", parsed["body"]):
                    issues.append("Remove headings from the dissent body.")
                safety_err = _check_safety(combined_all, (cfg.gemini_api_key,))
                if safety_err is not None:
                    issues.append(f"HARD: Dissent failed output safety check ({safety_err}).")
                issues = list(dict.fromkeys(issues))
                audit.append("dissent", "dissent_voice_audited", "frontier", {
                    **asdict(res), "format_issues": issues,
                })
                return res, issues

            quotes_json = canonical_json(quotable_quotes).decode("utf-8")
            quotes_sha = hashlib.sha256(quotes_json.encode("utf-8")).hexdigest()
            quotes_envelope = wrap_untrusted_source("verified_quotes", quotes_json, quotes_sha)

            if backend is None and cfg.backend == "mock":
                guard.step("dissent", "mock dissent")
                ks.assert_alive("dissent", "mock dissent", since=checkpoint)
                parsed = _validate_dissent_payload(
                    _build_mock_dissent(majority, quotable_quotes, selected_voice),
                    allowed_qids,
                )
                voice_res, issues = _assess(parsed)
            else:
                voice_md = (
                    voice_profile.draft_markdown
                    if galley_strict and voice_profile.draft_markdown
                    else voice_profile.raw_markdown
                )
                system_prompt = (
                    f"Stage: dissent\n{EDITORIAL_PROTOCOL}\n"
                    f"Write a cited Dissenting Opinion for the '{majority['beat']}' beat in the "
                    f"'{selected_voice}' voice, bound STRICTLY to the exact same locked verified_quotes "
                    "as the verified majority opinion. Do NOT invent new sources, new numbers, or new quotes. "
                    "Pinpoint the exact inference or standpoint bridge where the majority goes beyond the "
                    "locked facts, state a competing thesis grounded in the shared quotes, and specify an "
                    "observable competing falsifier. Return one JSON object with keys contested_bridge "
                    "({majority_claim, bridge_kind ('inference'|'standpoint'), why_contested, quote_ids}), "
                    "dissent_thesis ({text, basis ('evidence'|'inference'|'standpoint'), quote_ids}), "
                    "competing_falsifier, title (<=140 chars), deck (<=400 chars), and body (600–1100 words "
                    "in plain paragraphs, no lists/headings/HTML/links/footer). "
                    "CRITICAL QUOTE LOCK: Every single quotation mark in any field MUST enclose "
                    "an exact verbatim whole sentence copied character-for-character from verified_quotes "
                    '(keeping its final period INSIDE the closing quotation marks, e.g. "Exact sentence." [S001]), '
                    "followed immediately by its adjacent [S###] source tag. Never place paraphrased phrases, "
                    "scare quotes, or unindexed sentences inside quotation marks; paraphrase all other "
                    "details cleanly without quotation marks. Include an explicit conditional ('if' or "
                    "'unless') sentence stating your competing falsifier. "
                    "Never leak pipeline terms ('in this run', 'locked sentences', 'corpus digest').\n\n"
                    f"{GALLEY_RULE}\n\n{_PULITZER_DRAFT_GATE}\n\n{spec}\n\n{voice_md}"
                )
                context = {
                    "majority_opinion": {
                        "beat": majority["beat"],
                        "voice": majority["voice"],
                        "title": majority["title"],
                        "thesis": majority["thesis"],
                        "falsifier": majority["falsifier"],
                    },
                    "dissent_voice": selected_voice,
                }
                user_prompt = f"{canonical_json(context).decode('utf-8')}\n\n{quotes_envelope}"

                def _ask_dissent(stage_name: str, sys_p: str, usr_p: str) -> dict:
                    req = LLMRequest(
                        stage=stage_name,
                        system_prompt=sys_p,
                        user_prompt=usr_p,
                        max_tokens=8192,
                        response_mime_type="application/json",
                        metadata={"untrusted": True},
                        response_schema=_DISSENT_SCHEMA,
                    )
                    repaired = False
                    while True:
                        guard.step(stage_name, "generate dissent")
                        ks.assert_alive(stage_name, "generate dissent", since=checkpoint)
                        audit.append(stage_name, "llm_requested", "frontier", {})
                        resp = backend.generate(req)
                        ks.assert_alive(stage_name, "process dissent response", since=checkpoint)
                        audit.append(stage_name, "llm_received", "frontier", {
                            "model": resp.model, "finish_reason": resp.finish_reason,
                        })
                        if resp.finish_reason not in {"STOP", "MAX_TOKENS"}:
                            raise ValueError("Dissent generation did not finish cleanly")
                        text = redact_secrets(resp.text, extra_secrets=(cfg.gemini_api_key,))
                        # P2-2: Treat secret redaction (`text != resp.text`) as a safety failure!
                        safety_err = _check_safety(text, (cfg.gemini_api_key,), changed=(text != resp.text))
                        if safety_err is None and resp.finish_reason != "MAX_TOKENS":
                            try:
                                raw_obj = strict_json(text)
                                canon_text = canonical_json(raw_obj).decode("utf-8")
                                if _check_safety(canon_text, (cfg.gemini_api_key,)) is None:
                                    return _validate_dissent_payload(raw_obj, allowed_qids)
                            except (JSONDecodeError, ValueError, RecursionError):
                                pass
                        if not repaired:
                            repaired = True
                            req = replace(
                                req,
                                max_tokens=req.max_tokens * 2 if resp.finish_reason == "MAX_TOKENS" else req.max_tokens,
                                system_prompt=req.system_prompt + (
                                    "\nThe previous response failed JSON, schema, quote-lock, or safety validation. "
                                    "Return a clean JSON object using only locked quote_ids and exact schema keys."
                                ),
                            )
                            continue
                        raise ValueError("Dissent response failed validation after retry")

                parsed = _ask_dissent("dissent", system_prompt, user_prompt)
                voice_res, issues = _assess(parsed)
                if (not voice_res.passed or issues) and budget.snapshot()["remaining_llm_calls"]:
                    voice_rev = f"\n\n{voice_profile.revision_markdown}" if voice_profile.revision_markdown else ""
                    rev_sys = (
                        f"Stage: dissent_revision\n{EDITORIAL_PROTOCOL}\n"
                        f"Revise the Dissenting Opinion in the '{selected_voice}' voice using the editor's "
                        "audit notes, keeping STRICT shared-quote provenance from verified_quotes.\n\n"
                        f"{GALLEY_RULE}\n\n{_PULITZER_DRAFT_GATE}\n\n{_revision_desk_spec()}{voice_rev}"
                    )
                    rev_ctx = {
                        **context,
                        "prior_dissent": parsed,
                        "violations": voice_res.violations + issues,
                        "warnings": voice_res.warnings,
                    }
                    rev_usr = f"{canonical_json(rev_ctx).decode('utf-8')}\n\n{quotes_envelope}"
                    # P2-7: Preserve passing original if optional revision fails validation/budget (never swallow kill!).
                    try:
                        revised = _ask_dissent("dissent_revision", rev_sys, rev_usr)
                    except (BudgetExceededError, ValueError) as rev_err:
                        audit.append("dissent_revision", "dissent_revision_skipped", "frontier", {
                            "reason": redact_secrets(str(rev_err), extra_secrets=(cfg.gemini_api_key,)),
                        })
                    else:
                        rev_res, rev_issues = _assess(revised)
                        orig_hard = bool(issues or not voice_res.passed or any(v.startswith("HARD:") for v in voice_res.violations))
                        rev_hard = bool(rev_issues or not rev_res.passed or any(v.startswith("HARD:") for v in rev_res.violations))
                        if (not rev_hard and orig_hard) or (rev_hard == orig_hard and rev_res.score >= voice_res.score):
                            parsed, voice_res, issues = revised, rev_res, rev_issues

            # P2-7: Require voice_res.passed in addition to zero hard/format issues.
            if not voice_res.passed or issues or any(v.startswith("HARD:") for v in voice_res.violations):
                raise ValueError(f"Dissent failed voice/safety checks: {issues + voice_res.violations}")

            galley_md = f"# {parsed['title']}\n\n{parsed['deck']}\n\n{parsed['body']}\n"
            galley_sha = hashlib.sha256(galley_md.encode("utf-8")).hexdigest()
            dissent_packet = {
                "dissent_id": run_id,
                "majority_run_id": majority["run_id"],
                "majority_receipt_sha256": majority_receipt_sha256,
                "majority_voice": majority["voice"],
                "majority_title": majority["title"],
                "majority_thesis": majority["thesis"],
                "majority_falsifier": majority["falsifier"],
                "beat": majority["beat"],
                "dissent_voice": selected_voice,
                "shared_quote_ids": sorted(allowed_qids),
                "shared_source_ids": sorted(allowed_source_ids),
                "contested_bridge": parsed["contested_bridge"],
                "dissent_thesis": parsed["dissent_thesis"],
                "competing_falsifier": parsed["competing_falsifier"],
                "title": parsed["title"],
                "deck": parsed["deck"],
                "galley_sha256": galley_sha,
                "voice_score": voice_res.score,
                "voice_max_score": voice_res.max_score,
                "voice_passed": voice_res.passed,
                "backend": cfg.backend,
                "model": cfg.model,
            }
            # P1-1 & P2-2: Final safety + privacy gate over serialized packet & galley before writing a byte!
            serialized_packet = canonical_json(dissent_packet).decode("utf-8")
            for label, blob in (("dissent.md", galley_md), ("dissent_packet.json", serialized_packet)):
                err = _check_safety(blob, (cfg.gemini_api_key,))
                if err is not None:
                    raise ValueError(f"Final safety check blocked {label}: {err}")
                if (private_needles[0] or private_needles[1]) and contains_private_leak(blob, private_needles):
                    raise ValueError(f"Final private-brief check blocked {label}")
                if private_phrases and _contains_private_phrase(blob, private_phrases):
                    raise ValueError(f"Final private-phrase check blocked {label}")

            # P1-5: Re-check kill switch before EVERY write, audit seal, and receipt!
            ks.assert_alive("dissent", "write:dissent.md", since=checkpoint)
            dissent_md_path = target_dir / "dissent.md"
            atomic_write(dissent_md_path, galley_md.encode("utf-8"), exclusive=True)

            ks.assert_alive("dissent", "write:dissent_packet.json", since=checkpoint)
            dissent_packet_path = target_dir / "dissent_packet.json"
            atomic_write(dissent_packet_path, serialized_packet.encode("utf-8") + b"\n", exclusive=True)

            hashes = _artifact_hashes(target_dir, _DISSENT_FILES)
            snap = budget.snapshot()
            cost_usd = round(float(snap["run_cost_usd"]), 6)

            ks.assert_alive("dissent", "seal:dissent_prepared", since=checkpoint)
            sealed_claims = {
                "status": "COMPLETED",
                "artifact_hashes": hashes,
                "majority_run_id": majority["run_id"],
                "majority_receipt_sha256": majority_receipt_sha256,
                "majority_voice": majority["voice"],
                "dissent_voice": selected_voice,
                "cost_usd": cost_usd,
                "voice_score": voice_res.score,
                "voice_passed": voice_res.passed,
            }
            head = audit.append("dissent", "dissent_prepared", "frontier", sealed_claims)

            ks.assert_alive("dissent", "write:dissent_receipt.json", since=checkpoint)
            receipt_path = target_dir / "dissent_receipt.json"
            receipt_obj = {
                "dissent_id": run_id,
                **sealed_claims,
                "audit_path": str(trace_path),
                "audit_head_hash": head["entry_hash"],
            }
            atomic_write(receipt_path, canonical_json(receipt_obj) + b"\n", exclusive=True)

            return DissentOutcome(
                dissent_id=run_id,
                status="COMPLETED",
                exit_code=0,
                majority_run_id=majority["run_id"],
                majority_voice=majority["voice"],
                dissent_voice=selected_voice,
                output_dir=target_dir,
                dissent_md_path=dissent_md_path,
                dissent_packet_path=dissent_packet_path,
                receipt_path=receipt_path,
                trace_path=trace_path,
                cost_usd=cost_usd,
                voice_score=voice_res.score,
                voice_passed=voice_res.passed,
                shared_quote_count=len(allowed_qids),
                contested_bridge_kind=parsed["contested_bridge"]["bridge_kind"],
            )
        except KillSwitchTripped as error:
            quarantine_partial(target_dir)
            audit.append("dissent", "kill_switch_tripped", "killswitch", {
                "stage": error.stage,
                "action": error.action,
                "reason": redact_secrets(error.reason, extra_secrets=(cfg.gemini_api_key,)),
                "trigger": error.trigger,
            })
            snap = budget.snapshot()
            return DissentOutcome(
                dissent_id=run_id,
                status="KILLED",
                exit_code=130,
                majority_run_id=majority["run_id"],
                majority_voice=majority["voice"],
                dissent_voice=selected_voice,
                output_dir=target_dir,
                dissent_md_path=None,
                dissent_packet_path=None,
                receipt_path=None,
                trace_path=trace_path,
                cost_usd=round(float(snap["run_cost_usd"]), 6),
                voice_score=0,
                voice_passed=False,
                shared_quote_count=len(allowed_qids),
                contested_bridge_kind="",
            )
        except Exception as error:
            quarantine_partial(target_dir)
            audit.append("dissent", "dissent_failed", "frontier", {
                "reason": redact_secrets(str(error), extra_secrets=(cfg.gemini_api_key,)),
            })
            raise
