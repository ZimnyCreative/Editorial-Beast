"""Socratic thesis cross-examination and grounded interactive CLI seminar."""

from __future__ import annotations

import math
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from importlib import resources
from pathlib import Path
from typing import Callable, TextIO
from uuid import uuid4

from frontier._files import read_file, resolve_trusted_root, strict_json
from frontier.pipeline import verify_packet
from frontier.safety.audit import AuditTrail, redact_secrets
from frontier.safety.guardrails import (
    build_private_leak_needles, contains_private_leak, is_private_non_quotable, normalize_private_text,
)
from frontier.safety.killswitch import KillSwitch

_MAX_SEMINAR_TURNS = 50


def _is_private_non_quotable(quote: dict) -> bool:
    return is_private_non_quotable(quote)


def _normalize_leak_text(value: str) -> str:
    return normalize_private_text(value)


def _contains_private_leak(text: str, normalized_private_quotes: list[str]) -> bool:
    if not text or not normalized_private_quotes:
        return False
    return contains_private_leak(text, build_private_leak_needles(normalized_private_quotes))

SOCRATIC_LENSES = (
    "Decision-Tree Drilling",
    "Adversarial & Contradiction Check",
    "Falsification Gate",
    "Grounded Pushback & Synthesis",
)


@dataclass(frozen=True)
class SocraticChallenge:
    """One evidence-locked cross-examination challenge."""

    lens: str
    question: str
    strongest_objection: str
    falsifier: str
    cited_quote_ids: tuple[str, ...]

    def __post_init__(self):
        if not self.lens.strip() or not self.question.strip():
            raise ValueError("SocraticChallenge requires non-empty lens and question")
        if not self.strongest_objection.strip() or not self.falsifier.strip():
            raise ValueError("SocraticChallenge requires non-empty objection and falsifier")
        qids = tuple(dict.fromkeys(str(q).strip() for q in self.cited_quote_ids if str(q).strip()))
        if not qids:
            raise ValueError("SocraticChallenge must cite at least one locked quote_id")
        object.__setattr__(self, "cited_quote_ids", qids)


def load_reasoning_playbook() -> str:
    """Load the fresh editorial cross-examination playbook from prompts/reasoning_playbook.md."""
    path = Path(__file__).resolve().parent.parent / "prompts" / "reasoning_playbook.md"
    try:
        with read_file(path) as handle:
            return handle.read().decode("utf-8")
    except FileNotFoundError:
        return resources.files("frontier._prompts").joinpath("reasoning_playbook.md").read_text(encoding="utf-8")


def _extract_quote_index(evidence_packet: dict) -> dict[str, dict]:
    raw = evidence_packet.get("verified_quotes", [])
    index: dict[str, dict] = {}
    if isinstance(raw, dict):
        for qid, obj in raw.items():
            if isinstance(obj, dict) and obj.get("text"):
                index[str(qid)] = {"quote_id": str(qid), **obj}
    elif isinstance(raw, list):
        for i, obj in enumerate(raw, 1):
            if isinstance(obj, dict) and obj.get("text"):
                qid = str(obj.get("quote_id") or f"Q{i:03d}")
                index[qid] = {"quote_id": qid, **obj}
    return index


def _validate_challenges(
    challenges: list[SocraticChallenge] | tuple[SocraticChallenge, ...],
    valid_qids: set[str],
) -> tuple[SocraticChallenge, ...]:
    if not challenges:
        raise ValueError("interrogate_thesis must produce at least one SocraticChallenge")
    out: list[SocraticChallenge] = []
    for item in challenges:
        if not isinstance(item, SocraticChallenge):
            raise TypeError("Expected SocraticChallenge instances")
        unknown = [qid for qid in item.cited_quote_ids if qid not in valid_qids]
        if unknown:
            raise ValueError(f"SocraticChallenge cites unknown or unverified quote IDs: {', '.join(unknown)}")
        out.append(item)
    return tuple(out)


def interrogate_thesis(
    evidence_packet: dict,
    analysis_packet=None,
    *,
    responder: Callable[[dict, object], list[SocraticChallenge]] | None = None,
) -> tuple[SocraticChallenge, ...]:
    """Generate 3..5 structured Socratic challenges strictly anchored to locked quote IDs."""
    quote_index = _extract_quote_index(evidence_packet)
    valid_qids = set(quote_index.keys())
    if not valid_qids:
        raise ValueError("Cannot interrogate a packet with zero locked verified quotes")

    if responder is not None:
        raw_challenges = responder(evidence_packet, analysis_packet)
        return _validate_challenges(raw_challenges, valid_qids)

    ordered_qids = list(quote_index.keys())
    public_qids = [qid for qid in ordered_qids if not _is_private_non_quotable(quote_index[qid])]
    norm_private = [
        _normalize_leak_text(str(quote_index[qid].get("text", "")))
        for qid in ordered_qids if _is_private_non_quotable(quote_index[qid])
    ]
    evidence = evidence_packet.get("evidence") if isinstance(evidence_packet.get("evidence"), dict) else {}
    cruxes = evidence.get("cruxes") if isinstance(evidence.get("cruxes"), list) else []
    claims = evidence.get("claims") if isinstance(evidence.get("claims"), list) else []

    pick_pool = public_qids if public_qids else ordered_qids

    def _pick_qids(offset: int, count: int = 2) -> tuple[str, ...]:
        picked = []
        for idx in range(count):
            qid = pick_pool[(offset + idx) % len(pick_pool)]
            if qid not in picked:
                picked.append(qid)
        return tuple(picked)

    def _safe_quote_excerpt(offset: int, limit: int = 110) -> str:
        if public_qids:
            qid = public_qids[offset % len(public_qids)]
            return str(quote_index[qid]["text"])[:limit]
        qid = ordered_qids[offset % len(ordered_qids)]
        return f"locked record [{quote_index[qid].get('source_id', '')}/{qid}]"

    raw_claim = (
        str(claims[0].get("claim")) if claims and isinstance(claims[0], dict) and claims[0].get("claim")
        else _safe_quote_excerpt(0, 120)
    )
    primary_claim = (
        f"the primary claim linked to [{pick_pool[0]}]"
        if _contains_private_leak(raw_claim, norm_private) else raw_claim
    )
    raw_crux = (
        str(cruxes[0].get("question")) if cruxes and isinstance(cruxes[0], dict) and cruxes[0].get("question")
        else "Which observable baseline measurement settles the dispute?"
    )
    primary_crux = (
        "Which observable baseline measurement settles the dispute?"
        if _contains_private_leak(raw_crux, norm_private) else raw_crux
    )
    second_quote = _safe_quote_excerpt(1, 110)
    third_quote = _safe_quote_excerpt(2, 110)
    lead_src_id = quote_index[pick_pool[0]].get("source_id", "")

    challenges = [
        SocraticChallenge(
            lens="Decision-Tree Drilling",
            question=f"Which load-bearing assumption beneath '{primary_claim[:120]}' flips the conclusion if reversed?",
            strongest_objection=(
                f"The locked record supports the specific measurement in [{lead_src_id}], "
                "but generalizing beyond the tested period or sample requires an explicit inferential bridge."
            ),
            falsifier="A replication on the same population showing the measured effect disappears under baseline controls.",
            cited_quote_ids=_pick_qids(0, 2),
        ),
        SocraticChallenge(
            lens="Adversarial & Contradiction Check",
            question=f"Where does improving the favored metric create an unstated trade-off against '{second_quote}'?",
            strongest_objection=(
                "A skeptical operator can argue that operational overhead, institutional friction, or scope limits "
                "offset the headline benefit unless both sides of the ledger are measured together."
            ),
            falsifier="Side-by-side audit logs demonstrating net negative throughput or higher error rates after adoption.",
            cited_quote_ids=_pick_qids(1, 2),
        ),
        SocraticChallenge(
            lens="Falsification Gate",
            question=f"What concrete observation would resolve the central crux: {primary_crux[:130]}",
            strongest_objection=(
                f"Absent pre-registered thresholds, proponents can reinterpret '{third_quote}' "
                "as either confirmation or an implementation quirk."
            ),
            falsifier="An independent audit recording outcomes below the pre-committed decision threshold.",
            cited_quote_ids=_pick_qids(2, 2),
        ),
        SocraticChallenge(
            lens="Grounded Pushback & Synthesis",
            question="Does the draft keep primary measurements cleanly separated from interpretive claims?",
            strongest_objection=(
                "Conflating quoted documentary observations with broader causal claims overstates the evidence grade "
                "and obscures where uncertainty remains open."
            ),
            falsifier="Line-by-line provenance check confirming every causal claim maps to independent corroborating origins.",
            cited_quote_ids=_pick_qids(0, min(3, len(pick_pool))),
        ),
    ]
    return _validate_challenges(challenges, valid_qids)


def _rank_quotes_for_question(question: str, quote_index: dict[str, dict], top_k: int = 2) -> list[dict]:
    q_tokens = re.findall(r"[^\W\d_]{3,}", question.casefold())
    items = list(quote_index.values())
    if not items:
        return []
    docs = [re.findall(r"[^\W\d_]{3,}", str(it.get("text", "")).casefold()) for it in items]
    n_docs = len(docs)
    df: Counter[str] = Counter()
    for d in docs:
        df.update(set(d))
    avgdl = sum(len(d) for d in docs) / max(1, n_docs)
    scores = []
    for idx, doc in enumerate(docs):
        tf = Counter(doc)
        dl = len(doc)
        score = 0.0
        for term in dict.fromkeys(q_tokens):
            freq = tf.get(term, 0)
            if not freq:
                continue
            idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
            score += idf * (freq * 2.5) / (freq + 1.5 * (0.25 + 0.75 * dl / max(1.0, avgdl)))
        scores.append((score, idx))
    scores.sort(key=lambda pair: (-pair[0], pair[1]))
    return [items[idx] for _, idx in scores[:max(1, top_k)]]


_TERMINAL_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def _print_challenges(challenges: tuple[SocraticChallenge, ...], output: TextIO) -> None:
    """Write each challenge as plain text; control characters are stripped so quotes cannot drive the terminal."""
    for number, challenge in enumerate(challenges, 1):
        lens, prompt = (
            _TERMINAL_CONTROL_RE.sub(" ", redact_secrets(value)) for value in (challenge.lens, challenge.question)
        )
        cites = ", ".join(_TERMINAL_CONTROL_RE.sub(" ", qid) for qid in challenge.cited_quote_ids)
        output.write(f"Challenge {number} [{lens}]: {prompt} (cites {cites})\n")
    output.flush()


def run_socratic_seminar(
    packet_dir: Path,
    *,
    state_dir: Path | None = None,
    audit_out: Path | None = None,
    stdin_stream: TextIO | None = None,
    max_turns: int = 6,
    on_turn: Callable[[dict], None] | None = None,
    question: str | None = None,
    list_challenges: bool = False,
    stdout_stream: TextIO | None = None,
) -> dict:
    """Verify packet first, then run a bounded Q&A seminar strictly grounded in locked quotes.

    ``list_challenges`` prints the challenges and returns without reading input. ``question`` answers one
    turn without reading input. Otherwise the challenges are printed before the interactive prompt.
    """
    if type(max_turns) is not int or not 1 <= max_turns <= _MAX_SEMINAR_TURNS:
        raise ValueError(f"max_turns must be an integer between 1 and {_MAX_SEMINAR_TURNS}")
    if question is not None and list_challenges:
        raise ValueError("Pass either question or list_challenges, not both")
    if question is not None and not question.strip():
        raise ValueError("question must be non-empty")
    resolved_packet = resolve_trusted_root(packet_dir)
    verify_packet(resolved_packet)

    with read_file(resolved_packet / "evidence_packet.json") as fh:
        try:
            evidence_packet = strict_json(fh.read())
        except RecursionError:
            raise ValueError("Invalid evidence_packet.json") from None
    if not isinstance(evidence_packet, dict):
        raise ValueError("Invalid evidence_packet.json")
    quote_index = _extract_quote_index(evidence_packet)
    challenges = interrogate_thesis(evidence_packet)

    resolved_state = resolve_trusted_root(state_dir if state_dir is not None else Path("state"))
    killswitch = KillSwitch(resolved_state, Path.cwd())
    checkpoint = killswitch.checkpoint("socratic", "start seminar")
    run_id = f"socratic-{resolved_packet.name}"
    if audit_out is not None:
        resolved_audit = resolve_trusted_root(audit_out)
    else:
        resolved_audit = resolved_state / "socratic_sessions" / f"{resolved_packet.name}-{uuid4().hex[:8]}.jsonl"
    if resolved_audit.is_relative_to(resolved_packet):
        raise ValueError("Session audit log must be written outside the verified packet directory")
    audit = AuditTrail(resolved_audit, run_id)
    audit.append("socratic", "seminar_started", "socratic", {
        "packet_dir": str(resolved_packet),
        "locked_quotes": len(quote_index),
    })

    interactive = question is None and not list_challenges
    stream = None
    if interactive:
        stream = stdin_stream if stdin_stream is not None else sys.stdin
    if stdout_stream is not None:
        output = stdout_stream
    else:
        # Without a turn callback the caller consumes the returned session (`socratic --json` prints it),
        # so stdout stays machine-readable even on a TTY while stderr still shows the prompts.
        output = sys.stderr if on_turn is None else sys.stdout
    if list_challenges or interactive:
        _print_challenges(challenges, output)
    turn_limit = 0 if list_challenges else 1 if question is not None else max_turns
    turns: list[dict] = []
    for turn_no in range(1, turn_limit + 1):
        killswitch.assert_alive("socratic", f"turn:{turn_no}", since=checkpoint)
        if stream is None:
            line = question
        else:
            output.write("socratic> ")
            output.flush()
            line = stream.readline()
        if not line:
            break
        asked = redact_secrets(line.strip())
        if not asked or (interactive and asked.casefold() in {"quit", "exit", ":q"}):
            break
        matched = _rank_quotes_for_question(asked, quote_index, top_k=2)
        cited_qids = [str(m["quote_id"]) for m in matched]
        snippets = []
        for m in matched:
            src_id = m.get("source_id", "")
            qid = m["quote_id"]
            if _is_private_non_quotable(m):
                snippets.append(f"[{src_id}/{qid}] (Private-Brief-Only source — attributed without verbatim quote)")
            else:
                snippets.append(f'[{src_id}/{qid}] “{m["text"]}”')
        lens = challenges[(turn_no - 1) % len(challenges)]
        answer = (
            f"[{lens.lens}] Grounded evidence: " + " | ".join(snippets)
            + f" · Falsifier: {lens.falsifier}"
        )
        turn = {
            "turn": turn_no,
            "question": asked,
            "lens": lens.lens,
            "answer": answer,
            "cited_quote_ids": cited_qids,
        }
        turns.append(turn)
        audit.append("socratic", "seminar_turn", "socratic", turn)
        if on_turn is not None:
            on_turn(turn)

    audit.append("socratic", "seminar_completed", "socratic", {"turns": len(turns)})

    return {
        "packet_dir": str(resolved_packet),
        "verified": True,
        "challenges": [asdict(ch) for ch in challenges],
        "turns": turns,
        "audit_path": str(resolved_audit),
    }
