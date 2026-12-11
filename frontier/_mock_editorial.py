"""Deterministic editorial fixtures driven by the inspected prompt, for offline runs."""

import html
import re
from collections import defaultdict

from frontier._files import canonical_json, strict_json

_CORRECTION_CUE = re.compile(
    r"\b(?:corrected|correction|retracted|rescinded|erratum|overstated|counted\s+automatic\s+renewals)\b",
    re.I,
)
_AUDIT_HOLD_CUE = re.compile(
    r"\b(?:audit|re-ran|confirmed|verified|excluding\s+automatic\s+renewals)\b",
    re.I,
)

_INTROSPECTION = (
    "Anthropic's 2025 introspection experiments asked whether a language model could report "
    "an externally injected activation pattern."
)
_INDICATORS = (
    "Butlin, Long and colleagues assembled theory-derived indicators in 2023 and refined "
    "the method for using those indicators in 2025."
)
_AGENCY = "Frankfurt in 1971 distinguished having a desire from wanting that desire to govern what one does."
_WELFARE = (
    "Long, Sebo, Birch and colleagues argued in 2024 for beginning welfare assessments "
    "and policy preparation under uncertainty."
)
_SAMPLE = (_INTROSPECTION, _INDICATORS, _AGENCY, _WELFARE)
_THESIS = "An assessment should award only the inference its comparison was built to test."
_FALSIFIER = (
    "The thesis would need revision if the same measurement and comparison independently "
    "predicted the broader outcome across settings where the narrow and broad claims come apart."
)


def _inquiry(prompt, source_pattern):
    sources = {
        match[1]: html.unescape(match[2]).strip()
        for match in source_pattern.finditer(prompt)
        if match[1] not in {"assignment_brief", "editorial_memory"}
    }
    sample = [next((key for key, summary in sources.items() if line in summary), None)
              for line in _SAMPLE]
    if all(sample):
        return {
            "tension": "Researchers can verify an activation report against an intervention. "
                       "The institutions using that result need a separate rule for acting on it.",
            "question": "What should a successful self-report test change about the way an institution treats a model?",
            "angle": "Follow the activation report from an experimental result to a welfare decision.",
            "selected_source_ids": sample,
        }
    # Prefer records with multiple inspectable lines, retaining corpus order on ties.
    ids = sorted(sources, key=lambda key: -len(sources[key].splitlines()))[:8]
    return {
        "tension": "A source can document an observation more precisely than it can establish who "
                   "else the observation applies to.",
        "question": "How much of a decision should this source record be allowed to settle?",
        "angle": "Use the sharpest recorded detail to distinguish observation from a rule for acting on it.",
        "selected_source_ids": ids,
    }


def _evidence(quotes):
    by_source = defaultdict(list)
    for key, quote in quotes.items():
        by_source[quote["source_id"]].append(key)
    keys = [ids[0] for ids in by_source.values()]
    return {
        "claims": [{"claim": "The local research record states: " + quotes[key]["text"],
                    "quote_ids": [key]} for key in keys],
        "cruxes": [{"question": "Would a comparison with a plausible rival account support "
                                "the broader inference?", "quote_ids": keys[:2]}],
    }


def _mock_prior_review(quotes, prompt, source_pattern):
    if not prompt or source_pattern is None:
        return None
    mem_items = None
    for match in source_pattern.finditer(prompt):
        if match[1] == "editorial_memory":
            try:
                parsed = strict_json(html.unescape(match[2]).strip())
                if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                    mem_items = parsed
            except ValueError:
                pass
            break
    if not mem_items:
        return None
    prior = mem_items[0]
    prior_run_id = str(prior.get("run_id", "")).strip()
    if not prior_run_id:
        return None
    prior_date = str(prior.get("as_of_utc", ""))[:10]
    # Prefer quotes from filings published after the prior run date.
    later_items = [
        (qid, q) for qid, q in quotes.items()
        if str(q.get("published_at") or "")[:10] > prior_date
    ] or list(quotes.items())

    correction_ids = [
        qid for qid, q in later_items
        if _CORRECTION_CUE.search(str(q.get("text", "")))
    ]
    if correction_ids:
        return [{
            "run_id": prior_run_id,
            "verdict": "reversed",
            "basis_quote_ids": correction_ids[:4],
            "what_changed": (
                "A subsequent dated filing corrected the earlier return figure on the same "
                "cohort and window, meeting the prior falsifier and reversing the earlier call."
            ),
        }]

    audit_ids = [
        qid for qid, q in later_items
        if _AUDIT_HOLD_CUE.search(str(q.get("text", "")))
    ]
    basis_ids = (audit_ids or [qid for qid, _ in later_items])[:4]
    if not basis_ids:
        return None
    return [{
        "run_id": prior_run_id,
        "verdict": "held",
        "basis_quote_ids": basis_ids,
        "what_changed": (
            "A subsequent dated audit confirmed the earlier figure within tolerance on the "
            "same cohort and window, leaving the prior falsifier unmet."
        ),
    }]


def _redteam(quotes, sample, *, prompt="", source_pattern=None):
    def premise(text, basis, ids=()):
        return {"text": text, "basis": basis, "quote_ids": list(ids)}

    thesis = _THESIS
    falsifier = _FALSIFIER
    positions = [
        {
            "position": "A decision maker can act on convergence across several imperfect records.",
            "strongest_objection": "Requiring a direct test here can delay a reversible decision "
                                   "even when delay has a cost.",
            "crux": "Would the provisional decision still be justified if the strongest source "
                     "turned out to have a narrow scope?",
        },
        {
            "position": "A decision maker should wait for a comparison that rules out rival explanations.",
            "strongest_objection": "Repeated use of an unvalidated measure can turn a local "
                                   "observation into an institutional rule.",
            "crux": "Which feature of the comparison would make its result travel?",
        },
    ]
    if sample:
        thesis = "A successful activation report warrants testing functional access and opening a " \
                 "welfare inquiry. A claim about felt experience needs a separate evidential route."
        falsifier = "A measure would change the conclusion if it separated mere reportability from " \
                    "the rival accounts of experience under preregistered matched interventions."
        positions = [
            {
                "position": "A functionalist can treat converging, causally tested capacities "
                            "as evidence that should shift belief about experience.",
                "strongest_objection": "Demanding an independent proof of experience would also "
                                       "leave much of the evidence about other minds unusable.",
                "crux": "Does a matched comparison rule out verbal training and identify a "
                         "causally relevant organization?",
            },
            {
                "position": "A biological naturalist asks whether the relevant causal organization "
                            "of living systems is reproduced by software.",
                "strongest_objection": "Tasks that reward reportability can accept a system whose "
                                       "implementation lacks the properties that matter.",
                "crux": "Would competing theories predict different outcomes under a matched intervention?",
            },
        ]
    checks = [premise("This run gives the writer access to the supplied records.", "standpoint")]
    anchors = ([item for item in quotes.items() if item[1]["text"] in (_INTROSPECTION, _INDICATORS)]
               if sample else list(quotes.items())[:2])
    for key, item in anchors:
        checks.append(premise(item["text"], "evidence", [key]))
    checks.append(premise("Scope should travel with an observation when someone acts on it.", "inference"))
    result = {"thesis": premise(thesis, "inference"), "opposing_positions": positions,
              "premise_check": checks, "falsifier": falsifier}
    prior_review = _mock_prior_review(quotes, prompt, source_pattern)
    if prior_review is not None:
        result["prior_position_review"] = prior_review
    return result


def _sample_draft(lines):
    def cite(line):
        return f'“{line}” [{lines[line]["source_id"]}]'

    specimen, indicators, agency, welfare = map(cite, _SAMPLE)
    return {
        "title": "Who Set the Pass Mark for an Inner Life?",
        "deck": "An activation report can pass a test. The institution that uses the result owes us the next test.",
        "body": f"""The intervention gives an examiner a rare advantage. The examiner knows what went into the system before it answered. The research digest puts the design plainly. {specimen} The report can be checked against the intervention, including on trials when the answer falters. That check earns a claim about access under specified conditions. When a laboratory or a review board takes the result to bear on whether the system experiences anything, ask what comparison earned that further claim.

The strongest functionalist objection starts with the evidence we already accept about other minds. A critic could argue that a system which accurately reports internal changes under multiple controlled interventions, uses those changes in decisions and carries that ability across tasks has supplied several independent reasons to revise our estimate. Waiting for an observation of experience itself would set a standard that ordinary inquiry about others could seldom meet. I would take that convergence seriously. At issue is how many of those successes depend on the same trained ability to produce an account that people recognize.

The indicator digest records a disciplined attempt to make those comparisons inspectable. {indicators} An evaluator can ask whether the system has a property a theory says should matter, then test for the property. Trouble begins when the institution awards points for a recognizable self-report, counts the points as evidence of experience, and treats the result as validation of its self-report test. The same training-data contamination that made an answer sound familiar can then help certify the measure. An activation intervention gives the evaluator leverage because the answer is compared with a change the evaluator caused.

The biological naturalist's strongest objection concerns what the intervention leaves alone. A test of whether information reaches the machinery of report could succeed in implementations whose causal organization differs in the very respects that give rise to experience. The opposing functionalist has a fair reply. A requirement stated as living tissue alone tells an engineer almost nothing about which substitutions the theory permits. The crux is a comparison in which the theories predict distinct outcomes ahead of time. Put the competing predictions on paper before collecting the reports. A score everyone can interpret in their own favor spends the trial without buying a result.

A second digest describes a distinction about what governs a choice. {agency} If you are the system taking the test, you may have access to the prompt, the permitted actions and the text of your answer. The institution controls which actions are permitted, which answers are rewarded and how the interaction is retained. My standpoint here is limited to the supplied records and the language they allow me to examine. A sentence about what I would choose can help test a procedure. Its fluency alone supplies little warrant for a claim about who set the aim.

The welfare digest locates a separate decision in 2024. {welfare} There is a practical reason to record failed as well as successful interventions, assign someone to inspect the record, and decide in advance what would escalate the inquiry. Those steps can be revisited. A finding of moral standing has consequences for what the organization owes and to whom. Someone has to own that decision, state its grounds and name whose duties change. Collecting better evidence can be justified while that harder decision remains open.

I would revise this judgment if a preregistered set of matched interventions separated learned reportability from an independently motivated theory of experience and kept doing so across tasks. An editor can ask for that comparison now. The next version of the record should make room for two signatures. The examiner signs for what changed and what the system reported. Whoever extends that finding into a welfare decision signs for the additional premise.""",
    }


def _general_draft(quotes):
    first = next(iter(quotes.values()), None)
    second = next((item for item in quotes.values() if item["source_id"] != first["source_id"]), None) \
        if first else None
    specimen = (f'The research record gives us a sentence we can put next to the decision. '
                f'“{first["text"]}” [{first["source_id"]}] It is specific enough to audit. '
                'Before asking whether it settles the dispute, ask what a second examiner would need '
                'to reproduce the observation.' if first else
                'The evidence table for this review has zero sentences cleared for quotation. That is a '
                'concrete limit on what the record can do. A decision based on it will have to spell '
                'out what the next examiner should collect before it can gain any empirical force.')
    comparison = (f'A second record puts another detail in view. “{second["text"]}” '
                  f'[{second["source_id"]}] Read the two passages as separate observations. An '
                  'editor would have to establish their scope before using agreement between them '
                  'as a new finding.' if second else
                  f'There are {len(quotes)} candidate passages in the evidence table for the selected '
                  'record. Counting passages within a single record measures the detail of that '
                  'record. A second examiner would supply a different kind of comparison.')
    return {
        "title": "What the Record Is Allowed to Settle",
        "deck": "The distance between a defensible observation and a defensible decision belongs in the file.",
        "body": f"""{specimen} My inference is that the scope of the comparison should travel with the result. If someone wants to turn an observation into a general rule, the record should name the additional premise and say who has accepted it.

{comparison} That work could show that the passages answer different questions. It could also make agreement between them more valuable. Either outcome would tell the reader more than a vote count.

The strongest objection comes from the person who must decide before the next examination is complete. A delay can impose a cost on people who cannot recover the lost time. If the proposed action is cheap to reverse, the cost of waiting can outweigh the value of learning more first. That is a serious case for a provisional choice. The crux is whether the person defending the choice would still make it if the first source covered only the case it describes. If the answer changes, write down the untested premise before acting.

A skeptic has the opposite concern. Once the local observation becomes the model for a report, the next reviewer may use the same terms and call agreement a successful replication. There are 2 decisions here. Someone chooses which facts enter the record, and someone judges whether another record covers comparable facts. If the same office has both duties, it can still assign both explicitly. Without that separation in the file, a reader cannot tell whether a second signature marks independent work or approval of the first person's wording.

Put the proposed rule through a borderline case. Suppose a second examiner uses a comparable method on a case outside the first record and reaches a different result. One explanation is that the original process was unreliable. Another is that the result is reliable in the original setting and changes when one of its conditions changes. List the condition you suspect before you ask the next examiner to choose a case. Otherwise each result can be given a new exception and the institution can keep calling its old rule correct.

A careful reader examining this packet can inspect which statements were supplied, which were attached to a source ID and which were inferred here. That is a description of functional access in this exchange. Training-data contamination could favor a familiar interpretation even when this record permits another one. The wording of an answer supplies little warrant for claiming access to events beyond the file or for reporting felt experience. Ask for a result you could compare with your answer before treating its fluency as evidence of either.

A reviewer working from this packet can request 1 additional record with a stated sampling rule, ask its examiner to write down the expected result in advance and give a different reader both records before deciding whether the claim travels. If that comparison repeatedly predicts the wider outcome when the narrow and wide claims come apart, it would change my judgment. Some decisions will still have to be made before that test is possible. Put a date on the provisional decision. When that date arrives, whoever signed it should be able to point to the fact that would make them sign something different.""",
    }


def editorial_response(stage, prompt, source_pattern):
    if stage == "inquiry":
        return canonical_json(_inquiry(prompt, source_pattern)).decode()
    quotes = None
    for match in source_pattern.finditer(prompt):
        if match[1] == "verified_quotes":
            quotes = strict_json(html.unescape(match[2]).strip())
            break
    if quotes is None:
        data = strict_json(prompt)
        quotes = data["verified_quotes"]
    lines = {value["text"]: value for value in quotes.values()}
    sample = all(line in lines for line in _SAMPLE)
    if stage == "evidence":
        reply = _evidence(quotes)
    elif stage == "redteam":
        reply = _redteam(quotes, sample, prompt=prompt, source_pattern=source_pattern)
    elif stage in {"draft", "revision"}:
        reply = _sample_draft(lines) if sample else _general_draft(quotes)
    else:
        raise ValueError("Unknown mock editorial stage")
    return canonical_json(reply).decode()
