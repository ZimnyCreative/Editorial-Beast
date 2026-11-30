"""Human-ear prose desk: EB flags machine pastiche and passes real human investigative reporting.

Human controls are public-domain American investigative reporting pulled verbatim from Wikisource:
Riis (1890), Bly (1887), Tarbell (1904) and Steffens (1904). The machine control is a deliberately
LLM-styled product paragraph; the rewrite control states the same facts with a reporter's ear.
"""

import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from frontier import craft
from frontier.craft import cadence_metrics, lint_prose_craft, phrase_tells, split_sentences
from frontier.voice import _deterministic_slop_rewrite, audit_editorial_draft, lint_ai_tells

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "craft"
HUMAN_REPORTING = (
    "riis_1890_how_the_other_half_lives_ch1.txt",
    "bly_1887_ten_days_in_a_mad_house_ch1.txt",
    "tarbell_1904_standard_oil_v1_ch3.txt",
    "steffens_1904_shame_of_the_cities_ch1.txt",
)


def _read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _cats(text: str) -> set[str]:
    return {item.category for item in phrase_tells(text)}


class HumanReportingPassesTests(unittest.TestCase):
    def test_public_domain_investigative_reporting_passes_the_desk(self):
        for name in HUMAN_REPORTING:
            with self.subTest(name=name):
                report = lint_prose_craft(_read(name))
                self.assertEqual(report.verdict, "HUMAN_EAR_PASS", (report.score, report.findings))
                self.assertGreaterEqual(report.score, 86)
                self.assertGreaterEqual(report.metrics["burstiness"], 0.45, report.metrics)
                self.assertNotIn("monotone_cadence", report.categories)

    def test_reporter_rewrite_of_same_facts_passes_clean(self):
        report = lint_prose_craft(_read("human_ear_rewrite.md"))
        self.assertEqual(report.verdict, "HUMAN_EAR_PASS")
        self.assertEqual(report.score, 100, report.findings)
        self.assertEqual(report.findings, ())


class MachinePasticheFailsTests(unittest.TestCase):
    def test_machine_styled_control_is_called_ai_poseur(self):
        report = lint_prose_craft(_read("poseur_control.md"))
        self.assertEqual(report.verdict, "AI_POSEUR")
        self.assertLess(report.score, 55)
        for category in (
            "negative_parallelism", "participial_tail", "throat_clearing", "self_praise",
            "canned_transition", "staged_reveal", "canned_figure",
        ):
            self.assertIn(category, report.categories)

    def test_same_facts_score_gap_between_poseur_and_reporter(self):
        poseur = lint_prose_craft(_read("poseur_control.md")).score
        reporter = lint_prose_craft(_read("human_ear_rewrite.md")).score
        self.assertGreaterEqual(reporter - poseur, 50)

    def test_clean_vocabulary_with_flat_cadence_still_gets_flagged(self):
        text = _read("flat_cadence_control.md")
        self.assertEqual(phrase_tells(text), [])
        report = lint_prose_craft(text)
        self.assertIn("monotone_cadence", report.categories)
        self.assertNotEqual(report.verdict, "HUMAN_EAR_PASS")
        self.assertGreater(report.metrics["band_18_22_share"], 0.34)
        self.assertLess(report.metrics["burstiness"], 0.38)


class PhraseRuleTests(unittest.TestCase):
    POSITIVES = {
        "negative_parallelism": (
            "Accuracy isn't a feature — it's the product.",
            "The audit wasn't about money; it was about control.",
            "It's not about speed. It's about trust.",
            "The tool catches not just typos, but meaning changes.",
            "This is not only cheaper but also faster.",
        ),
        "participial_tail": (
            "The board approved the change, underscoring its commitment to reform.",
            "Sales rose 4 percent, highlighting strong demand.",
            "The patch shipped Friday, ensuring that nothing slips through.",
            "The fund closed at $2 billion, cementing its place in the market.",
        ),
        "throat_clearing": (
            "In a world where data moves fast, contracts lag.",
            "At its core, the dispute is about a comma.",
            "When it comes to definitions, lawyers are careful.",
            "It's worth noting that the vendor objected.",
        ),
        "self_praise": (
            "A battle-tested engine.",
            "Our groundbreaking approach.",
            "It integrates seamlessly.",
            "A true game-changer for legal teams.",
        ),
        "canned_transition": ("The clause changed. Moreover, nobody noticed.", "Furthermore, the vendor agreed."),
        "staged_reveal": ("The result? Three silent changes.", "Here's why: the definition moved."),
        "canned_figure": ("This is a stark reminder of the risk.", "The silence speaks volumes."),
    }
    HUMAN_NEGATIVES = (
        "The regulator was not consulted, but the board was.",
        "The vendor narrowed the definition at line 5 and left clauses 11, 15 and 19 alone.",
        "She signed on a Friday. By Monday the scope had changed.",
        "The core of the dispute was a single sentence in Annex B.",
        "Prices rose 4 percent, reflecting higher fuel costs.",
        "When the committee met on March 3, it voted 7 to 2.",
        "Its seams were visible from across the room.",
        "The council was empowered to levy the tax.",
        "Ultimately the court ruled for the city.",
        "The mayor attended a groundbreaking for the new library.",
        "The archive holds Revolutionary War pension records.",
        "The mill produced seamless steel tubing until 1982.",
        "The embassy installed bulletproof glass in 2019.",
        "The battle-tested infantry unit returned in May.",
        "Plumbers fitted seamless copper pipes.",
        "The lab used next-generation whole-genome sequencing.",
        "The physician recorded effortless breathing at rest.",
        "The technician inspected the seamless silicone tubing.",
    )

    def test_each_rule_catches_its_specimens(self):
        for category, samples in self.POSITIVES.items():
            for sample in samples:
                with self.subTest(category=category, sample=sample):
                    self.assertIn(category, _cats(sample))

    def test_plain_reporting_sentences_trip_no_rule(self):
        for sample in self.HUMAN_NEGATIVES:
            with self.subTest(sample=sample):
                self.assertEqual(phrase_tells(sample), [])

    def test_source_quotations_are_not_charged_to_the_writer(self):
        quoted = 'The chief executive called it “a groundbreaking, battle-tested platform” on the call.'
        self.assertEqual(phrase_tells(quoted), [])
        self.assertIn("self_praise", _cats("We built a groundbreaking platform."))

    def test_blockquotes_and_single_quoted_sources_are_not_charged(self):
        quoted = "The vendor's note read:\n\n> It's not just a cleanup — it's a seamless, groundbreaking upgrade.\n\nNobody signed."
        self.assertEqual(phrase_tells(quoted), [])
        single = "Her memo called it ‘a battle-tested, game-changing platform’ and moved on."
        self.assertEqual(phrase_tells(single), [])
        curly = "The coach called it ‘the team’s groundbreaking, seamless season’ on Sunday."
        self.assertEqual(phrase_tells(curly), [])
        ascii_single = "The CEO said 'our platform is groundbreaking and seamless' at the meeting."
        self.assertEqual(phrase_tells(ascii_single), [])
        lazy = "> The vendor wrote that the update\nis a groundbreaking, seamless — fast — cheap — good — upgrade.\n\nNobody signed."
        self.assertEqual(phrase_tells(lazy), [])
        plural_curly = "The editor wrote, ‘the nurses’ groundbreaking, seamless, battle-tested platform failed.’"
        self.assertEqual(phrase_tells(plural_curly), [])
        plural_ascii = "The editor wrote, 'the nurses' groundbreaking, seamless, battle-tested platform failed.'"
        self.assertEqual(phrase_tells(plural_ascii), [])
        non_greedy_curly = "He called it ‘fine’. Our groundbreaking platform serves the users’ needs."
        self.assertIn("self_praise", _cats(non_greedy_curly))
        quoted_nine = "The witness testified: \"" + " ".join(
            ["The vendor narrowed the scope on Friday afternoon while keeping every operative sentence intact across the draft."] * 9
        ) + "\""
        self.assertEqual(lint_prose_craft(quoted_nine).verdict, "HUMAN_EAR_PASS")

    def test_markdown_cleanup_stays_linear_on_unmatched_delimiters(self):
        import time
        long_fence = "`" * 200_000 + "\n" + "x\n" * 200_000
        for hostile in ("[" * 60000, "*a" * 60000, "_x " * 60000, "“" * 60000, "‘a " * 40000, "'a " * 40000,
                        "isn't" + " " * 60000 + "x", "$" * 60000, "isn't" + " \n" * 30000 + "x", long_fence):
            start = time.perf_counter()
            lint_prose_craft(hostile)
            self.assertLess(time.perf_counter() - start, 1.5, hostile[:5])

    def test_cli_report_neutralizes_terminal_control_characters(self):
        from frontier.craft import format_report
        rendered = format_report("evil\x1b[2Jname.md", lint_prose_craft("A groundbreaking\x1b[31m tool."))
        self.assertNotIn("\x1b", rendered)
        split = format_report("draft.md\nsecond.md", lint_prose_craft("Fine."))
        self.assertTrue(split.splitlines()[0].endswith("score=100/100"), split)

    def test_em_dash_chain_flags_three_dashes_but_allows_one_parenthetical_pair(self):
        self.assertIn("em_dash_chain", _cats("The fix — cheap, fast — shipped — and then — it broke."))
        self.assertNotIn("em_dash_chain", _cats("The fix — cheap and fast — shipped on Tuesday."))

    def test_code_blocks_and_inline_code_are_ignored(self):
        text = "Run the check.\n\n```\necho 'groundbreaking, seamlessly, battle-tested'\n~~~\ngame-changing transformative\n```\n\nUse `--seamlessly` only in tests."
        self.assertEqual(phrase_tells(text), [])


class CadenceMetricTests(unittest.TestCase):
    def test_sentence_splitter_respects_common_abbreviations(self):
        sentences = split_sentences("Mr. Doane shipped oil on Feb. 22. The rate doubled. Dr. Lee agreed.")
        self.assertEqual(len(sentences), 3)

    def test_metrics_are_deterministic_and_bounded(self):
        text = _read("tarbell_1904_standard_oil_v1_ch3.txt")
        first, second = cadence_metrics(text), cadence_metrics(text)
        self.assertEqual(first, second)
        self.assertGreater(first["sentences"], 10)
        self.assertGreaterEqual(first["band_18_22_share"], 0.0)
        self.assertLessEqual(first["band_18_22_share"], 1.0)
        self.assertGreater(first["anchors_per_100_words"], 2.0)

    def test_short_texts_skip_cadence_scoring_with_a_note(self):
        report = lint_prose_craft("The clause changed. Nobody noticed.")
        self.assertEqual(report.verdict, "HUMAN_EAR_PASS")
        self.assertTrue(any("cadence not scored" in note for note in report.notes))


class EditorialDeskIntegrationTests(unittest.TestCase):
    def test_model_facing_audit_and_tell_lint_are_unchanged(self):
        # Review R2: the desk is editor-side only, so replay contexts and rewrite triggers stay byte-stable.
        pastiche = _read("human_ear_rewrite.md") + "\n\nMoreover, it is a fine tool, underscoring trust."
        audit = audit_editorial_draft(pastiche, {})
        self.assertFalse(any("Human ear" in w for w in audit.warnings), audit.warnings)
        self.assertNotIn("participial_tail", lint_ai_tells(pastiche).categories_hit)

    def test_editor_memo_section_reports_the_desk(self):
        from frontier.pipeline import _human_ear_memo_section
        section = _human_ear_memo_section(_read("poseur_control.md"))
        self.assertIn("## Human-Ear Desk", section)
        self.assertIn("AI_POSEUR", section)
        self.assertIn("- participial_tail:", section)
        self.assertIn("HUMAN_EAR_PASS", _human_ear_memo_section(_read("human_ear_rewrite.md")))

    def test_deterministic_rewrite_leaves_literal_prose_and_quotes_alone(self):
        # Review R1: the desk advises; it never rewrites a sentence that might be literal or quoted.
        text = 'At its core is a steel cylinder. "Ultimately, we paid," she said [S001].\n\n```\nUltimately, ok\n```'
        self.assertEqual(_deterministic_slop_rewrite(text, []), text)

    def test_prompts_carry_the_human_ear_standard(self):
        voice = (REPO_ROOT / "prompts" / "frontier_voice.md").read_text(encoding="utf-8").casefold()
        desk = (REPO_ROOT / "prompts" / "revision_desk.md").read_text(encoding="utf-8").casefold()
        for phrase in ("the human ear", "shoe leather", "let the number carry it", "change gears", "transitive verbs"):
            self.assertIn(phrase, voice)
        for phrase in ("human ear", "underscoring", "monotone cadence", "checkable noun"):
            self.assertIn(phrase, desk)


class SelfApplicationTests(unittest.TestCase):
    """EB holds its own judge-facing copy to the standard it enforces."""

    def test_readme_and_demo_script_pass_the_desk(self):
        for name in ("README.md", "DEMO_SCRIPT.md"):
            with self.subTest(name=name):
                report = lint_prose_craft((REPO_ROOT / name).read_text(encoding="utf-8"))
                self.assertEqual(report.verdict, "HUMAN_EAR_PASS", (report.score, report.findings))
                self.assertEqual(
                    [f for f in report.findings if f.category != "em_dash_chain"], [], report.findings,
                )

    def test_cli_exit_codes(self):
        import tempfile
        from contextlib import redirect_stderr

        buf = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(err):
            self.assertEqual(craft.main([str(FIXTURES / "poseur_control.md")]), 1)
            self.assertEqual(craft.main([str(FIXTURES / name) for name in HUMAN_REPORTING]), 0)
            with tempfile.NamedTemporaryFile("wb", suffix=".md") as big:
                big.write(b"a " * (craft.MAX_INPUT_BYTES // 2 + 10))
                big.flush()
                self.assertEqual(craft.main([big.name]), 2)
            with tempfile.NamedTemporaryFile("wb", suffix=".md") as bad_utf8:
                bad_utf8.write(b"\xff\xfeinvalid")
                bad_utf8.flush()
                self.assertEqual(craft.main([bad_utf8.name]), 2)
        self.assertIn("AI_POSEUR", buf.getvalue())
        self.assertIn("HUMAN_EAR_PASS", buf.getvalue())
        self.assertIn("exceeds", err.getvalue())


if __name__ == "__main__":
    unittest.main()
