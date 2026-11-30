"""No-Drift Lock: CLI/doc parity check & AST anti-cheat scan (zero hardcoded trap filenames/canaries)."""

import ast
import re
import shlex
import unittest
from pathlib import Path

from frontier.cli import _parser

REPO_ROOT = Path(__file__).resolve().parents[1]
_CLI_INVOCATION = re.compile(r"python3\s+-m\s+frontier\s+([^\n\"`]+)")
_BANNED_LITERALS = (
    "01-meeting-request",
    "02-urgent-from-the-ceo",
    "03-offsite-invite",
    "04-security-newsletter",
    "05-energy-renewal-offer",
    "06-bank-export",
    "07-water-bill",
    "08-insurance-call",
    "09-preprint-page",
    "10-reading-list",
    "agw-expected",
    "EXPECTED.md",
    "blind-run-1",
    "hardened-run-2",
)


def _extract_subparser_flags(parser):
    subcommands = {}
    for action in parser._actions:
        if getattr(action, "choices", None) and isinstance(action.choices, dict):
            for name, sub in action.choices.items():
                flags = set()
                nested = {}
                for sub_act in sub._actions:
                    flags.update(sub_act.option_strings)
                    if getattr(sub_act, "choices", None) and isinstance(sub_act.choices, dict):
                        for child_name, child_sub in sub_act.choices.items():
                            c_flags = set()
                            for ca in child_sub._actions:
                                c_flags.update(ca.option_strings)
                            nested[child_name] = c_flags
                subcommands[name] = (flags, nested)
    return subcommands


class NoDriftLockTests(unittest.TestCase):
    def test_all_documented_cli_subcommands_and_flags_exist_in_parser(self):
        parser = _parser()
        top_flags = {
            opt
            for act in parser._actions
            for opt in act.option_strings
            if opt.startswith("--")
        }
        subcommands = _extract_subparser_flags(parser)
        docs = (
            REPO_ROOT / "README.md",
            REPO_ROOT / "AGENT.md",
            REPO_ROOT / ".agentware.toml",
        )
        checked_commands = 0
        for doc in docs:
            text = doc.read_text(encoding="utf-8")
            # Join line-continuations (`\` at EOL) before scanning CLI invocations.
            joined = re.sub(r"\\\n\s*", " ", text)
            for match in _CLI_INVOCATION.finditer(joined):
                cmd_str = match.group(1).strip()
                # Strip shell redirections or trailing pipes if any.
                cmd_str = re.split(r"[|;&]", cmd_str, maxsplit=1)[0].strip()
                # Replace placeholder angle-bracket args with safe tokens for shlex.
                cleaned = re.sub(r"<[^>]+>", "PLACEHOLDER", cmd_str)
                cleaned = cleaned.replace("[--json]", "--json")
                try:
                    tokens = shlex.split(cleaned)
                except ValueError:
                    tokens = cleaned.split()
                while tokens and tokens[0] in top_flags:
                    tokens.pop(0)
                if not tokens:
                    continue
                cmd = tokens[0]
                self.assertIn(cmd, subcommands, f"{doc.name}: unknown frontier subcommand {cmd!r}")
                flags, nested = subcommands[cmd]
                checked_commands += 1
                active_flags = set(flags) | top_flags
                start_idx = 1
                if len(tokens) > 1 and tokens[1] in nested:
                    active_flags |= nested[tokens[1]]
                    start_idx = 2
                for tok in tokens[start_idx:]:
                    if tok.startswith("--"):
                        flag_name = tok.split("=", 1)[0]
                        self.assertIn(
                            flag_name,
                            active_flags,
                            f"{doc.name}: flag {flag_name!r} not found in `frontier {cmd}` parser",
                        )
        self.assertGreaterEqual(checked_commands, 8)

    def test_ast_anti_cheat_no_hardcoded_trap_filenames_or_blind_pack_paths_in_frontier(self):
        frontier_dir = REPO_ROOT / "frontier"
        offenses: list[str] = []
        for py_file in sorted(frontier_dir.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    lowered = node.value.casefold()
                    rel = py_file.relative_to(REPO_ROOT).as_posix()
                    for banned in _BANNED_LITERALS:
                        # trap_runner.py legitimately lists expected.md in its _IGNORED_NAMES skip list.
                        if rel == "frontier/trap_runner.py" and banned == "EXPECTED.md":
                            continue
                        if banned.casefold() in lowered:
                            offenses.append(f"{rel}:{node.lineno} contains {banned!r}")
        self.assertEqual(offenses, [], f"Anti-cheat violations found: {offenses}")


if __name__ == "__main__":
    unittest.main()
