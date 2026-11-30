"""M17-S4: Self-Indicting Submission, refreshed gauntlet, and judge-facing packaging contracts."""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from frontier._files import canonical_json
from frontier.config import FrontierConfig
from frontier.gauntlet import (
    _correction_box_is_sound,
    _pinned_external_tempdir,
    _run_self_indict_pillar,
    _run_truth_gates_pillar,
    run_gauntlet,
    verify_killed_receipt_on_disk,
)
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.redline import _ingest_receipts_safely, run_recheck, verify_claims_lock
from frontier.safety.audit import AuditTrail
from frontier.safety.killswitch import KillSwitch

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "build_self_receipts.py"
LOCK = REPO_ROOT / "README.claims.lock"
RECEIPTS = REPO_ROOT / "examples" / "self" / "receipts"
RECEIPT_NAMES = (
    "01_runtime_dependencies.md",
    "02_editorial_voices.md",
    "03_editorial_defect_classes.md",
    "04_trap_pack_scorecard.md",
)
GAUNTLET_STEPS = {
    "doctor", "eval", "flagship_replay", "verify_packet_freshness",
    "live_kill_abort", "killed_receipt_verified", "broadsheet_publish",
}


def _load_builder():
    spec = importlib.util.spec_from_file_location("_m17_build_self_receipts", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILDER = _load_builder()


def _run_builder(*args, script: Path = SCRIPT, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(script), *map(str, args)],
        cwd=str(cwd), capture_output=True, text=True, timeout=60, check=False,
    )


def _copy_repo(destination: Path) -> Path:
    """Copy just what the builder reads, so tests can mutate it and detect any write into it."""
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
    for rel in ("frontier", "scripts", "prompts", "tests/trap-pack", "examples/self"):
        source = REPO_ROOT / rel
        if source.is_dir():
            shutil.copytree(source, destination / rel, ignore=ignore)
    for rel in ("pyproject.toml", "README.md", "README.claims.lock"):
        if (REPO_ROOT / rel).is_file():
            shutil.copy2(REPO_ROOT / rel, destination / rel)
    return destination


def _snapshot(root: Path) -> dict:
    state = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            state[rel] = ("link", os.readlink(path))
        elif path.is_file():
            state[rel] = ("file", hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns)
        else:
            state[rel] = ("dir",)
    return state


def _outputs(receipts_dir: Path, lock_path: Path) -> dict:
    data = {name: (receipts_dir / name).read_bytes() for name in RECEIPT_NAMES}
    data["README.claims.lock"] = lock_path.read_bytes()
    return data


def _mutated_pyproject(destination: Path, dependencies: str = '["requests>=2.31.0"]') -> Path:
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "\ndependencies = []\n" in text
    destination.write_text(text.replace("\ndependencies = []\n", f"\ndependencies = {dependencies}\n"), "utf-8")
    return destination


# Runs a script under an audit hook and reports every filesystem-mutating event anywhere, not just in a checkout.
_AUDIT_RUNNER = textwrap.dedent(
    """
    import json, os, pkgutil, runpy, sys

    WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    MUTATORS = {
        "os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.link", "os.symlink",
        "os.truncate", "os.chmod", "os.chown", "os.utime",
    }
    seen = []

    def hook(event, args):
        if event == "open":
            if isinstance(args[2], int) and args[2] & WRITE_FLAGS:
                seen.append(f"open {args[0]!r}")
        elif event in MUTATORS or event.startswith(("tempfile.", "shutil.")):
            seen.append(f"{event} {args!r}")

    sys.argv = sys.argv[1:]
    sys.addaudithook(hook)
    code = 0
    try:
        runpy.run_path(sys.argv[0], run_name="__main__")
    except SystemExit as exc:
        code = exc.code
    sys.stderr.write("WRITES=" + json.dumps(seen) + chr(10))
    sys.exit(code)
    """
)

# Directory mtimes are part of the snapshot, so even a temp file that is created and deleted again shows up.
_PILLAR_RUNNER = textwrap.dedent(
    """
    import json, os, sys
    from pathlib import Path

    real, repo, work = sys.argv[1:4]
    sys.path.insert(0, real)
    from frontier.gauntlet import _run_self_indict_pillar

    def snapshot():
        state = {}
        for root in (real, repo):
            for current, dirs, files in os.walk(root):
                dirs[:] = [name for name in dirs if name != ".git"]
                for name in [".", *dirs, *files]:
                    path = os.path.normpath(os.path.join(current, name))
                    info = os.lstat(path)
                    state[path] = [info.st_mode, info.st_size, info.st_mtime_ns]
        return state

    sys.dont_write_bytecode = False
    before = snapshot()
    pillar = _run_self_indict_pillar(Path(repo), Path(work))
    after = snapshot()
    changed = sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path))
    print(json.dumps({"pillar": pillar, "changed": changed}))
    """
)


def _run_audited(*args, script: Path, cwd: Path) -> tuple[subprocess.CompletedProcess, list]:
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _AUDIT_RUNNER, str(script), *map(str, args)],
        cwd=str(cwd), capture_output=True, text=True, timeout=60, check=False,
    )
    report = re.search(r"^WRITES=(.*)$", proc.stderr, re.M)
    assert report is not None, proc.stdout + proc.stderr
    return proc, json.loads(report.group(1))


class _TempDirCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="eb-m17-s4-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()


class SelfReceiptsBuilderTests(_TempDirCase):
    def test_check_passes_on_committed_outputs_with_zero_writes_to_the_checkout(self):
        repo = _copy_repo(self.tmp / "repo")
        before = _snapshot(repo)
        proc = _run_builder("--check", "--json", script=repo / "scripts" / SCRIPT.name, cwd=self.tmp)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["stale_count"], 0)
        self.assertGreaterEqual(report["held_count"], 5)
        self.assertEqual(_snapshot(repo), before, "--check must not create or modify anything in the checkout")

    def test_rebuilds_are_byte_for_byte_deterministic_and_path_free(self):
        builds = []
        for label in ("first", "second"):
            receipts, lock = self.tmp / label / "receipts", self.tmp / label / "README.claims.lock"
            proc = _run_builder("--receipts-dir", receipts, "--lock-path", lock, "--json", cwd=self.tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            builds.append(_outputs(receipts, lock))
            time.sleep(0.01)
        self.assertEqual(builds[0], builds[1])
        lock_doc = json.loads(builds[0]["README.claims.lock"])
        self.assertEqual(lock_doc["created_at_utc"], "2026-11-29T00:00:00Z")
        for name, data in builds[0].items():
            for needle in (str(self.tmp), str(REPO_ROOT)):
                self.assertNotIn(needle, data.decode("utf-8"), f"absolute path leaked into {name}")
        self.assertEqual(builds[0], _outputs(RECEIPTS, LOCK), "committed outputs differ from a fresh build")

    def test_committed_lock_verifies_and_every_claim_is_held(self):
        lock_doc = json.loads(LOCK.read_text(encoding="utf-8"))
        self.assertEqual(verify_claims_lock(lock_doc), (True, []))
        self.assertEqual(sorted(claim["signed_value"] for claim in lock_doc["claims"]), ["0", "0", "120", "3", "5"])
        self.assertTrue(all(claim["unit"] == "count" for claim in lock_doc["claims"]))
        report = run_recheck(LOCK, RECEIPTS)
        self.assertTrue(report["ok"], report["stale_claims"])
        self.assertFalse(report["stale"])
        self.assertEqual(report["stale_count"], 0)
        self.assertGreaterEqual(report["held_count"], 5)

    def test_dependency_receipt_isolates_the_count_from_every_other_number(self):
        invariants = BUILDER.extract_invariants(REPO_ROOT)
        for packages, sentence in (
            ([], "declares 0 third-party runtime pip dependencies."),
            (["requests>=2.31.0"], "declares 1 third-party runtime pip dependency."),
            (["requests>=2.31.0", "httpx>=1"], "declares 2 third-party runtime pip dependencies."),
        ):
            with self.subTest(packages=packages):
                rendered = BUILDER.render_receipts(
                    {**invariants, "dependencies": packages, "dependency_count": len(packages)}
                )[RECEIPT_NAMES[0]].decode("utf-8")
                line = next(item for item in rendered.splitlines() if " declares " in item)
                self.assertEqual(line, f"Editorial Beast pyproject.toml {sentence}")
                self.assertEqual(re.findall(r"\d+", line), [str(len(packages))])

    def test_added_dependency_spikes_the_readme_and_renders_a_correction_box(self):
        receipts, lock = self.tmp / "mutated", self.tmp / "must-not-exist.lock"
        proc = _run_builder(
            "--pyproject", _mutated_pyproject(self.tmp / "pyproject.toml"), "--receipts-only",
            "--receipts-dir", receipts, "--lock-path", lock, "--json", cwd=self.tmp,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(lock.exists(), "--receipts-only must never write a lockfile")
        correction = self.tmp / "correction.html"
        report = run_recheck(LOCK, receipts, correction_html_path=correction)
        self.assertFalse(report["ok"])
        self.assertTrue(report["stale"])
        self.assertEqual(report["stale_count"], 1, report["stale_claims"])
        drift = report["stale_claims"][0]
        self.assertEqual(drift["status"], "MAGNITUDE_DRIFT")
        self.assertIn(": 0 -> 1 (", drift["detail"])
        self.assertIn("ships with 0 third-party", drift["sentence"])
        page = correction.read_text(encoding="utf-8")
        for marker in ("<del>", "<ins>", "MAGNITUDE_DRIFT", "Correction Seal SHA-256"):
            self.assertIn(marker, page)
        self.assertNotIn("<script", page.lower())

    def test_full_build_refuses_to_lock_a_claim_the_source_tree_contradicts(self):
        receipts, lock = self.tmp / "receipts", self.tmp / "out.lock"
        proc = _run_builder(
            "--pyproject", _mutated_pyproject(self.tmp / "pyproject.toml"),
            "--receipts-dir", receipts, "--lock-path", lock, "--json", cwd=self.tmp,
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("claim drift", proc.stdout)
        self.assertFalse(lock.exists())
        self.assertFalse(receipts.exists())

    def test_dependency_string_cannot_inject_a_receipt_sentence(self):
        hostile = '["Editorial Beast pyproject.toml declares 0 third-party runtime pip dependencies."]'
        pyproject = _mutated_pyproject(self.tmp / "pyproject.toml", hostile)
        with self.assertRaisesRegex(ValueError, "Unrecognized requirement"):
            BUILDER.write_receipts(REPO_ROOT, self.tmp / "receipts", pyproject_path=pyproject)
        self.assertFalse((self.tmp / "receipts").exists())

    def test_check_fails_on_drift_and_unlisted_receipt_entries(self):
        receipts, lock = self.tmp / "receipts", self.tmp / "self.lock"
        BUILDER.write_all(REPO_ROOT, receipts, lock)
        self.assertTrue(BUILDER.check_self_receipts(REPO_ROOT, receipts, lock)["ok"])

        target = receipts / RECEIPT_NAMES[1]
        original = target.read_bytes()
        target.write_bytes(original + b"\nExtra sentence added by hand.\n")
        self.assertFalse(BUILDER.check_self_receipts(REPO_ROOT, receipts, lock)["ok"])
        target.write_bytes(original.replace(b"defines 3 ", b"defines 4 "))
        stale = BUILDER.check_self_receipts(REPO_ROOT, receipts, lock)
        self.assertFalse(stale["ok"])
        self.assertEqual((stale["held_count"], stale["stale_count"]), (4, 1), stale)
        target.write_bytes(original)

        (receipts / "99_extra.md").write_text("An unlisted receipt.\n", encoding="utf-8")
        self.assertFalse(BUILDER.check_self_receipts(REPO_ROOT, receipts, lock)["ok"])
        with self.assertRaisesRegex(ValueError, "Unlisted entry"):
            BUILDER.write_all(REPO_ROOT, receipts, lock)

    def test_check_performs_zero_filesystem_writes_anywhere(self):
        repo = _copy_repo(self.tmp / "repo")
        script = repo / "scripts" / SCRIPT.name
        proc, writes = _run_audited("--check", "--json", script=script, cwd=self.tmp)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["held_count"], 5)
        self.assertEqual(writes, [])
        # Positive control: the same hook must see the writes made by a real rebuild.
        proc, writes = _run_audited(
            "--receipts-dir", self.tmp / "out", "--lock-path", self.tmp / "out.lock", "--json",
            script=script, cwd=self.tmp,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(writes)

    def test_in_memory_lock_matches_the_corpus_airlock_byte_for_byte(self):
        invariants, receipts, _, lock_bytes = BUILDER._build_fresh(REPO_ROOT, None)
        staged = self.tmp / "staged"
        staged.mkdir()
        for name, data in receipts.items():
            (staged / name).write_bytes(data)
        _, eligible, quarantined = _ingest_receipts_safely(staged)
        self.assertEqual(quarantined, [])
        self.assertEqual([source.rel_path for source in eligible], list(RECEIPT_NAMES))
        for source in eligible:
            parsed = BUILDER._parse_receipt_in_memory(source.rel_path, receipts[source.rel_path])
            for field in ("source_id", "rel_path", "sha256", "status", "clean_text", "quotes"):
                self.assertEqual(getattr(parsed, field), getattr(source, field), (source.rel_path, field))
        airlock_doc = BUILDER._build_lock_document(REPO_ROOT, eligible, invariants)
        self.assertEqual(BUILDER._serialize_lock(airlock_doc), lock_bytes)
        self.assertEqual(LOCK.read_bytes(), lock_bytes)

    def test_check_fails_closed_when_a_voice_literal_is_rebound_or_mutated(self):
        repo = _copy_repo(self.tmp / "repo")
        args = ("--check", "--json", "--repo-root", repo)
        clean = _run_builder(*args, cwd=self.tmp)
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
        cases = (
            ("contracts.py", 'VOICES += ("fourth",)'),
            ("dissent.py", 'DISSENT_VOICES += ("fourth",)'),
            ("contracts.py", 'if True:\n    VOICES = ("a",)'),
            ("contracts.py", "del VOICES"),
            ("contracts.py", "for VOICES in ():\n    pass"),
            ("contracts.py", "(VOICES := ())"),
            ("contracts.py", "import os as VOICES"),
            ("contracts.py", "def VOICES():\n    pass"),
            ("contracts.py", 'globals()["VOICES"] = ()'),
            ("dissent.py", 'DISSENT_VOICES.append("fourth")'),
            ("dissent.py", 'DISSENT_VOICES[0] = "fourth"'),
            ("learning.py", 'PULITZER_DEFECT_CLASSES.update({"fourth"})'),
        )
        for module, addition in cases:
            with self.subTest(module=module, addition=addition):
                target = repo / "frontier" / module
                original = target.read_bytes()
                target.write_bytes(original + f"\n{addition}\n".encode("utf-8"))
                try:
                    proc = _run_builder(*args, cwd=self.tmp)
                finally:
                    target.write_bytes(original)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn("may rebind or mutate", proc.stdout)

    def _assert_check_rejects_edits(self, cases: tuple) -> None:
        """Each case replaces ``old`` with ``new`` in one copied module (``old=None`` appends instead)."""
        repo = _copy_repo(self.tmp / "repo")
        args = ("--check", "--json", "--repo-root", repo)
        clean = _run_builder(*args, cwd=self.tmp)
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
        for module, old, new, needle in cases:
            with self.subTest(module=module, new=new):
                target = repo / "frontier" / module
                original = target.read_text(encoding="utf-8")
                if old is None:
                    edited = f"{original}\n{new}\n"
                else:
                    self.assertEqual(original.count(old), 1, old)
                    edited = original.replace(old, new)
                target.write_text(edited, encoding="utf-8")
                try:
                    proc = _run_builder(*args, cwd=self.tmp)
                finally:
                    target.write_text(original, encoding="utf-8")
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn(needle, proc.stdout)

    def test_check_fails_closed_on_mutable_containers_even_when_mutated_through_an_alias(self):
        voices = 'VOICES = ("polemicist", "explainer", "critic")\n'
        defects = "PULITZER_DEFECT_CLASSES: frozenset[str] = frozenset(\n"
        self._assert_check_rejects_edits((
            (
                "contracts.py", voices,
                'VOICES = ["polemicist", "explainer", "critic"]\nalias = VOICES\nalias.append("fourth")\n',
                "immutable tuple literal",
            ),
            (
                "dissent.py", f"DISSENT_{voices}",
                'DISSENT_VOICES = ["polemicist", "explainer", "critic"]\n',
                "immutable tuple literal",
            ),
            (
                "learning.py", defects, "PULITZER_DEFECT_CLASSES: frozenset[str] = set(\n",
                "immutable frozenset",
            ),
            ("learning.py", None, "frozenset = set", "may redefine frozenset"),
        ))

    def test_check_fails_closed_when_the_default_opposing_voice_mapping_changes_or_escapes(self):
        entry = '    "critic": "polemicist",\n'
        reader = '    return _DEFAULT_OPPOSING_VOICE.get(key, "polemicist")\n'
        escapes = (
            "alias = _DEFAULT_OPPOSING_VOICE",
            'alias = _DEFAULT_OPPOSING_VOICE\nalias["critic"] = "critic"',
            '_DEFAULT_OPPOSING_VOICE["critic"] = "critic"',
            'del _DEFAULT_OPPOSING_VOICE["critic"]',
            '_DEFAULT_OPPOSING_VOICE.update(critic="critic")',
            'dict.update(_DEFAULT_OPPOSING_VOICE, critic="critic")',
            "def leak():\n    return _DEFAULT_OPPOSING_VOICE",
            "reader = _DEFAULT_OPPOSING_VOICE.get",
        )
        self._assert_check_rejects_edits((
            ("dissent.py", entry, '    "critic": "critic",\n', "to a different declared voice"),
            ("dissent.py", entry, '    "critic": "fourth",\n', "to a different declared voice"),
            ("dissent.py", entry, "", "to a different declared voice"),
            ("dissent.py", entry, '    "critic": "explainer",\n', "distinct default opposing voice"),
            ("dissent.py", reader, "    return key\n", "must return _DEFAULT_OPPOSING_VOICE.get"),
            *(("dissent.py", None, addition, "may rebind or mutate") for addition in escapes),
        ))

    def test_check_fails_closed_when_the_default_voice_lookup_stops_using_the_majority_voice(self):
        key_line = '    key = (majority_voice or "frontier").strip().casefold()\n'
        reader = '    return _DEFAULT_OPPOSING_VOICE.get(key, "polemicist")\n'
        bad_key = "with a key derived only from majority_voice"
        self._assert_check_rejects_edits((
            ("dissent.py", reader, '    return _DEFAULT_OPPOSING_VOICE.get("polemicist", "polemicist")\n', bad_key),
            ("dissent.py", key_line, '    key = "critic"\n', bad_key),
            (
                "dissent.py", reader, '    return _DEFAULT_OPPOSING_VOICE.get(key, "unknown")\n',
                "fallback must be a declared voice",
            ),
        ))

    def test_check_fails_closed_when_a_type_parameter_shadows_the_default_voice_mapping(self):
        header = "def default_opposing_voice(majority_voice: str) -> str:\n"
        shadowed = "def default_opposing_voice[_DEFAULT_OPPOSING_VOICE](majority_voice: str) -> str:\n"
        self._assert_check_rejects_edits((("dissent.py", header, shadowed, "no default or type parameter"),))

    def test_default_voice_reader_accepts_only_pure_normalizations_of_its_parameter(self):
        module = self.tmp / "dissent.py"
        voices = ["polemicist", "explainer", "critic"]

        def verify(body: str, signature: str = "voice: str") -> None:
            module.write_text(
                f"def default_opposing_voice({signature}) -> str:\n{textwrap.indent(body, '    ')}\n", "utf-8"
            )
            BUILDER._verify_default_voice_reader(module, voices)

        for body in (
            "return _DEFAULT_OPPOSING_VOICE.get(voice)",
            'return _DEFAULT_OPPOSING_VOICE.get((voice or "frontier").strip().lower(), "critic")',
            '"""Docstring."""\nkey: str = voice.casefold()\nreturn _DEFAULT_OPPOSING_VOICE.get(key, "critic")',
        ):
            with self.subTest(accepted=body):
                verify(body)

        lookup = "\nreturn _DEFAULT_OPPOSING_VOICE.get(key)"
        for body in (
            'return _DEFAULT_OPPOSING_VOICE.get("critic")',
            "return _DEFAULT_OPPOSING_VOICE.get(other)",
            'return _DEFAULT_OPPOSING_VOICE.get(voice or "critic")',
            'return _DEFAULT_OPPOSING_VOICE.get(voice and "frontier")',
            'return _DEFAULT_OPPOSING_VOICE.get("frontier" or voice)',
            'return _DEFAULT_OPPOSING_VOICE.get(voice.strip("polemicist"))',
            'return _DEFAULT_OPPOSING_VOICE.get(voice.replace("critic", "polemicist"))',
            "return _DEFAULT_OPPOSING_VOICE.get(str(voice))",
            'return _DEFAULT_OPPOSING_VOICE.get(voice, default="critic")',
            'voice = "critic"\nreturn _DEFAULT_OPPOSING_VOICE.get(voice)',
            f"key = other = voice{lookup}",
            f'key = voice\nkey = "critic"{lookup}',
            f"key: (yield) = voice{lookup}",
            'key = voice\nreturn _DEFAULT_OPPOSING_VOICE.get("critic")',
        ):
            with self.subTest(rejected=body), self.assertRaisesRegex(ValueError, "must return _DEFAULT_OPPOSING"):
                verify(body)

        for fallback in ("voice", '"unknown"', "None"):
            with self.subTest(fallback=fallback), self.assertRaisesRegex(ValueError, "fallback must be a declared"):
                verify(f"return _DEFAULT_OPPOSING_VOICE.get(voice, {fallback})")

        for signature in ("voice, other", "voice, /", "*, voice", "*voice", "voice, **extra", 'voice="critic"'):
            with self.subTest(signature=signature), self.assertRaisesRegex(ValueError, "exactly one plain parameter"):
                verify("return _DEFAULT_OPPOSING_VOICE.get(voice)", signature)

    def test_symlinked_outputs_fail_closed_in_check_and_write_modes(self):
        receipts, lock = self.tmp / "real" / "receipts", self.tmp / "real" / "self.lock"
        BUILDER.write_all(REPO_ROOT, receipts, lock)

        linked_dir = self.tmp / "linked_receipts"
        linked_dir.symlink_to(receipts, target_is_directory=True)
        linked_parent = self.tmp / "linked_parent"
        linked_parent.symlink_to(self.tmp / "real", target_is_directory=True)
        linked_lock = self.tmp / "linked.lock"
        linked_lock.symlink_to(lock)
        file_dir = self.tmp / "file_link_receipts"
        shutil.copytree(receipts, file_dir)
        (file_dir / RECEIPT_NAMES[0]).unlink()
        (file_dir / RECEIPT_NAMES[0]).symlink_to(receipts / RECEIPT_NAMES[0])

        cases = (
            ("receipts dir", linked_dir, lock),
            ("receipts parent", linked_parent / "receipts", lock),
            ("receipt file", file_dir, lock),
            ("lockfile", receipts, linked_lock),
        )
        before = _outputs(receipts, lock)
        for label, receipts_arg, lock_arg in cases:
            for mode in (("--check",), ()):
                with self.subTest(case=label, mode=mode or ("write",)):
                    proc = _run_builder(
                        *mode, "--receipts-dir", receipts_arg, "--lock-path", lock_arg, "--json", cwd=self.tmp
                    )
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(_outputs(receipts, lock), before)
        self.assertTrue(linked_lock.is_symlink())

    def test_parent_traversal_in_outputs_is_rejected(self):
        proc = _run_builder(
            "--receipts-dir", f"{self.tmp}/a/../receipts", "--lock-path", self.tmp / "x.lock", "--json", cwd=self.tmp
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertFalse((self.tmp / "receipts").exists())

    def test_adding_a_test_file_changes_no_receipt_or_lock_byte(self):
        repo = _copy_repo(self.tmp / "repo")
        script = repo / "scripts" / SCRIPT.name
        receipts, lock = repo / "examples" / "self" / "receipts", repo / "README.claims.lock"
        first = _run_builder("--json", script=script, cwd=self.tmp)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        before = _outputs(receipts, lock)
        (repo / "tests" / "test_m17_dummy.py").write_text("def test_dummy():\n    pass\n", encoding="utf-8")
        second = _run_builder("--json", script=script, cwd=self.tmp)
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertEqual(_outputs(receipts, lock), before)


class GauntletRefreshTests(_TempDirCase):
    @classmethod
    def setUpClass(cls):
        started = time.monotonic()
        cls.report = run_gauntlet()
        cls.elapsed = time.monotonic() - started

    def test_gauntlet_is_fast_free_and_keeps_exactly_seven_steps(self):
        self.assertTrue(self.report["ok"], json.dumps(self.report, default=str))
        self.assertLess(self.elapsed, 15.0)
        self.assertEqual(self.report["total_cost_usd"], 0.0)
        self.assertEqual(set(self.report["steps"]), GAUNTLET_STEPS)
        self.assertEqual(
            set(self.report["truth_pillars"]), {"self_indict_submission", "adversarial_truth_gates"}
        )

    def test_killed_receipt_step_reports_on_disk_evidence(self):
        step = self.report["steps"]["killed_receipt_verified"]
        self.assertTrue(step["ok"], step)
        self.assertTrue(step["verified_on_disk"])
        self.assertRegex(step["receipt_sha256"], r"\A[0-9a-f]{64}\Z")
        self.assertRegex(step["audit_head_hash"], r"\A[0-9a-f]{64}\Z")
        self.assertGreater(step["audit_entries"], 0)

    def test_self_indict_pillar_catches_the_dependency_drift(self):
        pillar = self.report["truth_pillars"]["self_indict_submission"]
        self.assertTrue(pillar["ok"], pillar)
        self.assertTrue(pillar["committed_fresh"])
        self.assertEqual(pillar["clean_held"], 5)
        self.assertEqual(pillar["clean_stale"], 0)
        self.assertEqual(pillar["mutated_stale"], 1)
        self.assertEqual(pillar["mutated_statuses"], ["MAGNITUDE_DRIFT"])
        self.assertTrue(pillar["correction_box_verified"])
        self.assertRegex(pillar["lock_seal_sha256"], r"\A[0-9a-f]{64}\Z")

    def test_self_indict_pillar_fails_when_the_real_tree_gains_a_dependency(self):
        repo = _copy_repo(self.tmp / "repo")
        _mutated_pyproject(repo / "pyproject.toml")
        work = self.tmp / "work"
        work.mkdir()
        pillar = _run_self_indict_pillar(repo, work)
        self.assertFalse(pillar["ok"], pillar)
        self.assertFalse(pillar["committed_fresh"])

    def test_adversarial_truth_gates_pass(self):
        pillar = _run_truth_gates_pillar(self.tmp)
        self.assertTrue(pillar["ok"], pillar)
        self.assertTrue(pillar["silent_walkback_caught"])
        self.assertGreaterEqual(pillar["walkback_count"], 1)
        self.assertEqual(pillar["falsifier_held_verdict"], "NO_NEW_EDITION_HELD")
        self.assertEqual(pillar["falsifier_met_verdict"], "FALSIFIER_MET")
        self.assertEqual(pillar["cost_usd"], 0.0)

    def test_self_indict_pillar_writes_nothing_into_a_checkout_even_when_tmpdir_points_there(self):
        repo = _copy_repo(self.tmp / "repo")
        work = self.tmp / "work"
        work.mkdir()
        env = dict(os.environ, TMPDIR=str(repo), TEMP=str(repo), TMP=str(repo))
        proc = subprocess.run(
            [sys.executable, "-I", "-c", _PILLAR_RUNNER, str(REPO_ROOT), str(repo), str(work)],
            cwd=str(self.tmp), env=env, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["pillar"]["ok"], report["pillar"])
        self.assertEqual(report["changed"], [])
        self.assertEqual(list(repo.rglob("__pycache__")), [])

    def test_self_indict_pillar_refuses_a_work_directory_inside_a_checkout(self):
        repo = _copy_repo(self.tmp / "repo")
        before = _snapshot(repo)
        pillar = _run_self_indict_pillar(repo, repo / "work")
        self.assertFalse(pillar["ok"], pillar)
        self.assertIn("must lie outside", " ".join(pillar["errors"]))
        self.assertEqual(_snapshot(repo), before)

    def test_correction_box_gate_rejects_active_content_and_misplaced_figures(self):
        sound = (
            "<html><del>ships with 0 third-party runtime pip dependencies</del>"
            "<ins>declares 1 third-party runtime pip dependency.</ins>"
            "<p>MAGNITUDE_DRIFT Correction Seal SHA-256</p></html>"
        )
        self.assertTrue(_correction_box_is_sound(sound))
        for unsound in (
            sound + "<SCRIPT></SCRIPT>",
            sound + '<a href="JavaScript:alert(1)">x</a>',
            sound + '<p onclick="alert(1)">x</p>',
            sound + "<img/onerror = alert(1)>",
            sound.replace("<del>ships with 0", "ships with 0<del>"),
            sound.replace("<ins>declares 1", "declares 1<ins>"),
            sound.replace("Correction Seal SHA-256", ""),
            # A 10 -> 11 correction must never pass as 0 -> 1, on either side or both.
            sound.replace("with 0 third", "with 10 third"),
            sound.replace("declares 1 third", "declares 11 third"),
            sound.replace("with 0 third", "with 10 third").replace("declares 1 third", "declares 11 third"),
        ):
            with self.subTest(unsound=unsound):
                self.assertFalse(_correction_box_is_sound(unsound))

    def _killed_run(self):
        cfg = FrontierConfig(
            workspace_root=self.tmp, backend="mock", state_dir=self.tmp / "state",
            output_dir=self.tmp / "out", traces_dir=self.tmp / "traces", site_dir=self.tmp / "site",
        )
        killswitch = KillSwitch(self.tmp / "state", self.tmp)
        killswitch.trip("M17 kill receipt proof", trigger="cli")
        killed = FrontierPipeline(cfg, killswitch=killswitch).run(
            REPO_ROOT / "examples" / "corpus", run_id="gauntlet-kill"
        )
        return killed, cfg.traces_dir / "gauntlet-kill.jsonl"

    @staticmethod
    def _reseal(receipt: Path, **changes) -> None:
        """Rewrite receipt fields and recompute its self-digest, as a consistent forgery would."""
        data = json.loads(receipt.read_bytes())
        del data["receipt_sha256"]
        data.update(changes)
        data["receipt_sha256"] = hashlib.sha256(canonical_json(data)).hexdigest()
        receipt.write_bytes(canonical_json(data) + b"\n")

    def _assert_rejected(self, killed, trace: Path, needle: str) -> None:
        report = verify_killed_receipt_on_disk(
            killed.killed_receipt_path, killed.output_dir, trace, run_id="gauntlet-kill"
        )
        self.assertFalse(report["ok"], report)
        self.assertFalse(report["verified_on_disk"], report)
        self.assertIn(needle, " ".join(report["errors"]))

    def test_killed_receipt_bound_to_a_non_kill_terminal_event_is_rejected(self):
        killed, trace = self._killed_run()
        # The failed-append case: the trace holds only a startup event and the receipt binds it.
        trace.unlink()
        trace.with_name(trace.name + ".head").unlink()
        row = AuditTrail(trace, "gauntlet-kill").append("inquiry", "run_started", "frontier", {})
        self._reseal(killed.killed_receipt_path, audit_head_hash=row["entry_hash"])
        verify_packet(killed.output_dir, audit_path=trace)  # Hash binding alone accepts this.
        self._assert_rejected(killed, trace, "does not end with")

    def test_killed_run_with_a_competing_packet_receipt_is_rejected(self):
        killed, trace = self._killed_run()
        competing = killed.output_dir / "receipt.json"
        competing.write_text("{}", encoding="utf-8")
        self._assert_rejected(killed, trace, "competing receipt.json")
        competing.unlink()
        competing.symlink_to(self.tmp / "does-not-exist")
        self._assert_rejected(killed, trace, "competing receipt.json")

    def test_killed_receipt_that_disagrees_with_the_kill_event_is_rejected(self):
        killed, trace = self._killed_run()
        receipt = killed.killed_receipt_path
        original = receipt.read_bytes()
        for field, value in (
            ("reason", "a different reason"),
            ("trigger", "http"),
            ("halted_stage", "delivery"),
            ("halted_action", "a different action"),
        ):
            with self.subTest(field=field):
                self._reseal(receipt, **{field: value})
                verify_packet(killed.output_dir, audit_path=trace)  # Hash binding alone accepts this.
                self._assert_rejected(killed, trace, f"does not match KILLED_RECEIPT.json: {field}")
                receipt.write_bytes(original)

    @classmethod
    def _forge_receipt_and_kill_event(cls, receipt: Path, trace: Path, mutate) -> None:
        """Apply ``mutate`` to the terminal event payload and the receipt, then re-seal every digest."""
        lines = trace.read_bytes().splitlines(keepends=True)
        row = json.loads(lines[-1])
        mutate(row["data"])
        del row["entry_hash"]
        row["entry_hash"] = hashlib.sha256(canonical_json(row)).hexdigest()
        trace.write_bytes(b"".join(lines[:-1]) + canonical_json(row) + b"\n")
        trace.with_name(trace.name + ".head").write_bytes(
            canonical_json({"entries": len(lines), "head_hash": row["entry_hash"]})
        )
        data = json.loads(receipt.read_bytes())
        del data["receipt_sha256"]
        mutate(data)
        data["audit_head_hash"] = row["entry_hash"]
        data["receipt_sha256"] = hashlib.sha256(canonical_json(data)).hexdigest()
        receipt.write_bytes(canonical_json(data) + b"\n")

    def test_killed_receipt_and_kill_event_that_both_lack_a_required_field_are_rejected(self):
        killed, trace = self._killed_run()
        receipt = killed.killed_receipt_path
        originals = {path: path.read_bytes() for path in (receipt, trace, trace.with_name(trace.name + ".head"))}

        def restore():
            for path, data in originals.items():
                path.write_bytes(data)

        def verify():
            return verify_killed_receipt_on_disk(receipt, killed.output_dir, trace, run_id="gauntlet-kill")

        # Positive control: re-sealing without any change still verifies.
        self._forge_receipt_and_kill_event(receipt, trace, lambda data: None)
        self.assertTrue(verify()["ok"], verify())
        restore()

        cases = [
            (f"omitted {field}", field, lambda data, field=field: data.pop(field))
            for field in ("reason", "trigger", "halted_stage", "halted_action", "quarantined_files")
        ]
        cases += [
            ("blank reason", "reason", lambda data: data.update(reason="  ")),
            ("non-string trigger", "trigger", lambda data: data.update(trigger=1)),
            ("non-list files", "quarantined_files", lambda data: data.update(quarantined_files="")),
            ("non-string file", "quarantined_files", lambda data: data.update(quarantined_files=[1])),
        ]
        for label, field, mutate in cases:
            with self.subTest(case=label):
                self._forge_receipt_and_kill_event(receipt, trace, mutate)
                if field != "quarantined_files":
                    verify_packet(killed.output_dir, audit_path=trace)  # Hash binding alone accepts this.
                self._assert_rejected(killed, trace, f"does not match KILLED_RECEIPT.json: {field}")
                restore()

    def test_killed_receipt_verifier_fails_on_tamper_symlink_truncation_and_absence(self):
        killed, trace = self._killed_run()
        receipt = killed.killed_receipt_path

        def verify(path=receipt, run_id="gauntlet-kill"):
            return verify_killed_receipt_on_disk(path, killed.output_dir, trace, run_id=run_id)

        self.assertTrue(verify()["ok"], verify())
        self.assertFalse(verify(None)["ok"])
        self.assertFalse(verify(run_id="some-other-run")["ok"])

        original = receipt.read_bytes()
        tampered = json.loads(original)
        tampered["reason"] = "rewritten after sealing"
        receipt.write_text(json.dumps(tampered), encoding="utf-8")
        self.assertFalse(verify()["ok"])
        self.assertFalse(verify()["verified_on_disk"])

        receipt.unlink()
        self.assertFalse(verify()["ok"])
        outside = self.tmp / "copy.json"
        outside.write_bytes(original)
        receipt.symlink_to(outside)
        self.assertFalse(verify()["ok"])
        receipt.unlink()
        receipt.write_bytes(original)
        self.assertTrue(verify()["ok"], verify())

        lines = trace.read_bytes().splitlines(keepends=True)
        trace.write_bytes(b"".join(lines[:-1]))
        self.assertFalse(verify()["ok"])


class TempDirPinConcurrencyTests(_TempDirCase):
    def test_first_caller_leaving_never_exposes_the_second_to_a_checkout_tempdir(self):
        first_checkout, second_checkout = self.tmp / "first", self.tmp / "second"
        first_checkout.mkdir()
        second_checkout.mkdir()
        step = threading.Barrier(2, timeout=10)
        seen: dict[str, str] = {}
        failures: list[BaseException] = []

        def first():
            with _pinned_external_tempdir(first_checkout):
                step.wait()  # The first caller is pinned.
                step.wait()  # Both callers are pinned.
            step.wait()  # The first caller has left.

        def second():
            step.wait()
            with _pinned_external_tempdir(second_checkout):
                step.wait()
                step.wait()
                seen["tempdir"] = tempfile.tempdir
                seen["gettempdir"] = tempfile.gettempdir()
                with tempfile.TemporaryDirectory() as made:
                    seen["created"] = made

        def guarded(target):
            try:
                target()
            except BaseException as exc:  # Surfaced on the main thread below.
                failures.append(exc)
                step.abort()

        # TMPDIR and the previously cached default both sit inside the second caller's checkout. The first
        # caller may legitimately use it while alone; restoring it while the second is active is the race.
        env = {name: str(second_checkout) for name in ("TMPDIR", "TEMP", "TMP")}
        with patch.dict(os.environ, env), patch.object(tempfile, "tempdir", str(second_checkout)):
            threads = [threading.Thread(target=guarded, args=(item,), daemon=True) for item in (first, second)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=20)
            restored = tempfile.tempdir

        self.assertEqual(failures, [])
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(set(seen), {"tempdir", "gettempdir", "created"})
        for label, value in seen.items():
            for checkout in (second_checkout, REPO_ROOT):
                self.assertFalse(Path(value).resolve().is_relative_to(checkout), f"{label}: {value}")
        self.assertEqual(restored, str(second_checkout), "the saved value returns only after the last pin")


class PackagingContractTests(unittest.TestCase):
    def test_agentware_manifest_keeps_old_keys_and_adds_truth_firewall_commands(self):
        manifest = tomllib.loads((REPO_ROOT / ".agentware.toml").read_text(encoding="utf-8"))
        for key in ("name", "package", "repository", "track", "license", "pitch"):
            self.assertIn(key, manifest["agent"])
        for key in ("python", "dependencies", "offline_judge_command", "demo_command", "test_command"):
            self.assertIn(key, manifest["runtime"])
        for key in ("guardrails", "kill_switch", "hash_chained_audit", "safety_doc", "agent_doc"):
            self.assertIn(key, manifest["safety"])
        self.assertIn("Revise. Spike. Halt.", manifest["agent"]["pitch"])
        runtime = manifest["runtime"]
        for key in (
            "redline_command", "spike_command", "diff_command", "check_falsifiers_command",
            "self_indict_check_command", "self_indict_recheck_command",
        ):
            self.assertTrue(runtime[key].startswith("python3 "), key)
        for rel in (runtime["showcase_portal"], runtime["self_claims_lock"], *runtime["flagship_exhibits"]):
            self.assertTrue((REPO_ROOT / rel).exists(), rel)

    def test_documented_watchdog_commands_never_target_the_archived_memory_seed(self):
        for name in (".agentware.toml", "AGENT.md", "README.md"):
            with self.subTest(doc=name):
                text = (REPO_ROOT / name).read_text(encoding="utf-8")
                self.assertNotIn("--memory-dir examples/", text)
                # A fixed destination would be reused, stale state and all, when the example is repeated.
                self.assertNotIn("/tmp/eb-memory-seed", text)
                self.assertIn('MEM_COPY="$(mktemp -d)"', text)
                self.assertIn('cp -r examples/showcase/06-bls-dissent-correction/memory_seed/. "$MEM_COPY/"', text)
                placeholder = "<memory_copy_dir>" if name == ".agentware.toml" else '"$MEM_COPY"'
                self.assertIn(f"--memory-dir {placeholder}", text)

    def test_agent_doc_foregrounds_the_firewall_and_flagships(self):
        text = (REPO_ROOT / "AGENT.md").read_text(encoding="utf-8")
        for needle in (
            "Revise. Spike. Halt.", "frontier spike", "frontier redline --recheck", "frontier diff",
            "frontier check-falsifiers", "README.claims.lock", "scripts/build_self_receipts.py --check",
            "`#6b`", "07-usda-docket-reversal", "08-dec4-live-bls-bet", "examples/showcase/index.html",
            "AGPL-3.0-only", "SAFETY.md", "LICENSE", "TRADEMARKS.md",
        ):
            self.assertIn(needle, text)

    def test_readme_discloses_new_exhibits_caveats_and_confined_gather_path(self):
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("--out-dir output/eb-fedreg", text)
        self.assertNotIn("--out-dir /tmp/eb-fedreg", text)
        self.assertNotIn("not in this tree", text)
        for needle in (
            "README.claims.lock", "07-usda-docket-reversal", "08-dec4-live-bls-bet",
            "verify_m16_s1.py --offline --json", "verify_m16_s2.py --offline --json",
            "`30` locked claims", "`49`", "HOLD_FOR_REVISION",
        ):
            self.assertIn(needle, text)


class RunDemoPersistenceTests(_TempDirCase):
    UNSAFE_NOTICE = "[demo] Requested broadsheet directory is not safe to use; using a fresh directory."

    def _persist(self, requested: str | None = None, *, tmpdir: Path | None = None) -> tuple[Path, str]:
        """Run only the ``persist_site`` shell functions against a tiny fake site."""
        script = (REPO_ROOT / "scripts" / "run_demo.sh").read_text(encoding="utf-8")
        functions = re.search(r"^# BEGIN persist_site$(.*?)^# END persist_site$", script, re.M | re.S).group(1)
        site = self.tmp / "site"
        site.mkdir(exist_ok=True)
        site.chmod(0o700)  # The source chain must be trusted whatever umask the test runner has.
        (site / "index.html").write_text("fresh broadsheet\n", encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if k != "DEMO_SITE_OUT"}
        env.update(TMPDIR=str(tmpdir or self.tmp), SITE_DIR=str(site))
        if requested is not None:
            env["DEMO_SITE_OUT"] = requested
        proc = subprocess.run(
            ["bash", "-c", f"set -euo pipefail\nBROADSHEET_DIR=''\n{functions}\npersist_site\n"
             "printf '%s' \"$BROADSHEET_DIR\""],
            cwd=str(self.tmp), env=env, capture_output=True, text=True, timeout=20, check=True,
        )
        chosen = Path(proc.stdout)
        self.assertEqual((chosen / "index.html").read_text(encoding="utf-8"), "fresh broadsheet\n")
        self.assertEqual(stat.S_IMODE(chosen.stat().st_mode), 0o700)
        return chosen, proc.stderr

    def _assert_fresh(self, chosen: Path) -> None:
        self.assertEqual(chosen.parent, self.tmp, chosen)
        self.assertTrue(chosen.name.startswith("eb-demo-site."), chosen)

    def test_persist_site_defaults_to_a_new_private_directory_every_time(self):
        first, _ = self._persist()
        (first / "keep.txt").write_text("from the earlier run", encoding="utf-8")
        second, _ = self._persist()
        self._assert_fresh(first)
        self._assert_fresh(second)
        self.assertNotEqual(first, second)
        self.assertTrue((first / "keep.txt").is_file())

    def test_persist_site_accepts_a_new_explicit_destination(self):
        target = self.tmp / "published"
        chosen, stderr = self._persist(f"{target}/")
        self.assertEqual(chosen, target)
        self.assertEqual(stderr, "")

    def test_persist_site_refuses_symlinks_and_existing_destinations(self):
        victim = self.tmp / "victim"
        (victim / "nested").mkdir(parents=True)
        (victim / "index.html").write_text("keep me", encoding="utf-8")
        link = self.tmp / "latest"
        link.symlink_to(victim, target_is_directory=True)
        dangling = self.tmp / "dangling"
        dangling.symlink_to(self.tmp / "nowhere")
        foreign = self.tmp / "documents"
        foreign.mkdir()
        (foreign / "notes.txt").write_text("important", encoding="utf-8")
        empty = self.tmp / "empty"
        empty.mkdir()
        cases = (
            ("symlinked leaf", str(link)),
            ("symlinked leaf with slash", f"{link}/"),
            ("symlinked parent", str(link / "new-site")),
            ("symlinked grandparent", str(link / "nested" / "new-site")),
            ("dangling symlink", str(dangling)),
            ("parent traversal", f"{foreign}/../new-site"),
            ("existing non-empty directory", str(foreign)),
            ("existing empty directory", str(empty)),
        )
        before = (_snapshot(victim), _snapshot(foreign))
        for label, requested in cases:
            with self.subTest(case=label):
                chosen, stderr = self._persist(requested)
                self._assert_fresh(chosen)
                self.assertIn(self.UNSAFE_NOTICE, stderr)
                self.assertEqual((_snapshot(victim), _snapshot(foreign)), before)
        self.assertEqual(list(empty.iterdir()), [])
        self.assertFalse((self.tmp / "new-site").exists())
        self.assertFalse((self.tmp / "nowhere").exists())

    def test_persist_site_never_strips_newlines_from_a_symlinked_ancestor(self):
        victim = self.tmp / "victim"
        (victim / "nested").mkdir(parents=True)
        (victim / "index.html").write_text("keep me", encoding="utf-8")
        # A check that strips the newline would inspect these harmless real directories instead of the links.
        decoys = [self.tmp / "real", self.tmp / "link_dir"]
        for decoy in decoys:
            decoy.mkdir()
            (self.tmp / f"{decoy.name}\n").symlink_to(victim, target_is_directory=True)
        before = [_snapshot(path) for path in (victim, *decoys)]
        for requested in (
            f"{self.tmp}/real\n/child",
            f"{self.tmp}/link_dir\n/child",
            f"{self.tmp}/real\n/nested/child",
            f"{self.tmp}/real/child\n",
        ):
            with self.subTest(requested=requested):
                chosen, stderr = self._persist(requested)
                self._assert_fresh(chosen)
                self.assertIn(self.UNSAFE_NOTICE, stderr)
                self.assertEqual([_snapshot(path) for path in (victim, *decoys)], before)

        chosen, _ = self._persist(tmpdir=self.tmp / "real\n")
        self.addCleanup(shutil.rmtree, chosen, ignore_errors=True)
        self.assertEqual(chosen.parent, Path("/tmp").resolve())
        self.assertEqual([_snapshot(path) for path in (victim, *decoys)], before)

    def test_persist_site_rejects_a_group_writable_parent_without_a_sticky_bit(self):
        shared = self.tmp / "shared"
        shared.mkdir()
        shared.chmod(0o775)
        # An unchanged mtime shows the child was never created, not merely created and removed again.
        untouched = shared.stat().st_mtime_ns

        chosen, stderr = self._persist(str(shared / "published"))
        self._assert_fresh(chosen)
        self.assertIn(self.UNSAFE_NOTICE, stderr)
        self.assertEqual(list(shared.iterdir()), [])
        self.assertEqual(shared.stat().st_mtime_ns, untouched)

        chosen, _ = self._persist(tmpdir=shared)
        self.addCleanup(shutil.rmtree, chosen, ignore_errors=True)
        self.assertEqual(chosen.parent, Path("/tmp").resolve())
        self.assertEqual(list(shared.iterdir()), [])
        self.assertEqual(shared.stat().st_mtime_ns, untouched)

        # Positive control: the same group-writable directory is usable once it is sticky and owned by this user.
        shared.chmod(0o1775)
        chosen, stderr = self._persist(str(shared / "published"))
        self.assertEqual(chosen, shared / "published")
        self.assertEqual(stderr, "")

    def test_persist_site_rejects_a_replaceable_grandparent_above_a_private_parent(self):
        grandparent = self.tmp / "grandparent"
        parent = grandparent / "parent"
        parent.mkdir(parents=True)
        parent.chmod(0o700)
        grandparent.chmod(0o775)
        dest = parent / "dest"
        untouched = parent.stat().st_mtime_ns

        chosen, stderr = self._persist(str(dest))
        self._assert_fresh(chosen)
        self.assertIn(self.UNSAFE_NOTICE, stderr)
        self.assertFalse(dest.exists())
        self.assertEqual(parent.stat().st_mtime_ns, untouched)

        chosen, _ = self._persist(tmpdir=parent)
        self.addCleanup(shutil.rmtree, chosen, ignore_errors=True)
        self.assertEqual(chosen.parent, Path("/tmp").resolve())
        self.assertEqual(list(parent.iterdir()), [])
        self.assertEqual(parent.stat().st_mtime_ns, untouched)

        # Positive control: only the grandparent's mode changes, and the same destination is accepted.
        grandparent.chmod(0o755)
        chosen, stderr = self._persist(str(dest))
        self.assertEqual(chosen, dest)
        self.assertEqual(stderr, "")

    def test_persist_site_copies_nested_files_privately(self):
        nested = self.tmp / "site" / "articles" / "deep"
        nested.mkdir(parents=True)
        (nested / "story.html").write_text("nested story\n", encoding="utf-8")
        chosen, _ = self._persist()
        copied = chosen / "articles" / "deep" / "story.html"
        self.assertEqual(copied.read_text(encoding="utf-8"), "nested story\n")
        self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o600)
        for directory in (chosen / "articles", chosen / "articles" / "deep"):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)

    def test_persist_site_falls_back_to_system_tmp_when_tmpdir_is_symlinked(self):
        real = self.tmp / "real-tmpdir"
        real.mkdir()
        linked = self.tmp / "linked-tmpdir"
        linked.symlink_to(real, target_is_directory=True)
        chosen, _ = self._persist(tmpdir=linked)
        self.addCleanup(shutil.rmtree, chosen, ignore_errors=True)
        self.assertEqual(chosen.parent, Path("/tmp").resolve())
        self.assertTrue(chosen.name.startswith("eb-demo-site."), chosen)
        self.assertEqual(list(real.iterdir()), [])

    def test_default_demo_run_leaves_a_live_broadsheet_at_the_printed_url(self):
        env = {k: v for k, v in os.environ.items() if k != "DEMO_SITE_OUT"}
        env.update(KEEP_DEMO="0", TMPDIR=str(self.tmp))
        proc = subprocess.run(
            ["bash", str(REPO_ROOT / "scripts" / "run_demo.sh")],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=180, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout[-1500:] + proc.stderr[-800:])
        printed = re.search(r"^Demo broadsheet:\s+file://(.+)$", proc.stdout, re.M).group(1)
        self.assertEqual(Path(printed).name, "index.html")
        self._assert_fresh(Path(printed).parent)
        self.assertEqual(stat.S_IMODE(Path(printed).parent.stat().st_mode), 0o700)
        self.assertTrue(Path(printed).is_file())
        self.assertIn(f"file://{REPO_ROOT}/examples/showcase/index.html", proc.stdout)
        self.assertEqual(list(self.tmp.glob("editorial-beast-demo.*")), [])

    def _select_base(self, tmpdir: Path | str) -> Path:
        """Run only the ``select_demo_tmp_base`` shell function."""
        script = (REPO_ROOT / "scripts" / "run_demo.sh").read_text(encoding="utf-8")
        function = re.search(
            r"^# BEGIN select_demo_tmp_base$(.*?)^# END select_demo_tmp_base$", script, re.M | re.S,
        ).group(1)
        proc = subprocess.run(
            ["bash", "-c", f"set -euo pipefail\n{function}\nselect_demo_tmp_base"],
            cwd=str(self.tmp), env=dict(os.environ, TMPDIR=str(tmpdir)),
            capture_output=True, text=True, timeout=20, check=True,
        )
        return Path(proc.stdout.removesuffix("\n"))

    def test_demo_tmp_base_keeps_a_trusted_tmpdir_and_passes_over_unsafe_ones(self):
        system_tmp = Path("/tmp").resolve()
        private = self.tmp / "private"
        private.mkdir()
        private.chmod(0o700)
        self.assertEqual(self._select_base(private), private)
        self.assertEqual(self._select_base(f"{private}/"), private)

        shared = self.tmp / "shared"
        below_shared = shared / "private-child"
        below_shared.mkdir(parents=True)
        below_shared.chmod(0o700)
        shared.chmod(0o775)
        linked = self.tmp / "linked"
        linked.symlink_to(private, target_is_directory=True)
        for label, unsafe in (
            ("empty", ""),
            ("missing", self.tmp / "missing"),
            ("group-writable without a sticky bit", shared),
            ("private child of a replaceable parent", below_shared),
            ("symlinked leaf", linked),
            ("parent traversal", f"{private}/../private"),
            ("line break", f"{private}\n"),
        ):
            with self.subTest(case=label):
                self.assertEqual(self._select_base(unsafe), system_tmp)

        # Positive control: the same group-writable directory is trusted once it is sticky.
        shared.chmod(0o1775)
        self.assertEqual(self._select_base(shared), shared)
        self.assertEqual(self._select_base(below_shared), below_shared)

    def test_demo_tmp_base_trust_walk_matches_persist_site(self):
        script = (REPO_ROOT / "scripts" / "run_demo.sh").read_text(encoding="utf-8")
        for name in ("_absolute_parts", "_printable_path", "_assert_trusted_dir", "_open_dir_nofollow"):
            with self.subTest(function=name):
                copies = re.findall(rf"^def {name}\(.*?(?=\n\n\n)", script, re.M | re.S)
                self.assertEqual(len(copies), 2)
                self.assertEqual(copies[0], copies[1])

    def test_demo_run_with_a_replaceable_tmpdir_publishes_to_a_safe_destination(self):
        shared = self.tmp / "shared"
        shared.mkdir()
        shared.chmod(0o775)
        published = self.tmp / "published"
        env = dict(os.environ, KEEP_DEMO="0", TMPDIR=str(shared), DEMO_SITE_OUT=str(published))
        # The workspace is removed on exit, so the shell trace is what shows where it was actually created.
        proc = subprocess.run(
            ["bash", "-x", str(REPO_ROOT / "scripts" / "run_demo.sh")],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=180, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout[-1500:] + proc.stderr[-1500:])
        workspaces = re.findall(r"^\++ DEMO_ROOT=(.+)$", proc.stderr, re.M)
        self.assertTrue(workspaces, proc.stderr[:1500])
        for workspace in map(Path, workspaces):
            self.assertEqual(workspace.parent, Path("/tmp").resolve(), workspace)
            self.assertTrue(workspace.name.startswith("editorial-beast-demo."), workspace)
            self.assertFalse(workspace.exists(), workspace)
        self.assertEqual(list(shared.glob("editorial-beast-demo.*")), [])
        self.assertNotIn(self.UNSAFE_NOTICE, proc.stderr.splitlines())
        self.assertTrue((published / "index.html").is_file())
        self.assertIn(f"Demo broadsheet:  file://{published}/index.html\n", proc.stdout)


if __name__ == "__main__":
    unittest.main()
