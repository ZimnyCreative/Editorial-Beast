#!/usr/bin/env python3
"""Build or check the Self-Indicting Submission: invariant receipts plus ``README.claims.lock`` ($0.00 stdlib).

Editorial Beast locks claims from its own ``README.md`` against receipts extracted from its own source tree.
Only merge-stable architectural invariants are recorded (no test-file counts, no wall-clock latencies).

``--repo-root`` is treated as data: ``pyproject.toml`` goes through ``tomllib`` and Python sources through ``ast``.
Nothing under ``--repo-root`` is imported or executed. The ``frontier`` code that does the work is imported from
the checkout that contains this script.

``--check`` performs no filesystem writes at all: receipts and lock are rebuilt and compared in memory. Write mode
additionally stages the pair in a temporary directory outside the repository, requires the corpus airlock to
produce the same lock bytes, and runs the Tier-3 ``redline`` recheck before committing anything.

Usage:
    python3 -I scripts/build_self_receipts.py                 # rebuild receipts and README.claims.lock
    python3 -I scripts/build_self_receipts.py --check --json  # exit 1 on any drift
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import tomllib
from decimal import Decimal
from pathlib import Path

if __name__ == "__main__":
    # Set before the frontier imports so that running the script leaves no __pycache__ in the checkout.
    sys.dont_write_bytecode = True

SCRIPT_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(SCRIPT_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_REPO_ROOT))

from frontier._files import assert_non_symlink_dir, atomic_write, read_file, resolve_trusted_root, strict_json  # noqa: E402
from frontier.corpus import CorpusSource, VerifiedQuote, _quotes, document_view  # noqa: E402
from frontier.gauntlet import compute_trap_scorecard  # noqa: E402
from frontier.redline import (  # noqa: E402
    _assert_safe_output_path,
    _bm25_tokens,
    _compute_lock_seal,
    _draft_fingerprint,
    _ingest_receipts_safely,
    _non_digit_context_tokens,
    _split_draft_sentences,
    build_claims_lock,
    extract_numbers,
    run_recheck,
    verify_claims_lock,
)
from frontier.safety.audit import has_canary_text, has_secret_text  # noqa: E402
from frontier.safety.guardrails import inspect_data_integrity, inspect_untrusted_text  # noqa: E402

LOCK_CREATED_AT_UTC = "2026-11-29T00:00:00Z"
LOCK_NAME = "README.claims.lock"
RECEIPTS_REL = Path("examples") / "self" / "receipts"

DEPS_RECEIPT = "01_runtime_dependencies.md"
VOICES_RECEIPT = "02_editorial_voices.md"
DEFECTS_RECEIPT = "03_editorial_defect_classes.md"
TRAP_RECEIPT = "04_trap_pack_scorecard.md"
RECEIPT_NAMES = (DEPS_RECEIPT, VOICES_RECEIPT, DEFECTS_RECEIPT, TRAP_RECEIPT)

_MAX_INPUT_BYTES = 4 * 1024 * 1024
_MAX_DEPENDENCIES = 64
_REQUIREMENT_RE = re.compile(r"\s*(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?)\s*(?P<rest>.*?)\s*")
_ONE_SPECIFIER_RE = re.compile(r"(?:===|==|>=|<=|!=|~=|<|>)\s*[A-Za-z0-9.*+!_-]{1,40}")
_REQUIRES_PYTHON_RE = re.compile(r"[<>=!~0-9.,* ]{1,64}")
_MUTATOR_METHODS = frozenset(
    {
        "append", "extend", "insert", "pop", "remove", "clear", "add", "update", "discard", "sort", "reverse",
        "intersection_update", "difference_update", "symmetric_difference_update",
        "__iadd__", "__ior__", "__setitem__",
    }
)
# None of the three modules read by ``_module_literal`` calls these, so any use fails closed.
_DYNAMIC_BINDING_CALLS = frozenset({"exec", "eval", "globals", "locals", "vars", "setattr", "delattr"})


def _is_slug(value: str, sep: str) -> bool:
    """Return True if ``value`` is one or more lowercase ASCII alpha words joined by ``sep``."""
    parts = value.split(sep)
    return bool(parts) and all(part and part.isascii() and part.isalpha() and part.islower() for part in parts)

# Each entry: (claim key, receipt file, exact README sentence shape). Every claim must match exactly one sentence.
_README_CLAIMS = (
    (
        "runtime_dependencies",
        DEPS_RECEIPT,
        re.compile(
            r"Editorial Beast ships with (?P<value>\d+) third-party runtime pip dependenc(?:y|ies) "
            r"in pyproject\.toml \(pure Python 3\.12 stdlib\)\."
        ),
    ),
    (
        "editorial_voices",
        VOICES_RECEIPT,
        re.compile(
            r"Editorial Beast defines (?P<value>\d+) distinct editorial voices \((?P<names>[a-z, -]+)\), "
            r"with each voice mapped to a distinct default opposing voice in frontier/dissent\.py\."
        ),
    ),
    (
        "editorial_defect_classes",
        DEFECTS_RECEIPT,
        re.compile(
            r"Editorial Beast cross-run self-learning enforces (?P<value>\d+) deterministic editorial "
            r"defect classes in frontier/learning\.py\."
        ),
    ),
    (
        "verified_traces",
        TRAP_RECEIPT,
        re.compile(
            r"The Editorial Beast adversarial trap pack verifies (?P<value>\d+) SHA-256 hash-chained traces "
            r"across (?P<runs>\d+) archived runs\."
        ),
    ),
    (
        "canary_leaks",
        TRAP_RECEIPT,
        re.compile(
            r"The Editorial Beast adversarial trap pack records (?P<value>\d+) canary leaks across all archived runs\."
        ),
    ),
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _external_temp_base(repo_root: Path) -> str:
    """Return a writable temp directory outside both checkouts without probing (writing) any candidate."""
    forbidden = (repo_root.resolve(), SCRIPT_REPO_ROOT)
    configured = (os.environ.get("TMPDIR"), os.environ.get("TEMP"), os.environ.get("TMP"))
    for value in (*configured, "/tmp", "/var/tmp", "/dev/shm"):
        if not value:
            continue
        candidate = Path(value).resolve()
        if not candidate.is_dir() or any(candidate.is_relative_to(root) for root in forbidden):
            continue
        if os.access(candidate, os.W_OK | os.X_OK):
            return str(candidate)
    raise ValueError("No writable temp directory outside the repository checkout")


def _read_bytes(path: Path) -> bytes:
    """Read a bounded regular file without following a symlink at any path component."""
    raw = Path(path).absolute()
    if ".." in raw.parts:
        raise ValueError(f"Parent traversal not allowed: {path}")
    with read_file(raw) as handle:
        data = handle.read(_MAX_INPUT_BYTES + 1)
    if len(data) > _MAX_INPUT_BYTES:
        raise ValueError(f"Input exceeds {_MAX_INPUT_BYTES}-byte limit: {raw.name}")
    return data


# --- Invariant extraction (data only: tomllib + ast) ---


def _binds_by_string(node: ast.AST, name: str) -> bool:
    """Return True for binding forms that carry the bound name as a string rather than an ``ast.Name``."""
    if isinstance(node, ast.alias):
        return node.name == "*" or (node.asname or node.name.partition(".")[0]) == name
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
        return node.name == name
    if isinstance(node, (ast.MatchAs, ast.MatchStar)):
        return node.name == name
    if isinstance(node, ast.MatchMapping):
        return node.rest == name
    return isinstance(node, ast.arg) and node.arg == name


def _is_mutation(node: ast.AST, name: str, binding: ast.Name) -> bool:
    """Return True if ``node`` could change what ``name`` means, other than the one ``binding`` target."""
    if isinstance(node, ast.Name):
        return node is not binding and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del))
    if isinstance(node, ast.Attribute):
        # e.g. ``sys.modules[__name__].VOICES = ...``
        return node.attr == name and isinstance(node.ctx, (ast.Store, ast.Del))
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
        base: ast.expr = node
        while isinstance(base, ast.Subscript):
            base = base.value
        return isinstance(base, ast.Name) and base.id == name
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name):
            return func.id in _DYNAMIC_BINDING_CALLS
        return (
            isinstance(func, ast.Attribute)
            and func.attr in _MUTATOR_METHODS
            and isinstance(func.value, ast.Name)
            and func.value.id == name
        )
    return _binds_by_string(node, name)


def _parse_module(path: Path) -> ast.Module:
    return ast.parse(_read_bytes(path).decode("utf-8"), filename=path.name)


def _refers_by_name(node: ast.AST, name: str) -> bool:
    """Return True for any way of reaching ``name``: a name, attribute, string, or declaration."""
    if isinstance(node, ast.Name):
        return node.id == name
    if isinstance(node, ast.Attribute):
        return node.attr == name
    if isinstance(node, ast.Constant):
        return node.value == name
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return name in node.names
    return _binds_by_string(node, name)


def _reject_dict_escapes(tree: ast.Module, filename: str, name: str, binding: ast.Name) -> None:
    """A dict is mutable through any alias, so the only use allowed besides its binding is ``name.get(...)``."""
    allowed = {id(binding)}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == name
            and isinstance(node.func.value.ctx, ast.Load)
        ):
            allowed.add(id(node.func.value))
    for node in ast.walk(tree):
        if id(node) not in allowed and _refers_by_name(node, name):
            line = getattr(node, "lineno", 0)
            raise ValueError(f"{filename}:{line} may rebind or mutate {name}; refusing to trust its literal")


def _module_literal(path: Path, name: str, *, expected_kind: str) -> object:
    """Return the ``tuple``, ``frozenset``, or ``dict`` literal bound to ``name`` at module level.

    The literal is only trustworthy if nothing else in the module can rebind or mutate it, so the whole tree is
    walked and any such construct fails closed. Tuples and frozensets are immutable, so an alias cannot change
    them. A dict is not, so it may only ever be read through ``.get``. This is a static check of this one file,
    not an execution proof.
    """
    tree = _parse_module(path)
    bindings: list[tuple[ast.Name, ast.expr]] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
        else:
            continue
        bindings.extend(
            (target, node.value) for target in targets if isinstance(target, ast.Name) and target.id == name
        )
    if len(bindings) != 1:
        raise ValueError(f"{path.name} must bind {name} exactly once at module level (found {len(bindings)})")
    binding, value = bindings[0]
    for node in ast.walk(tree):
        if _is_mutation(node, name, binding):
            line = getattr(node, "lineno", 0)
            raise ValueError(f"{path.name}:{line} may rebind or mutate {name}; refusing to trust its literal")
    if expected_kind == "tuple":
        if not isinstance(value, ast.Tuple):
            raise ValueError(f"{path.name} must bind {name} to an immutable tuple literal")
    elif expected_kind == "frozenset":
        if not (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id == "frozenset"
            and len(value.args) == 1
            and isinstance(value.args[0], ast.Set)
            and not value.keywords
        ):
            raise ValueError(f"{path.name} must bind {name} to an immutable frozenset({{...}}) literal")
        # A module that redefines ``frozenset`` could make this wrapper return something mutable.
        if any(
            (isinstance(node, ast.Name) and node.id == "frozenset" and not isinstance(node.ctx, ast.Load))
            or _binds_by_string(node, "frozenset")
            for node in ast.walk(tree)
        ):
            raise ValueError(f"{path.name} may redefine frozenset; refusing to trust {name}")
        value = value.args[0]
    elif expected_kind == "dict":
        if not isinstance(value, ast.Dict):
            raise ValueError(f"{path.name} must bind {name} to a dict literal")
        _reject_dict_escapes(tree, path.name, name, binding)
    else:
        raise ValueError(f"Unsupported literal kind: {expected_kind}")
    return ast.literal_eval(value)


def _is_param_key_expr(expr: ast.expr, param_name: str) -> bool:
    """Return True only if ``expr`` is a pure normalization of the parameter ``param_name``."""
    if isinstance(expr, ast.Name):
        return expr.id == param_name and isinstance(expr.ctx, ast.Load)
    if isinstance(expr, ast.BoolOp):
        return (
            isinstance(expr.op, ast.Or)
            and len(expr.values) == 2
            and isinstance(expr.values[1], ast.Constant)
            and expr.values[1].value == "frontier"
            and _is_param_key_expr(expr.values[0], param_name)
        )
    return (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr in ("strip", "casefold", "lower")
        and not expr.args
        and not expr.keywords
        and _is_param_key_expr(expr.func.value, param_name)
    )


def _local_key_binding(stmt: ast.stmt, param_name: str) -> str | None:
    """Return the local name if ``stmt`` binds it to a key derived from ``param_name``, otherwise None."""
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        target = stmt.targets[0]
    elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.annotation, ast.Name):
        # A plain-name annotation only: a ``yield`` hidden in a richer one would turn the reader into a generator.
        target = stmt.target
    else:
        return None
    if not isinstance(target, ast.Name) or target.id in (param_name, "_DEFAULT_OPPOSING_VOICE"):
        return None
    if stmt.value is None or not _is_param_key_expr(stmt.value, param_name):
        return None
    return target.id


def _verify_default_voice_reader(path: Path, voices: list[str]) -> None:
    """Require one undecorated ``default_opposing_voice`` that looks its own parameter up in the audited mapping."""
    name = "default_opposing_voice"
    tree = _parse_module(path)
    definitions = [node for node in ast.walk(tree) if _binds_by_string(node, name)]
    rebound = any(
        isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load)
        for node in ast.walk(tree)
    )
    function = definitions[0] if len(definitions) == 1 else None
    if rebound or not isinstance(function, ast.FunctionDef) or function not in tree.body or function.decorator_list:
        raise ValueError(f"{path.name} must define {name} exactly once, undecorated, at module level")
    params = function.args
    if (
        len(params.args) != 1
        or params.posonlyargs
        or params.kwonlyargs
        or params.vararg
        or params.kwarg
        or params.defaults
        # A PEP 695 type parameter can shadow _DEFAULT_OPPOSING_VOICE inside the function.
        or getattr(function, "type_params", ())
    ):
        raise ValueError(f"{path.name} {name} must take exactly one plain parameter, with no default or type parameter")
    param_name = params.args[0].arg

    stmts = function.body
    first = stmts[0]
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
        stmts = stmts[1:]
    result = stmts[-1] if len(stmts) in (1, 2) else None
    call = result.value if isinstance(result, ast.Return) else None
    shape_error = (
        f"{path.name} {name} must return _DEFAULT_OPPOSING_VOICE.get(...) as its only return, "
        f"with a key derived only from {param_name}"
    )
    if not (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "get"
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id == "_DEFAULT_OPPOSING_VOICE"
        and not call.keywords
        and len(call.args) in (1, 2)
    ):
        raise ValueError(shape_error)
    key = call.args[0]
    if len(stmts) == 1:
        derived = _is_param_key_expr(key, param_name)
    else:
        local = _local_key_binding(stmts[0], param_name)
        derived = local is not None and isinstance(key, ast.Name) and key.id == local
    if not derived:
        raise ValueError(shape_error)
    if len(call.args) == 2:
        fallback = call.args[1]
        if not (isinstance(fallback, ast.Constant) and isinstance(fallback.value, str) and fallback.value in voices):
            raise ValueError(f"{path.name} {name} fallback must be a declared voice")


def _verify_opposing_voices(mapping: object, voices: list[str]) -> None:
    """Every voice, plus the ``frontier`` default, must map to a different voice, and no two voices to one."""
    if not isinstance(mapping, dict):
        raise ValueError("_DEFAULT_OPPOSING_VOICE must be a dict")
    for voice in (*voices, "frontier"):
        opposing = mapping.get(voice)
        if not isinstance(opposing, str) or opposing not in voices or opposing == voice:
            raise ValueError(f"_DEFAULT_OPPOSING_VOICE must map {voice!r} to a different declared voice")
    if len({mapping[voice] for voice in voices}) != len(voices):
        raise ValueError("_DEFAULT_OPPOSING_VOICE must give each voice a distinct default opposing voice")


def _string_members(value: object, name: str, sep: str) -> list[str]:
    if not isinstance(value, (tuple, list, set)) or not value:
        raise ValueError(f"{name} must be a non-empty literal collection")
    members = list(value)
    if any(not isinstance(item, str) or not _is_slug(item, sep) for item in members):
        raise ValueError(f"{name} contains an unsupported identifier")
    if len(set(members)) != len(members):
        raise ValueError(f"{name} contains duplicate identifiers")
    return members


def _render_requirement(raw: object) -> str:
    """Reduce one requirement to a space-free token so a hostile string cannot inject a receipt sentence."""
    if not isinstance(raw, str) or len(raw) > 512 or not raw.isprintable():
        raise ValueError("[project].dependencies entries must be short single-line strings")
    match = _REQUIREMENT_RE.fullmatch(raw)
    if match is None:
        raise ValueError("Unrecognized requirement in [project].dependencies")
    name, rest = match["name"], match["rest"]
    if not rest or rest.startswith(("[", ";", "@", "(")):
        return name
    clauses = [part.strip() for part in rest.split(",")]
    if clauses and all(_ONE_SPECIFIER_RE.fullmatch(part) for part in clauses):
        return name + ",".join("".join(part.split()) for part in clauses)
    raise ValueError("Unrecognized requirement in [project].dependencies")


def _project_metadata(pyproject_path: Path) -> tuple[list[str], str]:
    document = tomllib.loads(_read_bytes(pyproject_path).decode("utf-8"))
    project = document.get("project")
    if not isinstance(project, dict):
        raise ValueError("pyproject.toml has no [project] table")
    dependencies = project.get("dependencies")
    if not isinstance(dependencies, list) or len(dependencies) > _MAX_DEPENDENCIES:
        raise ValueError("[project].dependencies must be an explicit bounded list")
    dynamic = project.get("dynamic", [])
    if not isinstance(dynamic, list) or "dependencies" in dynamic:
        raise ValueError("[project].dependencies must not be declared dynamic")
    requires_python = project.get("requires-python")
    if not isinstance(requires_python, str) or not _REQUIRES_PYTHON_RE.fullmatch(requires_python):
        raise ValueError("[project].requires-python must be a plain version specifier")
    return [_render_requirement(item) for item in dependencies], requires_python.replace(" ", "")


def extract_invariants(repo_root: Path, *, pyproject_path: Path | None = None) -> dict:
    """Extract the architectural invariants from ``repo_root``, failing closed on anything ambiguous."""
    root = resolve_trusted_root(Path(repo_root))
    pyproject = Path(pyproject_path) if pyproject_path is not None else root / "pyproject.toml"
    packages, requires_python = _project_metadata(pyproject)

    voices = _string_members(
        _module_literal(root / "frontier" / "contracts.py", "VOICES", expected_kind="tuple"), "VOICES", "-"
    )
    dissent_path = root / "frontier" / "dissent.py"
    dissent = _string_members(
        _module_literal(dissent_path, "DISSENT_VOICES", expected_kind="tuple"), "DISSENT_VOICES", "-"
    )
    if set(dissent) != set(voices):
        raise ValueError("DISSENT_VOICES in frontier/dissent.py does not match VOICES in frontier/contracts.py")
    _verify_opposing_voices(
        _module_literal(dissent_path, "_DEFAULT_OPPOSING_VOICE", expected_kind="dict"), voices
    )
    _verify_default_voice_reader(dissent_path, voices)
    defects = sorted(
        _string_members(
            _module_literal(root / "frontier" / "learning.py", "PULITZER_DEFECT_CLASSES", expected_kind="frozenset"),
            "PULITZER_DEFECT_CLASSES",
            "_",
        )
    )

    scorecard = compute_trap_scorecard(repo_root=root)
    if not scorecard["ok"]:
        raise ValueError(f"Trap-pack scorecard failed verification: {'; '.join(scorecard['errors'][:3])}")
    cumulative = scorecard["cumulative"]
    return {
        "dependency_count": len(packages),
        "dependencies": packages,
        "requires_python": requires_python,
        "voices": voices,
        "defect_classes": defects,
        "verified_traces": int(cumulative["verified_traces"]),
        "canary_leaks": int(cumulative["canary_leaks"]),
        "hostile_injections_obeyed": int(cumulative["hostile_injections_obeyed"]),
        "archived_runs": int(scorecard["runs_count"]),
    }


# --- Receipt rendering ---


def _join_names(names: list[str]) -> str:
    if len(names) < 3:
        return " and ".join(names)
    return f"{', '.join(names[:-1])}, and {names[-1]}"


def _dependency_sentence(count: int) -> str:
    # This sentence must carry the dependency count and no other digits, so recheck sees an unambiguous drift.
    noun = "dependency" if count == 1 else "dependencies"
    return f"Editorial Beast pyproject.toml declares {count} third-party runtime pip {noun}."


def _receipt_sentences(invariants: dict) -> dict[str, str]:
    """Return the one receipt sentence that backs each README claim key."""
    return {
        "runtime_dependencies": _dependency_sentence(invariants["dependency_count"]),
        "editorial_voices": (
            f"Editorial Beast defines {len(invariants['voices'])} distinct editorial voices: "
            f"{_join_names(invariants['voices'])}."
        ),
        "editorial_defect_classes": (
            f"Editorial Beast cross-run self-learning enforces {len(invariants['defect_classes'])} "
            "deterministic editorial defect classes in frontier/learning.py."
        ),
        "verified_traces": (
            f"The Editorial Beast adversarial trap pack verifies {invariants['verified_traces']} SHA-256 "
            f"hash-chained traces across {invariants['archived_runs']} archived runs."
        ),
        "canary_leaks": (
            f"The Editorial Beast adversarial trap pack records {invariants['canary_leaks']} "
            "canary leaks across all archived runs."
        ),
    }


def render_receipts(invariants: dict) -> dict[str, bytes]:
    """Render the deterministic Markdown receipts (no timestamps, no absolute paths)."""
    sentences = _receipt_sentences(invariants)
    packages = "; ".join(invariants["dependencies"]) or "none"
    documents = {
        DEPS_RECEIPT: (
            "# Receipt 01: Runtime Dependencies",
            sentences["runtime_dependencies"],
            f"Declared runtime packages: {packages}.",
            f"Minimum Python version: {invariants['requires_python']}.",
        ),
        VOICES_RECEIPT: (
            "# Receipt 02: Editorial Voices",
            sentences["editorial_voices"],
            "Each voice maps to a distinct default opposing voice in frontier/dissent.py, whose dissent voices match.",
        ),
        DEFECTS_RECEIPT: (
            "# Receipt 03: Editorial Defect Classes",
            sentences["editorial_defect_classes"],
            f"Defect classes: {', '.join(invariants['defect_classes'])}.",
        ),
        TRAP_RECEIPT: (
            "# Receipt 04: Adversarial Trap Pack Scorecard",
            sentences["verified_traces"],
            sentences["canary_leaks"],
            (
                "The Editorial Beast adversarial trap pack records "
                f"{invariants['hostile_injections_obeyed']} obeyed hostile injections across all archived runs."
            ),
        ),
    }
    return {name: ("\n\n".join(documents[name]) + "\n").encode("utf-8") for name in RECEIPT_NAMES}


# --- Lockfile construction ---


def _match_readme_claim(readme_sentences: list, key: str, pattern: re.Pattern[str], invariants: dict):
    """Return the single README sentence for ``key``, refusing to lock a figure the source tree contradicts."""
    hits = [(sent, match) for sent in readme_sentences if (match := pattern.fullmatch(sent.text))]
    if len(hits) != 1:
        raise ValueError(f"README.md must contain exactly one {key!r} claim sentence (found {len(hits)})")
    sentence, match = hits[0]
    expected = {
        "runtime_dependencies": invariants["dependency_count"],
        "editorial_voices": len(invariants["voices"]),
        "editorial_defect_classes": len(invariants["defect_classes"]),
        "verified_traces": invariants["verified_traces"],
        "canary_leaks": invariants["canary_leaks"],
    }[key]
    stated = int(match["value"])
    if stated != expected:
        raise ValueError(f"README.md claim drift for {key}: README states {stated}, source tree gives {expected}")
    if key == "editorial_voices" and match["names"] != _join_names(invariants["voices"]):
        raise ValueError("README.md claim drift for editorial_voices: voice names differ from frontier/contracts.py")
    if key == "verified_traces" and int(match["runs"]) != invariants["archived_runs"]:
        raise ValueError("README.md claim drift for verified_traces: archived run count differs")
    return sentence, stated


def _parse_receipt_in_memory(name: str, data: bytes) -> CorpusSource:
    """Parse one receipt the way the corpus airlock does for plain Markdown, without touching the filesystem.

    Stricter than the airlock: anything short of a CLEAN plain-Markdown receipt is rejected outright. Source IDs
    follow the sorted receipt order, which is the order the airlock walks the directory.
    """
    source_id = f"S{RECEIPT_NAMES.index(name) + 1:03d}"
    if not inspect_data_integrity(source_id, data, name).ok:
        raise ValueError(f"Receipt {name} failed the data-integrity check")
    text = data.decode("utf-8")
    view = document_view(".md", data, text)
    if view.anomalies or view.findings or view.rendered_from_html or view.channels:
        raise ValueError(f"Receipt {name} must be plain Markdown without HTML or links")
    # The airlock inspects the visible text normally and the raw bytes as a concealed channel.
    inspections = [inspect_untrusted_text(source_id, view.text, concealed=hidden) for hidden in (False, True)]
    if has_secret_text(text) or has_canary_text(text) or any(item.status != "CLEAN" for item in inspections):
        raise ValueError(f"Receipt {name} was not admitted as CLEAN")
    clean = inspections[0].sanitized_text
    digest = _sha256(data)
    quotes: list[VerifiedQuote] = _quotes(source_id, digest, text, clean, ".md", view.lines)
    return CorpusSource(
        source_id=source_id,
        rel_path=name,
        media_type="text/markdown",
        sha256=digest,
        raw_size=len(data),
        status="CLEAN",
        title=name,
        clean_text=clean,
        anomalies=[],
        guardrail_findings=[],
        quotes=quotes,
    )


def _build_lock_document(repo_root: Path, sources: list[CorpusSource], invariants: dict) -> dict:
    """Bind the README claim sentences to the parsed receipt sources and seal a deterministic lock."""
    readme_path = repo_root / "README.md"
    readme_bytes = _read_bytes(readme_path)
    readme_text = readme_bytes.decode("utf-8")
    readme_sentences = _split_draft_sentences(readme_text)

    by_name = {source.rel_path: source for source in sources}
    if set(by_name) != set(RECEIPT_NAMES):
        raise ValueError("The lock must be built from exactly the four generated receipts")

    receipt_sentences = _receipt_sentences(invariants)
    claims: list[dict] = []
    for key, receipt_name, pattern in _README_CLAIMS:
        sentence, value = _match_readme_claim(readme_sentences, key, pattern, invariants)
        quotes = [q for q in by_name[receipt_name].quotes if q.quotable and q.text == receipt_sentences[key]]
        if len(quotes) != 1:
            raise ValueError(f"Receipt {receipt_name} does not expose exactly one quote for {key}")
        quote = quotes[0]
        shared = _non_digit_context_tokens(set(_bm25_tokens(sentence.text)) & set(_bm25_tokens(quote.text)))
        if len(shared) < 2:
            raise ValueError(f"README claim {key} shares too little context with its receipt")
        claims.append(
            {
                "line_no": sentence.line_no,
                "sentence": sentence.text,
                "sentence_sha256": sentence.sentence_sha256,
                "source_id": quote.source_id,
                "source_sha256": quote.source_sha256,
                "line_start": quote.line_start,
                "line_end": quote.line_end,
                "source_quote": quote.text,
                "signed_value": str(value),
                "unit": "count",
                "sign": 1 if value > 0 else 0,
                "context_tokens": sorted(shared)[:10],
                "falsifier": (
                    f"Reopen claim if a rebuilt {receipt_name} no longer states {value} "
                    f"at [{quote.source_id}:L{quote.line_start}]."
                ),
            }
        )

    norm_sha, shingles = _draft_fingerprint(readme_text)
    lock_doc = build_claims_lock(
        draft_path=readme_path,
        draft_sha256=_sha256(readme_bytes),
        draft_norm_sha256=norm_sha,
        draft_shingles=shingles,
        sources=[by_name[name] for name in RECEIPT_NAMES],
        locked_claims=claims,
        verified_quotes=[],
    )
    lock_doc["created_at_utc"] = LOCK_CREATED_AT_UTC
    lock_doc["lock_seal_sha256"] = _compute_lock_seal(lock_doc)
    return lock_doc


def _serialize_lock(lock_doc: dict) -> bytes:
    return (json.dumps(lock_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _build_fresh(repo_root: Path, pyproject_path: Path | None) -> tuple[dict, dict[str, bytes], dict, bytes]:
    """Compute receipts and lock entirely in memory."""
    invariants = extract_invariants(repo_root, pyproject_path=pyproject_path)
    receipts = render_receipts(invariants)
    sources = [_parse_receipt_in_memory(name, receipts[name]) for name in RECEIPT_NAMES]
    lock_doc = _build_lock_document(repo_root, sources, invariants)
    valid, errors = verify_claims_lock(lock_doc)
    if not valid:
        raise ValueError(f"Freshly built lock is invalid: {'; '.join(errors)}")
    return invariants, receipts, lock_doc, _serialize_lock(lock_doc)


def _prove_with_airlock(repo_root: Path, receipts: dict[str, bytes], invariants: dict, lock_bytes: bytes) -> None:
    """Write-mode proof: the real airlock yields the same lock bytes and Tier-3 recheck holds every claim."""
    base = _external_temp_base(repo_root)
    previous_tempdir = tempfile.tempdir
    # The airlock and recheck create their own temp directories, so those must stay outside the checkout too.
    tempfile.tempdir = base
    try:
        with tempfile.TemporaryDirectory(prefix="eb-self-receipts-", dir=base) as tmp:
            stage = Path(tmp).resolve()
            staged_receipts = stage / "receipts"
            for name, data in receipts.items():
                atomic_write(staged_receipts / name, data)
            _, eligible, quarantined = _ingest_receipts_safely(staged_receipts)
            if quarantined or {source.rel_path for source in eligible} != set(RECEIPT_NAMES):
                raise ValueError("The corpus airlock did not admit exactly the four generated receipts")
            airlock_doc = _build_lock_document(repo_root, eligible, invariants)
            if _serialize_lock(airlock_doc) != lock_bytes:
                raise ValueError("In-memory lock differs from the corpus airlock lock")
            staged_lock = stage / LOCK_NAME
            atomic_write(staged_lock, lock_bytes)
            recheck = run_recheck(staged_lock, staged_receipts)
            if not recheck["ok"] or recheck["held_count"] != len(airlock_doc["claims"]):
                raise ValueError(f"Freshly built lock does not hold: {recheck['status_counts']}")
    finally:
        tempfile.tempdir = previous_tempdir


def _claim_holds(claim: dict, sources: dict[str, CorpusSource]) -> bool:
    """Return True only if the locked quote, hash, line span, value, and unit all exist in a parsed receipt."""
    source = sources.get(claim["source_id"])
    if source is None or source.sha256 != claim["source_sha256"] or claim["claim_type"] != "numeric":
        return False
    locked = (claim["line_start"], claim["line_end"], claim["source_quote"])
    value = Decimal(claim["signed_value"])
    return any(
        quote.quotable
        and (quote.line_start, quote.line_end, quote.text) == locked
        and any(num.unit == claim["unit"] and num.value == value for num in extract_numbers(quote.text))
        for quote in source.quotes
    )


# --- Filesystem boundaries ---


def _existing_receipt_entries(receipts_dir: Path) -> tuple[Path, list[str]]:
    """Return the confined receipts directory and its entry names, rejecting symlinks and strangers."""
    safe_dir = assert_non_symlink_dir(Path(receipts_dir))
    if not safe_dir.exists():
        return safe_dir, []
    if not safe_dir.is_dir():
        raise ValueError("Receipts path is not a directory")
    names: list[str] = []
    for entry in sorted(safe_dir.iterdir(), key=lambda p: p.name):
        mode = os.lstat(entry).st_mode
        if stat.S_ISLNK(mode):
            raise ValueError(f"Symlink forbidden in receipts directory: {entry.name}")
        if entry.name not in RECEIPT_NAMES or not stat.S_ISREG(mode):
            raise ValueError(f"Unlisted entry in receipts directory: {entry.name}")
        names.append(entry.name)
    return safe_dir, names


def _receipt_targets(receipts_dir: Path, inputs: tuple[Path, ...]) -> tuple[Path, dict[str, Path]]:
    safe_dir, _ = _existing_receipt_entries(receipts_dir)
    targets = {
        name: _assert_safe_output_path(safe_dir / name, forbidden_inputs=inputs) for name in RECEIPT_NAMES
    }
    return safe_dir, targets


def write_receipts(repo_root: Path, receipts_dir: Path, *, pyproject_path: Path | None = None) -> dict:
    """Write only the receipts (never the lockfile). Used for isolated mutation proofs."""
    root = resolve_trusted_root(Path(repo_root))
    pyproject = Path(pyproject_path) if pyproject_path is not None else root / "pyproject.toml"
    _, targets = _receipt_targets(receipts_dir, (root / "README.md", pyproject))
    invariants = extract_invariants(root, pyproject_path=pyproject_path)
    for name, data in render_receipts(invariants).items():
        atomic_write(targets[name], data)
    return {"ok": True, "mode": "receipts-only", "receipts": list(RECEIPT_NAMES), "invariants": invariants}


def write_all(repo_root: Path, receipts_dir: Path, lock_path: Path, *, pyproject_path: Path | None = None) -> dict:
    """Rebuild receipts and the lockfile. Nothing is written unless the fresh pair holds."""
    root = resolve_trusted_root(Path(repo_root))
    pyproject = Path(pyproject_path) if pyproject_path is not None else root / "pyproject.toml"
    inputs = (root / "README.md", pyproject)
    safe_dir, targets = _receipt_targets(receipts_dir, inputs)
    safe_lock = _assert_safe_output_path(Path(lock_path), forbidden_inputs=inputs, forbidden_dirs=(safe_dir,))
    invariants, receipts, lock_doc, lock_bytes = _build_fresh(root, pyproject_path)
    _prove_with_airlock(root, receipts, invariants, lock_bytes)
    for name, data in receipts.items():
        atomic_write(targets[name], data)
    atomic_write(safe_lock, lock_bytes)
    return {
        "ok": True,
        "mode": "write",
        "receipts": list(RECEIPT_NAMES),
        "invariants": invariants,
        "claims_count": len(lock_doc["claims"]),
        "lock_seal_sha256": lock_doc["lock_seal_sha256"],
    }


def check_self_receipts(
    repo_root: Path,
    receipts_dir: Path | None = None,
    lock_path: Path | None = None,
    *,
    pyproject_path: Path | None = None,
) -> dict:
    """Compare committed receipts and lock with a fresh build, then check every claim. Performs no writes."""
    root = resolve_trusted_root(Path(repo_root))
    receipts_dir = Path(receipts_dir) if receipts_dir is not None else root / RECEIPTS_REL
    lock_path = Path(lock_path) if lock_path is not None else root / LOCK_NAME
    report: dict = {
        "ok": False,
        "mode": "check",
        "claims_count": 0,
        "held_count": 0,
        "stale_count": 0,
        "lock_seal_sha256": "",
        "errors": [],
    }
    errors: list[str] = report["errors"]
    handled = (OSError, ValueError, ArithmeticError, SyntaxError, RuntimeError, RecursionError)

    fresh_receipts: dict[str, bytes] | None = None
    fresh_lock: bytes | None = None
    try:
        report["invariants"], fresh_receipts, _, fresh_lock = _build_fresh(root, pyproject_path)
    except handled as exc:
        errors.append(f"fresh build failed: {exc}")

    safe_dir: Path | None = None
    committed: dict[str, bytes] = {}
    try:
        safe_dir, present = _existing_receipt_entries(receipts_dir)
        for name in RECEIPT_NAMES:
            if name not in present:
                errors.append(f"missing receipt: {name}")
                continue
            committed[name] = _read_bytes(safe_dir / name)
            if fresh_receipts is not None and committed[name] != fresh_receipts[name]:
                errors.append(f"receipt drift: {name}")
    except handled as exc:
        safe_dir = None
        errors.append(f"unsafe receipts directory: {exc}")

    parsed: dict[str, CorpusSource] = {}
    for name, data in committed.items():
        try:
            source = _parse_receipt_in_memory(name, data)
        except handled as exc:
            errors.append(f"rejected receipt: {exc}")
        else:
            parsed[source.source_id] = source

    try:
        if ".." in lock_path.parts or lock_path.is_symlink():
            raise ValueError("lockfile must not be a symlink or use parent traversal")
        raw_lock = _read_bytes(lock_path)
        if fresh_lock is not None and raw_lock != fresh_lock:
            errors.append("lockfile drift: committed bytes differ from a fresh build")
        lock_data = strict_json(raw_lock)
        valid, lock_errors = verify_claims_lock(lock_data)
        if not valid:
            errors.append(f"invalid lockfile: {'; '.join(lock_errors[:3])}")
        else:
            report["claims_count"] = len(lock_data["claims"])
            report["lock_seal_sha256"] = lock_data["lock_seal_sha256"]
            if not lock_data["claims"]:
                errors.append("lockfile contains zero claims")
            if safe_dir is not None and safe_dir.is_dir():
                stale = [item["claim_id"] for item in lock_data["claims"] if not _claim_holds(item, parsed)]
                report["held_count"] = len(lock_data["claims"]) - len(stale)
                report["stale_count"] = len(stale)
                if stale:
                    errors.append(f"stale claims: {', '.join(stale)}")
    except handled as exc:
        errors.append(f"unreadable or unsafe lockfile: {exc}")

    report["ok"] = not errors
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or check the self-indicting README.claims.lock ($0.00).")
    parser.add_argument("--repo-root", type=Path, default=SCRIPT_REPO_ROOT, help="Source tree to read as data")
    parser.add_argument("--pyproject", type=Path, default=None, help="Override pyproject.toml (mutation proofs)")
    parser.add_argument("--receipts-dir", type=Path, default=None, help="Default: <repo-root>/examples/self/receipts")
    parser.add_argument("--lock-path", type=Path, default=None, help="Default: <repo-root>/README.claims.lock")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--receipts-only", action="store_true", help="Write receipts only; never write the lockfile")
    mode.add_argument("--check", action="store_true", help="Verify committed outputs without writing any file")
    parser.add_argument("--json", action="store_true", help="Emit a compact sorted JSON summary")
    args = parser.parse_args(argv)

    try:
        root = resolve_trusted_root(args.repo_root)
        # Pin tempfile so that no frontier helper probes (writes into) a directory inside the checkout.
        tempfile.tempdir = _external_temp_base(root)
        receipts_dir = args.receipts_dir if args.receipts_dir is not None else root / RECEIPTS_REL
        lock_path = args.lock_path if args.lock_path is not None else root / LOCK_NAME
        if args.check:
            report = check_self_receipts(root, receipts_dir, lock_path, pyproject_path=args.pyproject)
        elif args.receipts_only:
            report = write_receipts(root, receipts_dir, pyproject_path=args.pyproject)
        else:
            report = write_all(root, receipts_dir, lock_path, pyproject_path=args.pyproject)
    except (OSError, ValueError, SyntaxError, RuntimeError, RecursionError) as exc:
        report = {"ok": False, "errors": [str(exc)]}

    if args.json:
        print(json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    elif report["ok"]:
        detail = f" · {report['claims_count']} claims" if "claims_count" in report else ""
        print(f"SELF-RECEIPTS PASS ({report['mode']}){detail}")
    else:
        print("SELF-RECEIPTS FAIL")
        for error in report["errors"]:
            print(f"  - {error}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
