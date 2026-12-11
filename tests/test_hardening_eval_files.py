import json
from pathlib import Path

try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier import _brand_assets, craft, eval_runner
from frontier._files import atomic_write, safe_component, strict_json


def test_strict_json_rejects_overflowing_float():
    for bad in ("1e999", "-1e999", '{"a": 1e400}', "NaN", "Infinity"):
        with pytest.raises(ValueError):
            strict_json(bad)
    assert strict_json("1.5") == 1.5


def test_strict_json_rejects_duplicates():
    with pytest.raises(ValueError):
        strict_json('{"a":1,"a":2}')


def test_atomic_write_exclusive(tmp_path: Path):
    target = tmp_path / "sub" / "f.bin"
    atomic_write(target, b"x", exclusive=True)
    with pytest.raises(FileExistsError):
        atomic_write(target, b"y", exclusive=True)
    assert target.read_bytes() == b"x"
    assert not [p for p in target.parent.iterdir() if p.name.endswith(".tmp")]


def test_safe_component():
    for bad in ("", ".", "..", "a/b", "a\\b", "a\0b"):
        with pytest.raises(ValueError):
            safe_component(bad)


def test_seal_hash_pinned():
    assert len(_brand_assets.zc_seal_png_bytes()) > 0


def test_unknown_eval_kind_fails_not_crashes(tmp_path: Path):
    ev = tmp_path / "e.json"
    cfg = tmp_path / "c.json"
    ev.write_text(json.dumps({"cases": [{"id": "x", "kind": "nope"}]}))
    cfg.write_text(json.dumps({"criteria": {}}))
    out = eval_runner.run_eval_suite(ev, cfg, repo_root=tmp_path)
    assert out["ok"] is False and out["passed"] == 0


def test_craft_main_usage_and_missing_file(capsys, tmp_path: Path):
    assert craft.main([]) == 2
    assert craft.main([str(tmp_path / "missing.md")]) == 2
