import json

try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier import craft
from frontier.contracts import load_reader_profile
from frontier.corpus import _decode_json_string, _structured_paragraphs
from frontier.freshness import check_packet_freshness


def test_decode_json_string_tolerates_bad_escape_and_tab():
    assert _decode_json_string('"ok"') == "ok"
    assert _decode_json_string('"a\\qb"') == "a\\qb"
    assert _decode_json_string('"a\tb"') == "a\tb"


def test_structured_json_line_with_bad_escape_does_not_crash():
    raw = '{"k": "bad \\q escape here"}\n'
    list(_structured_paragraphs(raw, raw, ".json"))


def test_craft_main_missing_file_returns_2(tmp_path, capsys):
    assert craft.main([str(tmp_path / "nope.txt")]) == 2
    assert "unable to read" in capsys.readouterr().err


def test_craft_main_directory_returns_2(tmp_path):
    assert craft.main([str(tmp_path)]) == 2


def test_reader_profile_deep_nesting_is_value_error(tmp_path):
    p = tmp_path / "p.json"
    p.write_text("[" * 20000 + "]" * 20000)
    with pytest.raises(ValueError):
        load_reader_profile(p)


def test_freshness_non_list_clean_sources(tmp_path):
    for value in (None, {"a": 1}, "str", 5):
        run = tmp_path / f"r{type(value).__name__}"
        run.mkdir()
        (run / "evidence_packet.json").write_text(json.dumps({"clean_sources": value}))
        report = check_packet_freshness(run)
        assert isinstance(report, dict)


def test_freshness_deep_nesting_is_value_error(tmp_path):
    (tmp_path / "evidence_packet.json").write_text("[" * 20000 + "]" * 20000)
    with pytest.raises(ValueError):
        check_packet_freshness(tmp_path)
