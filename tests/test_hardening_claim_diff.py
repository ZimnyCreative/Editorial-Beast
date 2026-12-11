"""Hardening tests for ``frontier.claim_diff`` git ingestion."""

from __future__ import annotations

from pathlib import Path
import subprocess
from unittest import mock

try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier.claim_diff import _git_show_bytes, _parse_git_range, run_git_claim_diff


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        check=True,
        capture_output=True,
    )


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    _git(r, "init", "-q", ".")
    (r / "d").mkdir()
    (r / "d" / "f.md").write_text("The vendor shall notify within 24 hours.\n")
    # Content that mimics the header ``git show`` prints for a tree object.
    (r / "doc.md").write_text("tree HEAD~1:doc.md\n\nThe vendor shall notify within 24 hours.\n")
    _git(r, "add", ".")
    _git(r, "commit", "-qm", "a")
    (r / "doc.md").write_text("tree HEAD~1:doc.md\n\nThe vendor may notify within 30 days.\n")
    _git(r, "commit", "-qam", "b")
    return r


def test_file_whose_content_mimics_tree_header_is_not_a_directory(repo: Path) -> None:
    report = run_git_claim_diff(repo, "HEAD~1..HEAD", "doc.md")
    assert report["changes"]


def test_directory_is_rejected(repo: Path) -> None:
    with pytest.raises(ValueError, match="is a directory"):
        _git_show_bytes(repo, "HEAD", "d")


def test_missing_file_is_rejected(repo: Path) -> None:
    with pytest.raises(ValueError, match="git show failed"):
        _git_show_bytes(repo, "HEAD", "nofile.md")


def test_blob_bytes_returned_exactly_with_crlf(repo: Path) -> None:
    (repo / "crlf.md").write_bytes(b"A line.\r\nB line.\r\n")
    _git(repo, "add", "crlf.md")
    _git(repo, "-c", "core.autocrlf=false", "commit", "-qm", "crlf")
    assert _git_show_bytes(repo, "HEAD", "crlf.md") == b"A line.\r\nB line.\r\n"


def test_timeout_and_missing_git_become_value_errors(repo: Path) -> None:
    with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("git", 30)):
        with pytest.raises(ValueError, match="TimeoutExpired"):
            _git_show_bytes(repo, "HEAD", "doc.md")
    with mock.patch("subprocess.run", side_effect=FileNotFoundError("git")):
        with pytest.raises(ValueError, match="FileNotFoundError"):
            _git_show_bytes(repo, "HEAD", "doc.md")


def test_git_env_overrides_are_stripped(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_DIR", "/nonexistent")
    assert b"vendor" in _git_show_bytes(repo, "HEAD", "doc.md")


@pytest.mark.parametrize("bad", ["", "a", "a...b", "a..", "..b", "-x..b", "a..-b", "a b..c", "a..b..c", "a..b\n", "a;..b"])
def test_bad_ranges_rejected(bad: str) -> None:
    with pytest.raises(ValueError):
        _parse_git_range(bad)
