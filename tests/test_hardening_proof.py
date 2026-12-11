"""Hardening tests for frontier.proof, frontier.tamper_verify and frontier.claim_diff."""
from __future__ import annotations

import os
import subprocess

try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier import claim_diff, proof, tamper_verify


@pytest.mark.parametrize("host", ["127.0.0.1 ", "localhost\n", "[::1", "::1]", "127.0.0.1\x00", " localhost", "localhost."])
def test_loopback_rejects_padded_or_malformed_hosts(host):
    assert proof._is_loopback_host(host) is False


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "LOCALHOST", "::1", "[::1]", b"127.0.0.1"])
def test_loopback_accepts_canonical_hosts(host):
    assert proof._is_loopback_host(host) is True


@pytest.mark.parametrize("host", [None, 5, "8.8.8.8", "example.com", b"\xff"])
def test_loopback_rejects_external_and_non_strings(host):
    assert proof._is_loopback_host(host) is False


def test_snapshot_detects_added_empty_directory(tmp_path):
    root = tmp_path / "t"
    root.mkdir()
    (root / "a.txt").write_text("x")
    before = tamper_verify._snapshot_tree_hashes(root)
    (root / "newdir").mkdir()
    assert tamper_verify._snapshot_tree_hashes(root) != before


def test_snapshot_rejects_symlinks(tmp_path):
    root = tmp_path / "t"
    root.mkdir()
    (root / "a.txt").write_text("x")
    link = tmp_path / "link"
    link.symlink_to(root)
    with pytest.raises(ValueError):
        tamper_verify._snapshot_tree_hashes(link)
    (root / "l.txt").symlink_to(root / "a.txt")
    with pytest.raises(ValueError):
        tamper_verify._snapshot_tree_hashes(root)


def test_snapshot_rejects_symlinked_directory(tmp_path):
    root = tmp_path / "t"
    root.mkdir()
    (tmp_path / "other").mkdir()
    (root / "d").symlink_to(tmp_path / "other")
    with pytest.raises(ValueError):
        tamper_verify._snapshot_tree_hashes(root)


def test_verify_target_missing_path_fails_closed(tmp_path):
    rep = tamper_verify.verify_target(tmp_path / "nope")
    assert rep["ok"] is False and rep["checks_total"] == 0


def test_verify_target_empty_dir_fails_closed(tmp_path):
    d = tmp_path / "empty"
    d.mkdir()
    rep = tamper_verify.verify_target(d)
    assert rep["ok"] is False


def test_verify_target_symlink_fails_closed(tmp_path):
    d = tmp_path / "real"
    d.mkdir()
    link = tmp_path / "lnk"
    link.symlink_to(d)
    assert tamper_verify.verify_target(link)["ok"] is False


def test_read_bounded_cap(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"abcd")
    with pytest.raises(ValueError):
        tamper_verify._read_bounded(f, max_bytes=3)
    assert tamper_verify._read_bounded(f, max_bytes=4) == b"abcd"


@pytest.mark.parametrize("rng", ["", "a", "a..", "..b", "a...b", "a..b..c", "-x..b", "a..-b", "a b..c", "a..b\n", "a:b..c", "a..b;ls"])
def test_parse_git_range_rejects_bad(rng):
    with pytest.raises(ValueError):
        claim_diff._parse_git_range(rng)


def test_parse_git_range_ok():
    assert claim_diff._parse_git_range("HEAD~1..HEAD") == ("HEAD~1", "HEAD")


@pytest.mark.parametrize("rel", ["", "/etc/passwd", "../x", "a/../b", "a//b", "./a", "a\\b", "C:foo", "-opt", "a\x00b", "a\x85b", "a/", None])
def test_validate_git_rel_file_rejects_bad(tmp_path, rel):
    with pytest.raises(ValueError):
        claim_diff._validate_git_rel_file(tmp_path.resolve(), rel)


def test_validate_git_rel_file_blocks_symlink_escape(tmp_path):
    repo = (tmp_path / "repo").resolve()
    repo.mkdir()
    (tmp_path / "outside").mkdir()
    (repo / "esc").symlink_to(tmp_path / "outside")
    with pytest.raises(ValueError):
        claim_diff._validate_git_rel_file(repo, "esc/file.md")


def test_ingest_rejects_symlink_binary_and_oversize(tmp_path):
    real = tmp_path / "a.md"
    real.write_text("We will hire 10 people.\n")
    link = tmp_path / "l.md"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        claim_diff._ingest_single_doc(link, "X")
    with pytest.raises(ValueError):
        claim_diff._ingest_single_doc(tmp_path / "sub" / ".." / "a.md", "X")
    with pytest.raises(ValueError):
        claim_diff._ingest_doc_bytes(b"ab\x00cd", "X", "src")
    with pytest.raises(ValueError):
        claim_diff._ingest_doc_bytes(b"\xff\xfe", "X", "src")
    with pytest.raises(ValueError):
        claim_diff._ingest_doc_bytes(b"a" * (claim_diff._MAX_DIFF_FILE_BYTES + 1), "X", "src")


def _git(repo, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"}
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def test_git_claim_diff_rejects_directory_and_subdir_repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    _git(repo, "init", "-q")
    (repo / "docs" / "a.md").write_text("Revenue grew 10 percent.\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "one")
    (repo / "docs" / "a.md").write_text("Revenue grew 20 percent.\n")
    _git(repo, "commit", "-qam", "two")
    with pytest.raises(ValueError):
        claim_diff.run_git_claim_diff(repo, "HEAD~1..HEAD", "docs")
    with pytest.raises(ValueError):
        claim_diff.run_git_claim_diff(repo / "docs", "HEAD~1..HEAD", "a.md")
    with pytest.raises(ValueError):
        claim_diff.run_git_claim_diff(repo, "HEAD~1..HEAD", "docs/missing.md")
    rep = claim_diff.run_git_claim_diff(repo, "HEAD~1..HEAD", "docs/a.md")
    assert rep["rel_file"] == "docs/a.md"


def test_git_claim_diff_rejects_lessons_inside_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a.md").write_text("x\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "one")
    with pytest.raises(ValueError):
        claim_diff.run_git_claim_diff(repo, "HEAD..HEAD", "a.md", lessons_path=repo / "l.jsonl")
