"""Hardening regression tests for frontier/redline.py (lock verification half)."""

from __future__ import annotations

import json
import unittest

from frontier.redline import (
    GENESIS,
    LOCK_SCHEMA_VERSION,
    _compute_lock_seal,
    _sha256_text,
    verify_claims_lock,
)


def _src(source_id: str, sha: str) -> dict[str, str]:
    return {"source_id": source_id, "rel_path": "p.txt", "sha256": sha, "status": "ok", "origin": "o"}


def _claim(source_id: str, sha: str) -> dict[str, object]:
    body: dict[str, object] = {
        "claim_id": "C001",
        "quote_id": "Q001",
        "claim_type": "quote",
        "line_no": 1,
        "sentence": "x",
        "sentence_sha256": _sha256_text("x"),
        "source_id": source_id,
        "source_sha256": sha,
        "line_start": 1,
        "line_end": 1,
        "source_quote": "x",
        "signed_value": "",
        "unit": "",
        "sign": 0,
        "context_tokens": [],
        "falsifier": "f",
        "prev_hash": GENESIS,
    }
    body["entry_sha256"] = _sha256_text(json.dumps(body, sort_keys=True, separators=(",", ":")))
    return body


def _lock(sources: list[dict[str, str]], claims: list[dict[str, object]]) -> dict[str, object]:
    doc: dict[str, object] = {
        "schema_version": LOCK_SCHEMA_VERSION,
        "created_at_utc": "2026-01-01T00:00:00Z",
        "draft_name": "d.md",
        "draft_sha256": "a",
        "draft_norm_sha256": "b",
        "draft_shingles": [],
        "receipts_sha256": _sha256_text(json.dumps(sources, sort_keys=True, separators=(",", ":"))),
        "sources": sources,
        "claims": claims,
        "lock_head_sha256": claims[-1]["entry_sha256"] if claims else GENESIS,
    }
    doc["lock_seal_sha256"] = _compute_lock_seal(doc)
    return doc


class TestVerifyClaimsLockDuplicateSources(unittest.TestCase):
    def test_valid_lock_passes(self) -> None:
        ok, errs = verify_claims_lock(_lock([_src("S1", "aa")], [_claim("S1", "aa")]))
        self.assertTrue(ok, errs)

    def test_duplicate_source_id_rejected_even_when_claim_matches_last(self) -> None:
        # Previously the later row silently shadowed the earlier one and the lock verified.
        lock = _lock([_src("S1", "aa"), _src("S1", "bb")], [_claim("S1", "bb")])
        ok, errs = verify_claims_lock(lock)
        self.assertFalse(ok)
        self.assertTrue(any("duplicate source_id" in e for e in errs), errs)

    def test_duplicate_source_id_rejected_when_claim_matches_first(self) -> None:
        lock = _lock([_src("S1", "aa"), _src("S1", "bb")], [_claim("S1", "aa")])
        ok, errs = verify_claims_lock(lock)
        self.assertFalse(ok)
        self.assertTrue(any("duplicate source_id" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
