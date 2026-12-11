from pathlib import Path

from frontier.tamper_verify import _build_companion_audit, verify_target


def _good_audit(tmp_path: Path) -> Path:
    return _build_companion_audit(tmp_path)


def test_uppercase_jsonl_in_directory_is_not_silently_skipped(tmp_path):
    root = tmp_path / "bundle"
    root.mkdir()
    good = _good_audit(root)
    assert good.exists()
    (root / "EVIL.JSONL").write_bytes(b"not a hash chain\n")
    report = verify_target(root)
    assert report["ok"] is False
    assert any(Path(c["path"]).name == "EVIL.JSONL" and not c["ok"] for c in report["checks"])


def test_uppercase_claims_lock_in_directory_is_verified(tmp_path):
    root = tmp_path / "bundle"
    root.mkdir()
    _good_audit(root)
    (root / "X.CLAIMS.LOCK").write_bytes(b'{"claims": [], "lock_seal_sha256": "00"}')
    report = verify_target(root)
    assert report["ok"] is False
    assert any(c["kind"] == "claims_lock" and not c["ok"] for c in report["checks"])


def test_uppercase_claims_lock_single_file_routes_to_claims_lock(tmp_path):
    p = tmp_path / "X.CLAIMS.LOCK"
    p.write_bytes(b"not json")
    report = verify_target(p)
    assert report["ok"] is False
    assert report["checks"][0]["kind"] == "claims_lock"


def test_uppercase_orphan_head_flagged(tmp_path):
    root = tmp_path / "bundle"
    root.mkdir()
    _good_audit(root)
    (root / "GONE.JSONL.HEAD").write_bytes(b"x")
    report = verify_target(root)
    assert report["ok"] is False
    assert any("Orphan checkpoint" in e for c in report["checks"] for e in c["errors"])


def test_valid_audit_directory_still_passes_and_tamper_rejected(tmp_path):
    root = tmp_path / "bundle"
    root.mkdir()
    _good_audit(root)
    report = verify_target(root, tamper_test=True)
    assert report["ok"] is True
    assert report["tamper_test"]["summary"] == "TAMPER_REJECTED: 3/3"
    assert report["source_untouched"] is True
