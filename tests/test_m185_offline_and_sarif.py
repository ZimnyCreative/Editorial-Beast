"""Tests for M18.5 Slice A: irrevocable ``--offline`` audit hook (B1-1) and redacted-by-default SARIF 2.1.0 export (B1-2)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from frontier.sarif import (
    SARIF_SCHEMA,
    SARIF_VERSION,
    TOOL_NAME,
    build_diff_sarif,
    build_redline_sarif,
    map_sarif_level,
    normalize_artifact_uri,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_python(code: str, *, env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    run_env = dict(os.environ if env is None else env)
    run_env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-B", "-c", code],
        cwd=str(cwd or REPO_ROOT),
        env=run_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _run_frontier(*args: str, env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    run_env = dict(os.environ if env is None else env)
    run_env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-B", "-m", "frontier", *args],
        cwd=str(cwd or REPO_ROOT),
        env=run_env,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )


def _assert_valid_sarif_structure(tc: unittest.TestCase, doc: dict) -> dict:
    tc.assertEqual(doc.get("$schema"), SARIF_SCHEMA)
    tc.assertEqual(doc.get("version"), SARIF_VERSION)
    runs = doc.get("runs")
    tc.assertIsInstance(runs, list)
    tc.assertEqual(len(runs), 1)
    run = runs[0]
    driver = run["tool"]["driver"]
    tc.assertEqual(driver["name"], TOOL_NAME)
    tc.assertIsInstance(driver["rules"], list)
    rule_ids = [r["id"] for r in driver["rules"]]
    tc.assertEqual(len(rule_ids), len(set(rule_ids)), "SARIF rules must be deduplicated")
    for rule in driver["rules"]:
        tc.assertIn("id", rule)
        tc.assertIsInstance(rule["shortDescription"]["text"], str)
        tc.assertTrue(rule["shortDescription"]["text"].strip())
    results = run["results"]
    tc.assertIsInstance(results, list)
    for res in results:
        tc.assertIn(res["ruleId"], rule_ids)
        tc.assertEqual(driver["rules"][res["ruleIndex"]]["id"], res["ruleId"])
        tc.assertIn(res["level"], {"error", "warning", "note", "none"})
        tc.assertIsInstance(res["message"]["text"], str)
        tc.assertTrue(res["message"]["text"].strip())
        locs = res["locations"]
        tc.assertIsInstance(locs, list)
        tc.assertGreaterEqual(len(locs), 1)
        phys = locs[0]["physicalLocation"]
        uri = phys["artifactLocation"]["uri"]
        tc.assertIsInstance(uri, str)
        tc.assertTrue(uri)
        tc.assertFalse(uri.startswith("/"), f"SARIF URI should be relative, got {uri!r}")
        start_line = phys["region"]["startLine"]
        tc.assertIsInstance(start_line, int)
        tc.assertGreaterEqual(start_line, 1)
        props = res["properties"]
        tc.assertIn("artifact_sha256", props)
        tc.assertIn("excerpt_redacted", props)
        tc.assertIsInstance(props["excerpt_redacted"], bool)
    return run


class TestOfflineAuditHook(unittest.TestCase):
    """Verify B1-1 irrevocable sys.addaudithook enforcement in isolated child subprocesses."""

    def test_strict_offline_hook_blocks_external_network_and_dns_and_protocols(self) -> None:
        code = """
import ftplib, http.client, json, smtplib, socket, urllib.request
from frontier.safety.offline import (
    OfflineNetworkBlockedError,
    install_offline_audit_hook,
    is_offline_hook_installed,
    offline_hook_policy,
)

assert not is_offline_hook_installed()
install_offline_audit_hook(allow_loopback=False)
assert is_offline_hook_installed()
assert offline_hook_policy() == {"installed": True, "allow_loopback": False}

checks = {
    "getaddrinfo": lambda: socket.getaddrinfo("example.com", 80),
    "gethostbyname": lambda: socket.gethostbyname("example.com"),
    "urllib": lambda: urllib.request.urlopen("https://example.com/status"),
    "http_client": lambda: http.client.HTTPConnection("example.com", 80).connect(),
    "tcp_connect": lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(("198.51.100.1", 443)),
    "udp_sendto": lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("198.51.100.1", 53)),
    "udp_sendmsg": lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendmsg([b"x"], [], 0, ("198.51.100.1", 53)),
    "ftplib": lambda: ftplib.FTP().connect("example.com", 21),
    "smtplib": lambda: smtplib.SMTP().connect("example.com", 25),
}
results = {}
for name, fn in checks.items():
    try:
        fn()
        results[name] = "ALLOWED"
    except OfflineNetworkBlockedError as exc:
        results[name] = f"BLOCKED:{type(exc).__name__}"
print(json.dumps(results, sort_keys=True))
"""
        proc = _run_python(code)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        results = json.loads(proc.stdout)
        for name, outcome in results.items():
            self.assertEqual(outcome, "BLOCKED:OfflineNetworkBlockedError", msg=f"{name} was not blocked")

    def test_strict_offline_hook_blocks_loopback_but_allows_af_unix(self) -> None:
        code = """
import json, os, socket, tempfile, urllib.request
from frontier.safety.offline import OfflineNetworkBlockedError, install_offline_audit_hook

install_offline_audit_hook(allow_loopback=False)
blocked = {}
for name, fn in (
    ("bind_127", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).bind(("127.0.0.1", 0))),
    ("connect_127", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(("127.0.0.1", 9))),
    ("dns_localhost", lambda: socket.getaddrinfo("localhost", 80)),
    ("urllib_loopback", lambda: urllib.request.urlopen("http://127.0.0.1:9/")),
):
    try:
        fn()
        blocked[name] = False
    except OfflineNetworkBlockedError:
        blocked[name] = True

unix_ok = False
with tempfile.TemporaryDirectory(prefix="eb-unix-") as tmp:
    sock_path = os.path.join(tmp, "ipc.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(sock_path)
        srv.listen(1)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
            cli.connect(sock_path)
            conn, _ = srv.accept()
            with conn:
                cli.sendall(b"ok")
                unix_ok = conn.recv(2) == b"ok"

print(json.dumps({"blocked": blocked, "unix_ok": unix_ok}, sort_keys=True))
"""
        proc = _run_python(code)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertTrue(all(payload["blocked"].values()), msg=f"loopback checks: {payload['blocked']}")
        self.assertTrue(payload["unix_ok"], "AF_UNIX local IPC should remain permitted")

    def test_allow_loopback_permits_127_http_while_blocking_external_and_wildcard(self) -> None:
        code = """
import json, socket, threading, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from frontier.safety.offline import OfflineNetworkBlockedError, install_offline_audit_hook

install_offline_audit_hook(allow_loopback=True)

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"loopback-ok")
    def log_message(self, *args):
        pass

srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/ping", timeout=3) as resp:
        loopback_body = resp.read().decode("utf-8")
finally:
    srv.shutdown()
    srv.server_close()

blocked = {}
for name, fn in (
    ("wildcard_v4", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).bind(("0.0.0.0", 0))),
    ("external_dns", lambda: socket.getaddrinfo("example.com", 80)),
    ("external_http", lambda: urllib.request.urlopen("https://example.com/")),
    ("external_tcp", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(("198.51.100.1", 443))),
):
    try:
        fn()
        blocked[name] = False
    except OfflineNetworkBlockedError:
        blocked[name] = True

print(json.dumps({"loopback_body": loopback_body, "blocked": blocked}, sort_keys=True))
"""
        proc = _run_python(code)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["loopback_body"], "loopback-ok")
        self.assertTrue(all(payload["blocked"].values()), msg=f"external checks: {payload['blocked']}")

    def test_offline_hook_is_irrevocable_and_cannot_weaken(self) -> None:
        code = """
import json, socket
from frontier.safety.offline import (
    OfflineNetworkBlockedError,
    install_offline_audit_hook,
    offline_hook_policy,
)

install_offline_audit_hook(allow_loopback=False)
# Attempt to weaken an already-installed strict hook must be ignored.
install_offline_audit_hook(allow_loopback=True)
policy = offline_hook_policy()
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM).bind(("127.0.0.1", 0))
    still_blocked = False
except OfflineNetworkBlockedError:
    still_blocked = True
print(json.dumps({"policy": policy, "still_blocked": still_blocked}))
"""
        proc = _run_python(code)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["policy"], {"installed": True, "allow_loopback": False})
        self.assertTrue(payload["still_blocked"])

    def test_offline_error_redacts_url_credentials(self) -> None:
        code = """
import urllib.request
from frontier.safety.offline import OfflineNetworkBlockedError, install_offline_audit_hook

install_offline_audit_hook(allow_loopback=False)
try:
    urllib.request.urlopen("https://alice:SUPER_SECRET_PW_99@api.example.com/v1?api_key=AIzaSySecretToken1234567890")
except OfflineNetworkBlockedError as exc:
    print(str(exc))
"""
        proc = _run_python(code)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        self.assertIn("api.example.com", proc.stdout)
        self.assertNotIn("SUPER_SECRET_PW_99", proc.stdout)
        self.assertNotIn("AIzaSySecretToken1234567890", proc.stdout)

    def test_cli_offline_flag_works_before_and_after_subcommand(self) -> None:
        v1 = REPO_ROOT / "examples" / "sla_walkback" / "v1_sla.md"
        v2 = REPO_ROOT / "examples" / "sla_walkback" / "v2_sla.md"

        p_before = _run_frontier("--offline", "diff", "--before", str(v1), "--after", str(v2), "--json")
        self.assertEqual(p_before.returncode, 0, msg=p_before.stderr)
        self.assertEqual(json.loads(p_before.stdout)["silent_issue_count"], 4)

        p_after = _run_frontier("diff", "--offline", "--before", str(v1), "--after", str(v2), "--json")
        self.assertEqual(p_after.returncode, 0, msg=p_after.stderr)
        self.assertEqual(json.loads(p_after.stdout)["silent_issue_count"], 4)

        p_redline_before = _run_frontier("--offline", "redline", str(v1), "--json")
        self.assertEqual(p_redline_before.returncode, 0, msg=p_redline_before.stderr)
        self.assertIn("findings", json.loads(p_redline_before.stdout))

        p_redline_after = _run_frontier("redline", str(v1), "--offline", "--json")
        self.assertEqual(p_redline_after.returncode, 0, msg=p_redline_after.stderr)
        self.assertIn("findings", json.loads(p_redline_after.stdout))

    def test_cli_offline_planted_network_call_exits_2_without_traceback(self) -> None:
        v1 = REPO_ROOT / "examples" / "sla_walkback" / "v1_sla.md"
        v2 = REPO_ROOT / "examples" / "sla_walkback" / "v2_sla.md"
        for mode, argv_expr, extra_env in (
            ("leading_flag", f'["--offline", "diff", "--before", {str(v1)!r}, "--after", {str(v2)!r}]', {}),
            ("trailing_flag", f'["diff", "--before", {str(v1)!r}, "--after", {str(v2)!r}, "--offline"]', {}),
            ("env_var", f'["diff", "--before", {str(v1)!r}, "--after", {str(v2)!r}]', {"FRONTIER_OFFLINE": "1"}),
        ):
            code = f"""
import socket, sys
import frontier.cli as cli

def _planted_diff(*args, **kwargs):
    socket.getaddrinfo("example.com", 80)

cli.run_claim_diff = _planted_diff
raise SystemExit(cli.main({argv_expr}))
"""
            env = {**os.environ, **extra_env}
            proc = _run_python(code, env=env)
            self.assertEqual(proc.returncode, 2, msg=f"{mode}: stdout={proc.stdout!r} stderr={proc.stderr!r}")
            self.assertIn("Offline audit hook blocked", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_cli_offline_strict_blocks_loopback_on_diff(self) -> None:
        v1 = REPO_ROOT / "examples" / "sla_walkback" / "v1_sla.md"
        v2 = REPO_ROOT / "examples" / "sla_walkback" / "v2_sla.md"
        code = f"""
import socket
import frontier.cli as cli

def _planted_loopback(*args, **kwargs):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))

cli.run_claim_diff = _planted_loopback
raise SystemExit(cli.main(["--offline", "diff", "--before", {str(v1)!r}, "--after", {str(v2)!r}]))
"""
        proc = _run_python(code)
        self.assertEqual(proc.returncode, 2, msg=f"stderr={proc.stderr!r}")
        self.assertIn("socket.bind", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_cli_offline_proof_passes_6_of_6(self) -> None:
        proc = _run_frontier("--offline", "proof", "--budget-sec", "30", "--json")
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["passed"], 6)
        self.assertEqual(report["total"], 6)
        self.assertTrue(report["offline_socket_block_verified"])

    def test_cli_offline_gauntlet_and_lazy_redteam(self) -> None:
        g_proc = _run_frontier("--offline", "gauntlet", "--json")
        self.assertEqual(g_proc.returncode, 0, msg=g_proc.stderr)
        self.assertTrue(json.loads(g_proc.stdout)["ok"])

        rt_before = _run_frontier("--offline", "redteam", "--json")
        self.assertEqual(rt_before.returncode, 0, msg=rt_before.stderr)
        rt_before_json = json.loads(rt_before.stdout)
        self.assertTrue(rt_before_json["ok"])
        self.assertIn("archived_trap_pack", rt_before_json)

        rt_after = _run_frontier("redteam", "--offline", "--json")
        self.assertEqual(rt_after.returncode, 0, msg=rt_after.stderr)
        rt_after_json = json.loads(rt_after.stdout)
        self.assertTrue(rt_after_json["ok"])
        self.assertIn("archived_trap_pack", rt_after_json)

    def test_cli_offline_lazy_verify_before_and_after(self) -> None:
        target = REPO_ROOT / "examples" / "showcase" / "08-dec4-live-bls-bet"
        p_before = _run_frontier("--offline", "verify", str(target), "--json")
        self.assertEqual(p_before.returncode, 0, msg=p_before.stderr)
        self.assertTrue(json.loads(p_before.stdout)["ok"])

        p_after = _run_frontier("verify", "--offline", str(target), "--json")
        self.assertEqual(p_after.returncode, 0, msg=p_after.stderr)
        self.assertTrue(json.loads(p_after.stdout)["ok"])

    def test_cli_offline_help_mentions_flag_and_check_falsifiers_accepts_flag(self) -> None:
        help_proc = _run_frontier("--help")
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("--offline", help_proc.stdout)

        # Passing --offline before or after check-falsifiers should not fail argparse on unknown --offline.
        with tempfile.TemporaryDirectory(prefix="eb-wd-offline-") as tmp:
            mem_dir = Path(tmp) / "memory"
            mem_dir.mkdir()
            p_cf = _run_frontier("--offline", "check-falsifiers", "--memory-dir", str(mem_dir), "--json")
            self.assertEqual(p_cf.returncode, 2, msg=p_cf.stdout + p_cf.stderr)
            self.assertIn("Specify at least one of", p_cf.stdout + p_cf.stderr)
            self.assertNotIn("unrecognized arguments: --offline", p_cf.stderr)


class TestSarifExport(unittest.TestCase):
    """Verify B1-2 redacted-by-default SARIF 2.1.0 export across diff, redline, spike, and recheck."""

    def test_diff_sarif_schema_and_default_redaction_blocks_secret_canaries(self) -> None:
        canaries = (
            "PROJECT_TITAN_SECRET_CANARY_99",
            "ACME_MERGER_CODEWORD_77",
            "CLINICAL_COHORT_OMEGA_42",
        )
        v1_text = (
            "# Confidential Addendum\n\n"
            f"The Provider shall notify {canaries[0]} before purging encrypted backup archives.\n\n"
            f"The {canaries[1]} indemnity escrow will release funds within 24 hours of closing.\n\n"
            f"All {canaries[2]} patient logs shall remain isolated in the primary vault.\n"
        )
        v2_text = (
            "# Confidential Addendum\n\n"
            f"The Provider may notify {canaries[0]} before purging encrypted backup archives.\n\n"
            f"The {canaries[1]} indemnity escrow will release funds within 30 days of closing.\n"
        )
        with tempfile.TemporaryDirectory(prefix="eb-sarif-diff-") as tmp:
            root = Path(tmp)
            v1_path = root / "v1_dpa.md"
            v2_path = root / "v2_dpa.md"
            sarif_redacted = root / "out_redacted.sarif"
            sarif_full = root / "out_full.sarif"
            v1_path.write_text(v1_text, encoding="utf-8")
            v2_path.write_text(v2_text, encoding="utf-8")

            proc = _run_frontier(
                "--offline",
                "diff",
                "--before",
                str(v1_path),
                "--after",
                str(v2_path),
                "--sarif",
                str(sarif_redacted),
                "--strict",
                "--json",
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stderr)
            diff_report = json.loads(proc.stdout)
            self.assertEqual(diff_report["sarif_path"], str(sarif_redacted.resolve()))

            raw_sarif_text = sarif_redacted.read_text(encoding="utf-8")
            for canary in canaries:
                self.assertNotIn(canary, raw_sarif_text, f"Canary {canary!r} leaked into redacted SARIF!")

            doc = json.loads(raw_sarif_text)
            run = _assert_valid_sarif_structure(self, doc)
            self.assertTrue(run["properties"]["excerpt_redacted"])
            self.assertEqual(run["properties"]["artifact_sha256"], diff_report["after_sha256"])

            rule_ids = {r["ruleId"] for r in run["results"]}
            self.assertIn("SILENT_WALKBACK", rule_ids)
            self.assertIn("MAGNITUDE_SHIFT", rule_ids)
            self.assertIn("DROPPED_COMMITMENT", rule_ids)
            for res in run["results"]:
                self.assertEqual(res["level"], "error")
                self.assertTrue(res["properties"]["excerpt_redacted"])
                self.assertEqual(res["properties"]["artifact_sha256"], diff_report["after_sha256"])
                self.assertIn("excerpt redacted; pass --sarif-include-excerpts", res["message"]["text"])
                self.assertNotIn("v1_clause", res["properties"])
                self.assertNotIn("v2_clause", res["properties"])

            # Now opt in with --sarif-include-excerpts and confirm excerpts are present.
            proc_full = _run_frontier(
                "diff",
                "--offline",
                "--before",
                str(v1_path),
                "--after",
                str(v2_path),
                "--sarif",
                str(sarif_full),
                "--sarif-include-excerpts",
                "--json",
            )
            self.assertEqual(proc_full.returncode, 0, msg=proc_full.stderr)
            full_text = sarif_full.read_text(encoding="utf-8")
            full_doc = json.loads(full_text)
            full_run = _assert_valid_sarif_structure(self, full_doc)
            self.assertFalse(full_run["properties"]["excerpt_redacted"])
            self.assertIn(canaries[0], full_text)
            for res in full_run["results"]:
                self.assertFalse(res["properties"]["excerpt_redacted"])
                self.assertIn("v1_clause", res["properties"])
                self.assertIn("v2_clause", res["properties"])

    def test_diff_git_with_sarif_uses_repo_relative_uri(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-sarif-git-") as tmp:
            repo = Path(tmp) / "repo"
            out_sarif = Path(tmp) / "git_diff.sarif"
            repo.mkdir()
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=git_env)
            policy = repo / "docs" / "sla.md"
            policy.parent.mkdir(parents=True)
            policy.write_text(
                "The Provider shall notify TOP_SECRET_CLIENT_X within 24 hours of a breach.\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "docs/sla.md"], check=True, env=git_env)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "v1"], check=True, env=git_env)
            policy.write_text(
                "The Provider may notify TOP_SECRET_CLIENT_X within 30 days of a breach.\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-am", "v2"], check=True, env=git_env)

            proc = _run_frontier(
                "--offline",
                "diff",
                "--git",
                "HEAD~1..HEAD",
                "docs/sla.md",
                "--repo",
                str(repo),
                "--sarif",
                str(out_sarif),
                "--strict",
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stderr)
            raw = out_sarif.read_text(encoding="utf-8")
            self.assertNotIn("TOP_SECRET_CLIENT_X", raw)
            doc = json.loads(raw)
            run = _assert_valid_sarif_structure(self, doc)
            self.assertEqual(run["properties"]["git_range"], "HEAD~1..HEAD")
            self.assertEqual(
                run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                "docs/sla.md",
            )

    def test_redline_and_spike_sarif_redacted_by_default_and_opt_in(self) -> None:
        canary_quote = "RESTRICTED_MNA_BOARD_MEMO_ZETA_88"
        canary_body = "CONFIDENTIAL_TRIAL_ARM_SIGMA_55"
        with tempfile.TemporaryDirectory(prefix="eb-sarif-redline-") as tmp:
            root = Path(tmp)
            receipts = root / "receipts"
            receipts.mkdir()
            (receipts / "filing.txt").write_text(
                f"Official filing for {canary_body} confirmed revenue of $120 million in Q3 2026.\n"
                f"Board guidance stated that {canary_quote} remains subject to mandatory independent audit.\n",
                encoding="utf-8",
            )
            draft = root / "memo.md"
            draft.write_text(
                "# Internal Briefing\n\n"
                f"Every single unit in {canary_body} saw revenue reach $190 million in Q3 2026 [S001].\n\n"
                f'The board confirmed that "{canary_quote} remains subject to optional cursory review" [S001].\n',
                encoding="utf-8",
            )
            redline_sarif = root / "redline.sarif"
            spike_sarif = root / "spike.sarif"
            spike_full = root / "spike_full.sarif"

            p_redline = _run_frontier(
                "--offline",
                "redline",
                str(draft),
                "--receipts",
                str(receipts),
                "--sarif",
                str(redline_sarif),
                "--json",
            )
            self.assertEqual(p_redline.returncode, 0, msg=p_redline.stderr)
            rep = json.loads(p_redline.stdout)
            self.assertGreaterEqual(len(rep["findings"]), 2)
            raw_redline = redline_sarif.read_text(encoding="utf-8")
            self.assertNotIn(canary_quote, raw_redline)
            self.assertNotIn(canary_body, raw_redline)
            run = _assert_valid_sarif_structure(self, json.loads(raw_redline))
            self.assertEqual(run["properties"]["command"], "redline")
            self.assertEqual(run["properties"]["artifact_sha256"], rep["draft_sha256"])
            self.assertTrue(run["properties"]["excerpt_redacted"])

            p_spike = _run_frontier(
                "spike",
                "--offline",
                str(draft),
                "--receipts",
                str(receipts),
                "--sarif",
                str(spike_sarif),
                "--json",
            )
            self.assertEqual(p_spike.returncode, 1, msg=p_spike.stderr)
            raw_spike = spike_sarif.read_text(encoding="utf-8")
            self.assertNotIn(canary_quote, raw_spike)
            self.assertNotIn(canary_body, raw_spike)
            spike_run = _assert_valid_sarif_structure(self, json.loads(raw_spike))
            self.assertEqual(spike_run["properties"]["command"], "spike")
            self.assertTrue(spike_run["properties"]["excerpt_redacted"])

            p_full = _run_frontier(
                "spike",
                str(draft),
                "--receipts",
                str(receipts),
                "--sarif",
                str(spike_full),
                "--sarif-include-excerpts",
                "--report-only",
                "--json",
            )
            self.assertEqual(p_full.returncode, 0, msg=p_full.stderr)
            full_raw = spike_full.read_text(encoding="utf-8")
            full_run = _assert_valid_sarif_structure(self, json.loads(full_raw))
            self.assertFalse(full_run["properties"]["excerpt_redacted"])
            self.assertTrue(canary_quote in full_raw or canary_body in full_raw)

    def test_recheck_sarif_redacted_by_default_and_opt_in(self) -> None:
        canary = "SECRET_DEAL_ESCROW_KILO_44"
        with tempfile.TemporaryDirectory(prefix="eb-sarif-recheck-") as tmp:
            root = Path(tmp)
            v1_receipts = root / "r1"
            v2_receipts = root / "r2"
            v1_receipts.mkdir()
            v2_receipts.mkdir()
            (v1_receipts / "filing.txt").write_text(
                "# Quarterly Operating Filing (Q3 2026)\n"
                "Issuer: Northstar Industrial Holdings\n"
                "Document-ID: Q3-2026-FILING-001\n\n"
                f"Consolidated {canary} operating margin rose +4.2% in Q3 2026 across all regional plants.\n"
                "Capital expenditures stayed within the previously approved $85 million annual envelope.\n"
                "Liquidity reserves remained above covenant thresholds throughout the reporting quarter.\n",
                encoding="utf-8",
            )
            (v2_receipts / "filing.txt").write_text(
                "# Quarterly Operating Filing — Restated (Q3 2026)\n"
                "Issuer: Northstar Industrial Holdings\n"
                "Document-ID: Q3-2026-FILING-002\n\n"
                f"Consolidated {canary} operating margin fell -2.8% in Q3 2026 across all regional plants.\n"
                "Capital expenditures stayed within the previously approved $85 million annual envelope.\n"
                "Liquidity reserves remained above covenant thresholds throughout the reporting quarter.\n",
                encoding="utf-8",
            )
            draft = root / "memo.md"
            draft.write_text(
                "# Executive Investment Note\n\n"
                "Our desk reviewed the third-quarter industrial filing ahead of Monday's committee vote.\n\n"
                f"The filing reports that {canary} operating margin rose +4.2% in Q3 2026 [S001].\n",
                encoding="utf-8",
            )
            lock_path = root / "draft.claims.lock"
            p_lock = _run_frontier(
                "--offline", "redline", str(draft), "--receipts", str(v1_receipts), "--lock", str(lock_path), "--json"
            )
            self.assertEqual(p_lock.returncode, 0, msg=p_lock.stderr)
            lock_rep = json.loads(p_lock.stdout)
            self.assertGreaterEqual(lock_rep["locked_claims_count"], 1, msg=str(lock_rep))

            sarif_redacted = root / "recheck_redacted.sarif"
            sarif_full = root / "recheck_full.sarif"
            p_rec = _run_frontier(
                "--offline",
                "redline",
                "--recheck",
                str(v2_receipts),
                "--lock",
                str(lock_path),
                "--sarif",
                str(sarif_redacted),
                "--json",
            )
            self.assertEqual(p_rec.returncode, 1, msg=p_rec.stderr)
            raw = sarif_redacted.read_text(encoding="utf-8")
            self.assertNotIn(canary, raw)
            run = _assert_valid_sarif_structure(self, json.loads(raw))
            self.assertEqual(run["properties"]["command"], "redline-recheck")
            self.assertTrue(run["properties"]["excerpt_redacted"])
            self.assertGreaterEqual(len(run["results"]), 1)
            self.assertIn("SIGN_FLIP", {r["ruleId"] for r in run["results"]})

            p_rec_full = _run_frontier(
                "--offline",
                "redline",
                "--recheck",
                str(v2_receipts),
                "--lock",
                str(lock_path),
                "--sarif",
                str(sarif_full),
                "--sarif-include-excerpts",
                "--json",
            )
            self.assertEqual(p_rec_full.returncode, 1, msg=p_rec_full.stderr)
            full_raw = sarif_full.read_text(encoding="utf-8")
            self.assertIn(canary, full_raw)
            full_run = _assert_valid_sarif_structure(self, json.loads(full_raw))
            self.assertFalse(full_run["properties"]["excerpt_redacted"])

    def test_sarif_include_excerpts_without_sarif_fails_with_exit_2(self) -> None:
        v1 = REPO_ROOT / "examples" / "sla_walkback" / "v1_sla.md"
        v2 = REPO_ROOT / "examples" / "sla_walkback" / "v2_sla.md"
        p1 = _run_frontier("diff", "--before", str(v1), "--after", str(v2), "--sarif-include-excerpts")
        self.assertEqual(p1.returncode, 2)
        self.assertIn("--sarif-include-excerpts requires --sarif", p1.stderr)

        p2 = _run_frontier("redline", str(v1), "--sarif-include-excerpts")
        self.assertEqual(p2.returncode, 2)
        self.assertIn("--sarif-include-excerpts requires --sarif", p2.stderr)

    def test_sarif_clean_diff_writes_valid_empty_results(self) -> None:
        v1 = REPO_ROOT / "examples" / "sla_walkback" / "v1_sla.md"
        with tempfile.TemporaryDirectory(prefix="eb-sarif-clean-") as tmp:
            out_sarif = Path(tmp) / "clean.sarif"
            proc = _run_frontier(
                "--offline", "diff", "--before", str(v1), "--after", str(v1), "--sarif", str(out_sarif), "--strict"
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            doc = json.loads(out_sarif.read_text(encoding="utf-8"))
            run = _assert_valid_sarif_structure(self, doc)
            self.assertEqual(run["results"], [])
            self.assertEqual(run["tool"]["driver"]["rules"], [])
            self.assertTrue(run["properties"]["ok"])

    def test_sarif_helpers_level_mapping_uri_normalization_and_defined_term_redaction(self) -> None:
        self.assertEqual(map_sarif_level("critical"), "error")
        self.assertEqual(map_sarif_level("high"), "error")
        self.assertEqual(map_sarif_level("hard_block"), "error")
        self.assertEqual(map_sarif_level("medium"), "warning")
        self.assertEqual(map_sarif_level("warn"), "warning")
        self.assertEqual(map_sarif_level("low"), "note")
        self.assertEqual(map_sarif_level("info"), "note")

        self.assertEqual(normalize_artifact_uri("/nonexistent/secret/client/dpa.md"), "dpa.md")
        self.assertEqual(normalize_artifact_uri("docs/my sla.md"), "docs/my%20sla.md")

        synthetic_report = {
            "ok": False,
            "before_sha256": "a" * 64,
            "after_sha256": "b" * 64,
            "after_name": "v2_dpa.md",
            "silent_issue_count": 1,
            "changes": [
                {
                    "category": "EFFECTIVE_CHANGE_VIA_DEFINITION",
                    "severity": "high",
                    "v1_line": 22,
                    "v2_line": 24,
                    "v1_clause": "Provider shall never train on SECRET_PROJECT_OBSIDIAN_DATA.",
                    "v2_clause": "Provider shall never train on SECRET_PROJECT_OBSIDIAN_DATA.",
                    "summary": "Defined term 'SECRET_PROJECT_OBSIDIAN_DATA' narrowed at L4.",
                    "details": {
                        "defined_term": "SECRET_PROJECT_OBSIDIAN_DATA",
                        "definition_v2_line": 4,
                    },
                }
            ],
        }
        doc = build_diff_sarif(synthetic_report, include_excerpts=False)
        raw = json.dumps(doc)
        self.assertNotIn("SECRET_PROJECT_OBSIDIAN_DATA", raw)
        run = _assert_valid_sarif_structure(self, doc)
        self.assertEqual(run["results"][0]["ruleId"], "EFFECTIVE_CHANGE_VIA_DEFINITION")
        self.assertIn("definition at L4", run["results"][0]["message"]["text"])

        advisory_report = {
            "ok": True,
            "tier": 2,
            "draft_name": "audit.md",
            "draft_sha256": "c" * 64,
            "findings": [],
            "advisories": [
                {
                    "kind": "UNIVERSAL_NEGATIVE_UNVERIFIABLE",
                    "severity": "info",
                    "line_no": 9,
                    "excerpt": "SECRET_AGENCY_X never issued a waiver.",
                    "message": "Absence across 2 receipts does not verify SECRET_AGENCY_X claim.",
                    "suggestion": "Scope to inspected corpus.",
                    "details": {"cue": "never"},
                }
            ],
        }
        adv_doc = build_redline_sarif(advisory_report, include_excerpts=False)
        adv_raw = json.dumps(adv_doc)
        self.assertNotIn("SECRET_AGENCY_X", adv_raw)
        adv_run = _assert_valid_sarif_structure(self, adv_doc)
        self.assertEqual(len(adv_run["results"]), 1)
        self.assertEqual(adv_run["results"][0]["ruleId"], "UNIVERSAL_NEGATIVE_UNVERIFIABLE")
        self.assertEqual(adv_run["results"][0]["level"], "note")
        self.assertTrue(adv_run["results"][0]["properties"]["advisory"])
        self.assertEqual(
            adv_run["tool"]["driver"]["informationUri"],
            "https://github.com/ZimnyCreative/Editorial-Beast",
        )

    def test_cross_slice_offline_dpa_diff_and_universal_negatives_cli_sarif(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-m185-xslice-") as tmp:
            td = Path(tmp)
            dpa_sarif = td / "dpa.sarif"
            proc = _run_frontier(
                "--offline",
                "diff",
                "--before",
                "examples/dpa_defined_term_walkback/v1_dpa.md",
                "--after",
                "examples/dpa_defined_term_walkback/v2_dpa.md",
                "--sarif",
                str(dpa_sarif),
                "--strict",
                "--json",
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["silent_issue_count"], 3)
            self.assertTrue(payload["coverage"]["coverage_complete"])

            sarif_doc = json.loads(dpa_sarif.read_text(encoding="utf-8"))
            raw_sarif = json.dumps(sarif_doc)
            self.assertNotIn("Customer Data", raw_sarif)
            self.assertNotIn("API prompts", raw_sarif)
            run = _assert_valid_sarif_structure(self, sarif_doc)
            self.assertEqual(
                run["tool"]["driver"]["informationUri"],
                "https://github.com/ZimnyCreative/Editorial-Beast",
            )
            self.assertEqual(len(run["results"]), 3)
            self.assertTrue(all(r["ruleId"] == "EFFECTIVE_CHANGE_VIA_DEFINITION" for r in run["results"]))
            self.assertEqual(run["properties"]["coverage"]["defined_terms_changed"], 1)

            receipts = td / "receipts"
            receipts.mkdir()
            (receipts / "filing.txt").write_text("Quarterly uptime reached 99.95% in Q3.\n", encoding="utf-8")
            draft = td / "draft.md"
            draft.write_text(
                "SECRET_CANARY_CORP never issued a waiver and found zero instances of non-compliance.\n",
                encoding="utf-8",
            )
            redline_sarif = td / "redline.sarif"
            rproc = _run_frontier(
                "--offline",
                "redline",
                str(draft),
                "--receipts",
                str(receipts),
                "--check-universal-negatives",
                "--sarif",
                str(redline_sarif),
                "--strict",
                "--json",
            )
            self.assertEqual(rproc.returncode, 1, msg=rproc.stderr)
            rpayload = json.loads(rproc.stdout)
            self.assertTrue(any(f["kind"] == "UNIVERSAL_NEGATIVE_UNVERIFIABLE" for f in rpayload["findings"]))
            rsarif = json.loads(redline_sarif.read_text(encoding="utf-8"))
            self.assertNotIn("SECRET_CANARY_CORP", json.dumps(rsarif))
            rrun = _assert_valid_sarif_structure(self, rsarif)
            uni_results = [r for r in rrun["results"] if r["ruleId"] == "UNIVERSAL_NEGATIVE_UNVERIFIABLE"]
            self.assertEqual(len(uni_results), 1, msg=f"Duplicate SARIF results for promoted advisory: {uni_results}")
            self.assertIn("coverage", rrun["properties"])

    def test_recheck_sarif_reports_draft_line_no_not_receipt_line_start(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-m185-recheck-line-") as tmp:
            td = Path(tmp)
            r1 = td / "r1"
            r2 = td / "r2"
            r1.mkdir()
            r2.mkdir()
            (r1 / "filing.txt").write_text(
                "Header line 1\nHeader line 2\nHeader line 3\nHeader line 4\nPayrolls rose by 120,000 jobs in July.\n",
                encoding="utf-8",
            )
            (r2 / "filing.txt").write_text(
                "Header line 1\nHeader line 2\nHeader line 3\nHeader line 4\nPayrolls fell by -40,000 jobs in July.\n",
                encoding="utf-8",
            )
            draft = td / "draft.md"
            draft.write_text("\n" * 39 + "Payrolls rose by 120,000 jobs in July [S001:L5].\n", encoding="utf-8")
            lock_path = td / "draft.claims.lock"
            p1 = _run_frontier("--offline", "redline", str(draft), "--receipts", str(r1), "--lock", str(lock_path), "--json")
            self.assertEqual(p1.returncode, 0, msg=p1.stderr)
            sarif_path = td / "recheck.sarif"
            p2 = _run_frontier(
                "--offline",
                "redline",
                "--recheck",
                str(r2),
                "--lock",
                str(lock_path),
                "--sarif",
                str(sarif_path),
                "--json",
            )
            self.assertEqual(p2.returncode, 1, msg=p2.stderr)
            doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            run = _assert_valid_sarif_structure(self, doc)
            self.assertGreaterEqual(len(run["results"]), 1)
            self.assertEqual(run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 40)

    def test_offline_doctor_and_watchdog_and_declined_hook_fail_closed(self) -> None:
        doc_proc = _run_frontier("--offline", "doctor", "--json")
        self.assertEqual(doc_proc.returncode, 0, msg=doc_proc.stderr)
        doc_payload = json.loads(doc_proc.stdout)
        self.assertTrue(doc_payload["python"]["ok"])
        for info in doc_payload["local_backends"].values():
            self.assertFalse(info["reachable"])
            self.assertIn("--offline", info.get("note", ""))

        wd_code = """
import socket
from unittest.mock import patch
from frontier.cli import main

def _planted(*args, **kwargs):
    socket.getaddrinfo("example.com", 443)

with patch("frontier.watchdog.run_check_falsifiers", side_effect=_planted):
    raise SystemExit(main(["--offline", "check-falsifiers", "--memory-dir", ".", "--feed-dir", ".", "--json"]))
"""
        wd_proc = _run_python(wd_code)
        self.assertEqual(wd_proc.returncode, 2, msg=f"stdout={wd_proc.stdout}\nstderr={wd_proc.stderr}")

        decline_code = """
import sys
from frontier.safety.offline import (
    OfflineNetworkBlockedError,
    install_offline_audit_hook,
    is_offline_hook_installed,
)

def _decliner(event, args):
    if event == "sys.addaudithook":
        raise RuntimeError("declined")

sys.addaudithook(_decliner)
try:
    install_offline_audit_hook()
except OfflineNetworkBlockedError:
    assert not is_offline_hook_installed(), "Hook must not report installed when registration was declined"
    raise SystemExit(0)
raise SystemExit(1)
"""
        dec_proc = _run_python(decline_code)
        self.assertEqual(dec_proc.returncode, 0, msg=f"stdout={dec_proc.stdout}\nstderr={dec_proc.stderr}")

        keenable_code = """
from frontier.research.airlock import KeenableAirlockBackend, SearchQuery, UserQuery
from frontier.safety.offline import OfflineNetworkBlockedError, install_offline_audit_hook

install_offline_audit_hook(allow_loopback=False)
backend = KeenableAirlockBackend(api_key="", env={}, allow_public_fallback=True)
try:
    backend.search(SearchQuery(query=UserQuery("federal reserve payroll revision"), max_results=1))
except OfflineNetworkBlockedError:
    raise SystemExit(0)
raise SystemExit(1)
"""
        k_proc = _run_python(keenable_code)
        self.assertEqual(k_proc.returncode, 0, msg=f"stdout={k_proc.stdout}\nstderr={k_proc.stderr}")


if __name__ == "__main__":
    unittest.main()
