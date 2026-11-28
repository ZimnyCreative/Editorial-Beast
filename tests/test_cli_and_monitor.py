import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from frontier.cli import main

CORPUS = Path(__file__).resolve().parents[1] / "examples" / "corpus"


class CliTests(unittest.TestCase):
    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(map(str, args)))
        return code, out.getvalue(), err.getvalue()

    def test_local_run_operator_commands_and_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / "state"
            code, out, err = self.invoke("run", "--corpus", CORPUS, "--backend", "mock",
                                         "--state-dir", state, "--output-dir", root / "output",
                                         "--traces-dir", root / "traces", "--run-id", "cli", "--json")
            self.assertEqual(code, 0, err)
            result = json.loads(out)
            trace = Path(result["trace_path"])
            self.assertEqual(json.loads(self.invoke("status", "--state-dir", state, "--json")[1])
                             ["status"], "COMPLETED")
            code, out, err = self.invoke("verify-audit", trace, "--json")
            self.assertEqual(code, 0, err)
            self.assertGreater(json.loads(out)["entries"], 0)
            self.assertEqual(self.invoke("verify-audit", root / "missing.jsonl")[0], 1)
            packet = Path(result["output_dir"])
            self.assertEqual(self.invoke("verify-packet", packet)[0], 0)
            for name in ("draft.md", "evidence_packet.json"):
                artifact = packet / name
                pristine = artifact.read_bytes()
                artifact.write_bytes(pristine + b"edited")
                self.assertEqual(self.invoke("verify-packet", packet)[0], 1)
                artifact.write_bytes(pristine)
            receipt_path = packet / "receipt.json"
            original_receipt = receipt_path.read_bytes()
            forged = json.loads(original_receipt)
            edited = b"An edited essay"
            draft = packet / "draft.md"
            original_draft = draft.read_bytes()
            draft.write_bytes(edited)
            forged["artifact_hashes"]["draft.md"] = hashlib.sha256(edited).hexdigest()
            receipt_path.write_text(json.dumps(forged))
            self.assertEqual(self.invoke("verify-packet", packet)[0], 1)
            draft.write_bytes(original_draft)
            receipt_path.write_bytes(original_receipt)
            self.assertEqual(self.invoke("kill", "--reason", "demo halt", "--state-dir", state)[0], 0)
            self.assertTrue((state / "KILL_SWITCH").exists())
            self.assertIn("TRIPPED", self.invoke("status", "--state-dir", state)[1])
            self.assertEqual(self.invoke("resume", "--clear", "--state-dir", state)[0], 0)
            self.assertFalse((state / "KILL_SWITCH").exists())
            trace.write_bytes(trace.read_bytes() + b"{}\n")
            self.assertEqual(self.invoke("verify-audit", trace)[0], 1)
            self.assertEqual(self.invoke("verify-packet", packet)[0], 1)
