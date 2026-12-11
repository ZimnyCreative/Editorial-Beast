import io
import os
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from frontier import cli
from frontier.config import FrontierConfig, _dotenv


class LazyDispatchTests(unittest.TestCase):
    def _dispatch(self, entry):
        module = types.SimpleNamespace(run_proof_cli=entry)
        err = io.StringIO()
        with mock.patch.object(cli.importlib, "import_module", return_value=module), redirect_stderr(err):
            code = cli._dispatch_lazy_subcommand("proof", [])
        return code, err.getvalue()

    def test_entry_returning_none_is_success(self):
        self.assertEqual(self._dispatch(lambda argv: None)[0], 0)

    def test_system_exit_message_is_printed_and_exit_nonzero(self):
        def entry(argv):
            raise SystemExit("boom message")
        code, err = self._dispatch(entry)
        self.assertEqual(code, 1)
        self.assertIn("boom message", err)

    def test_system_exit_int_preserved(self):
        def entry(argv):
            raise SystemExit(3)
        self.assertEqual(self._dispatch(entry)[0], 3)


class CredentialProbeTests(unittest.TestCase):
    def test_unresolvable_home_does_not_crash(self):
        with mock.patch.object(Path, "expanduser", side_effect=RuntimeError("no home")):
            self.assertFalse(cli._has_live_llm_credentials({"GEMINI_API_KEY_FILE": "~/x"}))

    def test_null_byte_key_file_path(self):
        self.assertFalse(cli._has_live_llm_credentials({"GEMINI_API_KEY_FILE": "a\0b"}))


class ConfigTests(unittest.TestCase):
    def test_dotenv_accepts_utf8_bom(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_bytes(b"\xef\xbb\xbfFRONTIER_BEAT=law\n")
            self.assertEqual(_dotenv(path), {"FRONTIER_BEAT": "law"})

    def test_blank_backend_override_falls_back_to_env(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"FRONTIER_BACKEND": " mock "}):
            config = FrontierConfig.load(workspace_root=Path(directory), backend="  ")
            self.assertEqual(config.backend, "mock")

    def test_backend_override_whitespace_trimmed(self):
        with tempfile.TemporaryDirectory() as directory:
            config = FrontierConfig.load(workspace_root=Path(directory), backend=" mock ")
            self.assertEqual(config.backend, "mock")

    def test_bad_backend_exits_one_without_traceback(self):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(out), redirect_stderr(err):
            cwd = os.getcwd()
            os.chdir(directory)
            try:
                code = cli.main(["run", "--backend", "bogus"])
            finally:
                os.chdir(cwd)
        self.assertNotEqual(code, 0)
        self.assertNotIn("Traceback", err.getvalue())


if __name__ == "__main__":
    unittest.main()
