"""Light hardening tests for scripts/*.py and scripts/*.sh."""
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))


def test_dq_escape_blocks_shell_injection():
    import render_demo_video as r

    out = r._dq_escape('/a b/$(x)`y`"z\\')
    assert out == '/a b/\\$(x)\\`y\\`\\"z\\\\'
    probe = subprocess.run(["bash", "-c", f'v="{out}"; printf %s "$v"'], capture_output=True, text=True, check=True)
    assert probe.stdout == '/a b/$(x)`y`"z\\'


def test_run_demo_sh_is_strict_and_parses():
    sh = SCRIPTS / "run_demo.sh"
    assert "set -euo pipefail" in sh.read_text(encoding="utf-8")
    subprocess.run(["bash", "-n", str(sh)], check=True)


def test_generated_plan_header_is_strict():
    import render_demo_video as r

    src = Path(r.__file__).read_text(encoding="utf-8")
    assert '"set -euo pipefail"' in src
