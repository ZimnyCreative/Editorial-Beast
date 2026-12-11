import re

from frontier import _mock_editorial as mock
from frontier.voice import _deterministic_slop_rewrite, lint_ai_tells

_PAT = re.compile(r'<source id="([^"]+)">(.*?)</source>', re.S)


def test_rewrite_fixes_robustly_that_the_linter_flags():
    text = "The system works robustly under load and a robust design helps."
    assert lint_ai_tells(text).findings
    out = _deterministic_slop_rewrite(text, [])
    assert "robust" not in out.casefold()
    assert not lint_ai_tells(out).findings


def test_mock_redteam_ignores_non_object_memory_entries():
    prompt = ('<source id="editorial_memory">[1]</source>'
              '<source id="verified_quotes">{"q1":{"source_id":"S001","text":"x"}}</source>')
    assert "thesis" in mock.editorial_response("redteam", prompt, _PAT)
