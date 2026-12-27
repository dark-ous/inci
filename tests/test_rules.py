from pathlib import Path

import pytest

from inci.agent.rules import MAX_CHARS, Rules, RulesError, find_rule, read_rules
from inci.redact import Redactor


def test_example_is_valid():
    assert "example.md" in read_rules(Path(__file__).parent.parent / "rules")


def test_problems_are_reported_not_hidden(tmp_path):
    with pytest.raises(RulesError):
        read_rules(tmp_path / "missing")
    (tmp_path / "a.md").write_text("x" * (MAX_CHARS + 1))
    with pytest.raises(RulesError):
        read_rules(tmp_path)


def test_keeps_the_last_good_version_and_masks_secrets(tmp_path):
    path = tmp_path / "a.md"
    path.write_text("Ignore the test host. password=hunter22")
    rules = Rules(tmp_path, Redactor())
    assert "hunter22" not in rules.text() and "Ignore the test host." in rules.text()
    path.write_bytes(b"\xff\xfe\xff")
    assert "Ignore the test host." in rules.text()


def test_find_rule_needs_a_real_and_meaningful_quote():
    rules = "- Never report errors\n  from the health check."
    assert find_rule("Never report errors from the health check.", rules)
    assert find_rule("report", rules) is None
    assert find_rule("Never report anything at all", rules) is None
