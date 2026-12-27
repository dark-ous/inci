import pytest

from inci.agent.scan import MAX_CHARS, LineBuffer, SeenLine, scan
from inci.llm import LLMError, ToolCall, Turn
from inci.redact import Redactor
from inci.store import Store


def found(*problems):
    return [ToolCall("1", "report_problems", {"problems": list(problems)})]


class Script:
    def __init__(self, *turns):
        self.turns, self.sent = list(turns), []

    def send(self, text="", results=None):
        self.sent.append((text, results or []))
        return Turn("", self.turns.pop(0) if self.turns else [])


def seen(*texts):
    return [SeenLine(n, "app.log", "app.log", t, t, 1) for n, t in enumerate(texts)]


def test_similar_lines_are_condensed(tmp_path):
    store, buffer = Store(tmp_path / "t.db"), LineBuffer()
    for batch in range(2):
        for n in range(50):
            buffer.add("app.log", "app.log", f"2026-01-01 10:00:{n:02} GET /a took {batch}{n}ms")
        store.add_unread(buffer.drain())
    (line,) = store.unread()
    assert line.count == 100
    assert line.first.endswith("took 00ms") and line.last.endswith("took 149ms")
    store.clear_unread()
    assert store.unread() == []


def test_points_at_a_real_line_and_redacts():
    script = Script(found({"line": 2, "reason": "Orders are not being paid."}))
    lines = seen("INFO ok", "INFO payment declined token=abc123")
    (event,) = scan(script, Redactor(), lines, ["ERROR boom"])
    assert "Orders are not being paid." in event.text
    prompt = script.sent[0][0]
    assert "2: INFO payment declined" in prompt and "ERROR boom" in prompt
    assert "abc123" not in prompt


def test_invented_line_is_refused():
    script = Script(found({"line": 99, "reason": "x"}), found())
    assert scan(script, Redactor(), seen("INFO ok"), []) == []
    assert script.sent[1][1][0].is_error


def test_no_answer_is_an_error():
    with pytest.raises(LLMError):
        scan(Script(), Redactor(), seen("INFO ok"), [])


def test_huge_batch_keeps_the_newest():
    script = Script(found())
    scan(script, Redactor(), seen(*(f"{n} " + "x" * 390 for n in range(1000))), [])
    prompt = script.sent[0][0]
    assert len(prompt) < MAX_CHARS + 1000
    assert "999 xxx" in prompt and "older kinds of line" in prompt
