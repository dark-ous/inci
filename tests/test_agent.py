import pytest

from inci.agent.investigate import SUBMIT, SYSTEM, _briefing, investigate, tool_specs
from inci.agent.tools import Toolbox
from inci.llm import LLMError, ToolCall, Turn
from inci.redact import Redactor
from inci.sources.detector import make_event
from inci.store import Store


def report(**changes):
    values = {
        "title": "Orders table is missing",
        "category": "database",
        "root_cause": "The migration never ran.",
        "confidence": "high",
        "evidence": [{"source": "app.log", "quote": "no such table: orders"}],
        "suggested_fix": "Run the migration.",
    }
    return ToolCall("r", "submit_report", values | changes)


class Script:
    """A model that plays back fixed turns."""

    def __init__(self, *turns):
        self.turns = list(turns)
        self.sent = []

    def send(self, text="", results=None):
        self.sent.append((text, results or []))
        return Turn("", self.turns.pop(0) if self.turns else [], 10, 1)


@pytest.fixture
def run(tmp_path, make_settings):
    log = tmp_path / "app.log"
    log.write_text("INFO deploy started\nERROR no such table: orders\n")
    store = Store(tmp_path / "t.db")
    event = make_event(str(log), ["ERROR no such table: orders password=hunter22"])
    incident = store.get(store.record(event, 60)[0])
    toolbox = Toolbox(make_settings(), lambda: [str(log)], Redactor())

    def go(script, max_steps=5, previous=()):
        return investigate(script, toolbox, Redactor(), incident, list(previous), max_steps)

    go.log, go.incident, go.toolbox = str(log), incident, toolbox
    return go


def test_uses_tools_then_reports(run):
    read = ToolCall("1", "read_log", {"path": run.log})
    quote = [{"source": "app.log", "quote": "INFO  deploy started"}]
    script = Script([read], [report(evidence=quote)])
    diagnosis = run(script)
    assert diagnosis.report.confidence == "high" and len(diagnosis.report.evidence) == 1
    assert (diagnosis.steps, diagnosis.input_tokens) == (2, 20)
    assert "deploy started" in script.sent[1][1][0].output
    assert "hunter22" not in script.sent[0][0]


def test_invented_evidence_is_challenged_then_dropped(run):
    fake = report(evidence=[{"source": "x", "quote": "disk is full"}])
    script = Script([fake], [fake])
    diagnosis = run(script)
    assert script.sent[1][1][0].is_error
    assert diagnosis.report.evidence == [] and diagnosis.report.confidence == "low"


def test_invalid_report_can_be_corrected(run):
    script = Script([report(category="gremlins")], [report()])
    assert run(script).report.category == "database"


def test_gives_up_after_the_step_limit(run):
    script = Script()
    with pytest.raises(LLMError, match="3 steps"):
        run(script, max_steps=3)
    assert "last turn" in script.sent[2][0]
    assert "last turn" not in script.sent[1][0]


def test_every_call_gets_a_result(run):
    calls = [ToolCall("1", "read_log", {"path": run.log}), ToolCall("2", "nope", {})]
    script = Script(calls, [report()])
    run(script)
    assert [r.call.id for r in script.sent[1][1]] == ["1", "2"]


def test_past_diagnosis_is_offered(run):
    from dataclasses import replace

    old = replace(run.incident, result={"report": report().arguments})
    script = Script([report()])
    run(script, previous=[old])
    assert "The migration never ran." in script.sent[0][0]


def test_schemas_use_only_portable_keywords(run):
    def keys(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "properties":
                    for child in value.values():
                        yield from keys(child)
                else:
                    yield key
                    yield from keys(value)
        elif isinstance(node, list):
            for item in node:
                yield from keys(item)

    specs = tool_specs(run.toolbox)
    assert specs[-1] is SUBMIT
    used = {key for spec in specs for key in keys(spec.schema)}
    assert used <= {"type", "description", "enum", "items", "required"}


def test_gives_up_when_it_takes_too_long(run, monkeypatch):
    monkeypatch.setattr("inci.agent.investigate.MAX_SECONDS", -1)
    with pytest.raises(LLMError, match="seconds"):
        run(Script([report()]))


def test_the_briefing_says_if_the_error_is_new(run):
    from dataclasses import replace

    text = _briefing(run.incident, [])
    assert "FIRST SEEN" in text and "REGRESSION" not in text and "Other errors" not in text
    text = _briefing(replace(run.incident, earlier=2, last_before=1_700_000_000.0), [])
    assert "REGRESSION" in text and "2023-11-14 22:13:20 UTC" in text and "FIRST SEEN" not in text


def test_other_errors_are_context_and_can_be_quoted(run):
    from dataclasses import replace

    other = replace(run.incident, id=9, signature="pool is closed password=hunter22")
    quote = [{"source": "app.log", "quote": "cache is gone"}]
    script = Script([report(evidence=quote)])
    incident = replace(run.incident, grouped=("#9 " + other.signature, "#10 cache is gone"))
    diagnosis = investigate(script, run.toolbox, Redactor(), incident, [], 5, others=[other])
    prompt = script.sent[0][0]
    assert "2 other new errors" in prompt and prompt.count("pool is closed") == 1
    assert "hunter22" not in prompt and len(diagnosis.report.evidence) == 1


def test_the_model_is_told_to_doubt_itself():
    assert "prove yourself wrong" in SYSTEM
