import pytest

from inci.llm import LLMError, ToolCall, Turn
from inci.notify import NotifyError
from inci.service import Service
from inci.store import Store

REPORT = {
    "title": "t",
    "category": "unknown",
    "root_cause": "c",
    "confidence": "high",
    "evidence": [{"source": "app.log", "quote": "ERROR boom"}],
    "suggested_fix": "f",
}


class Clock:
    now = 1_700_000_000.0

    def __call__(self):
        return self.now


class Inbox:
    def __init__(self):
        self.sent, self.broken = [], False

    def send(self, incident):
        if self.broken:
            raise NotifyError("down")
        self.sent.append(incident)


class Model:
    error = None

    found = ()

    def __call__(self, settings, system, tools, model=""):
        self.tools = [tool.name for tool in tools]
        return self

    def send(self, text="", results=None):
        if self.error:
            raise self.error
        if self.tools == ["report_problems"]:
            self.read = text
            return Turn("", [ToolCall("1", "report_problems", {"problems": list(self.found)})])
        return Turn("", [ToolCall("1", "submit_report", REPORT)])


@pytest.fixture
def world(tmp_path, make_settings, monkeypatch):
    monkeypatch.setattr("inci.watcher.SETTLE_SECONDS", 0)
    path = tmp_path / "app.log"
    path.touch()

    class World:
        clock, inbox, model = Clock(), Inbox(), Model()

        def start(self, **settings):
            self.store = Store(tmp_path / "t.db", self.clock)
            config = make_settings(log_files=str(path), **settings)
            self.service = Service(config, self.store, self.inbox, self.model)
            self.service.tick()
            return self

        def log(self, text):
            with open(path, "a") as file:
                file.write(text + "\n")
            self.tick()

        def tick(self, times=2):
            for _ in range(times):
                self.service.tick()

    return World()


def test_error_becomes_one_alert(world):
    world.start().log("ERROR boom\nERROR boom\nINFO fine")
    world.log("ERROR boom")
    (incident,) = world.inbox.sent
    assert incident.result["report"]["confidence"] == "high"
    assert world.store.get(incident.id).count == 3


QUIET = "INFO payment declined for order 7"


def test_agent_reading_finds_what_rules_miss(world):
    world.model.found = [{"line": 1, "reason": "Payments fail."}]
    world.start(reading="agent", scan_minutes=1e-9).log(QUIET)
    (incident,) = world.inbox.sent
    assert incident.signature == QUIET and "Payments fail." in incident.text


def test_agent_mode_bypasses_the_rules_and_both_uses_them(world):
    world.start(reading="agent", scan_minutes=60).log("ERROR boom")
    assert world.inbox.sent == [] and world.store.unread()
    world.store.clear_unread()
    world.start(reading="both", scan_minutes=60).log("ERROR boom")
    assert len(world.inbox.sent) == 1 and world.store.unread()


def test_failed_or_over_limit_scan_keeps_the_lines(world):
    world.model.error = LLMError("down")
    world.start(reading="agent", scan_minutes=1e-9).log(QUIET)
    assert world.store.unread()
    world.model.error = None
    world.start(reading="agent", scan_minutes=1e-9, max_scans_per_day=0).tick()
    assert world.store.unread() and world.inbox.sent == []


def test_rules_mode_never_stores_ordinary_lines(world):
    world.start().log(QUIET)
    assert world.store.unread() == []


def test_daily_limit_still_alerts(world):
    world.start(max_investigations_per_day=0).log("ERROR boom")
    assert "limit" in world.inbox.sent[0].result["reason"]


@pytest.mark.parametrize("error", [LLMError("overloaded"), RuntimeError("bug")])
def test_model_failure_retries_then_alerts(world, error):
    world.model.error = error
    world.start().log("ERROR boom")
    assert world.inbox.sent == []
    for _ in range(2):
        world.clock.now += 100
        world.tick()
    assert "reason" in world.inbox.sent[0].result


def test_undelivered_alert_survives_restart(world):
    world.inbox.broken = True
    world.start().log("ERROR boom")
    world.store.close()
    world.inbox.broken = False
    world.clock.now += 100
    world.start()
    assert len(world.inbox.sent) == 1
