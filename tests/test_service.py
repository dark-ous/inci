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

    def __call__(self, *args):
        return self

    def send(self, text="", results=None):
        if self.error:
            raise self.error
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
