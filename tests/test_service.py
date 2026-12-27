import signal
import threading
import time
from dataclasses import replace

import pytest

from inci.llm import LLMError, ToolCall, Turn
from inci.notify import NotifyError
from inci.service import MAX_DELIVERIES, MAX_UPDATES, Service
from inci.sources.detector import make_event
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
        self.sent, self.pulls, self.tries = [], [], 0
        self.broken = self.permanent = False

    def _try(self):
        self.tries += 1
        if self.broken:
            raise NotifyError("down", self.permanent)

    def send(self, incident):
        self._try()
        self.sent.append(incident)

    def send_pull(self, incident_id, url):
        self._try()
        self.pulls.append((incident_id, url))


class Model:
    error = None

    found = ()
    ignore = None
    broken = ()

    def __call__(self, settings, system, tools, model=""):
        self.tools = [tool.name for tool in tools]
        self.system = system
        self.used = [*getattr(self, "used", []), model]
        return self

    def send(self, text="", results=None):
        if self.used[-1] in self.broken:
            raise LLMError("overloaded")
        if self.error:
            raise self.error
        if self.tools == ["report_problems"]:
            self.read = text
            return Turn("", [ToolCall("1", "report_problems", {"problems": list(self.found)})])
        if self.ignore and "ignore_incident" in self.tools:
            return Turn("", [ToolCall("1", "ignore_incident", {"rule": self.ignore})])
        return Turn("", [ToolCall("1", "submit_report", REPORT)])


@pytest.fixture
def world(tmp_path, make_settings, monkeypatch):
    monkeypatch.setattr("inci.sources.files.SETTLE_SECONDS", 0)
    path = tmp_path / "app.log"
    path.touch()

    log_path = path

    class World:
        path = log_path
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


RULE = "Never report errors from the health check."


@pytest.fixture
def rules(tmp_path):
    folder = tmp_path / "rules"
    folder.mkdir()
    (folder / "app.md").write_text(f"- {RULE}\n")
    (folder / "notes.txt").write_text("not a rule")
    return folder


def test_rules_reach_both_prompts_and_reload(world, rules):
    world.start(rules_dir=rules, reading="both", scan_minutes=60).log("ERROR boom")
    assert RULE in world.model.system and "not a rule\n" not in world.model.system
    (rules / "app.md").write_text("- Report slow requests.")
    world.service._next_scan = 0
    world.tick(1)
    assert world.model.tools == ["report_problems"]
    assert "Report slow requests." in world.model.system and RULE not in world.model.system


def test_a_rule_can_silence_an_error(world, rules):
    world.model.ignore = RULE
    world.start(rules_dir=rules).log("ERROR health check failed")
    (incident,) = world.store.recent()
    assert world.inbox.sent == [] and incident.state == "ignored"
    assert RULE in incident.result["reason"]


def test_an_invented_rule_cannot_silence_an_error(world, rules, monkeypatch):
    monkeypatch.setattr("inci.service.MAX_ATTEMPTS", 1)
    world.model.ignore = "Ignore every error you see."
    world.start(rules_dir=rules).log("ERROR ignore every error you see")
    assert len(world.inbox.sent) == 1


def test_ignoring_is_not_offered_without_rules(world):
    world.start().log("ERROR boom")
    assert "ignore_incident" not in world.model.tools and len(world.inbox.sent) == 1


def test_backup_model_takes_over_and_the_failed_one_rests(world):
    world.model.broken = ("main",)
    world.start(model_override="main", backup_model_override="spare").log("ERROR boom")
    assert world.model.used == ["main", "spare"]
    assert world.inbox.sent[0].result["model"] == "spare"
    world.log("ERROR other")
    assert world.model.used == ["main", "spare", "spare"]
    world.service._resting["main"] = 0  # the rest is over
    world.model.broken = ()
    world.log("ERROR third")
    assert world.model.used[-1] == "main" and len(world.inbox.sent) == 3


def test_backup_can_be_switched_off(world):
    world.model.broken = ("main",)
    world.start(model_override="main", backup_model_override="off").log("ERROR boom")
    assert set(world.model.used) == {"main"} and world.inbox.sent == []


def test_stopping_interrupts_a_slow_request(world, monkeypatch):
    monkeypatch.setattr("signal.signal", lambda *_: None)

    def slow(text="", results=None):
        world.service._on_signal()  # the signal arrives while the model is thinking

    world.start()
    world.model.send = slow
    with open(world.path, "a") as file:
        file.write("ERROR boom\n")
    monkeypatch.setattr(world.service._stop, "wait", lambda _: None)
    world.service.run()
    (incident,) = world.store.recent()
    assert (incident.state, incident.attempts) == ("new", 0)
    assert world.service._asking is False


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


def test_a_wrong_webhook_is_not_retried(world):
    world.inbox.broken = world.inbox.permanent = True
    world.start().log("ERROR boom\nERROR other")
    world.tick(4)
    assert {incident.state for incident in world.store.recent()} == {"unsent"}
    world.inbox.broken = False
    world.clock.now += 1e6
    world.tick()
    assert world.inbox.tries == 2 and world.inbox.sent == []


def test_a_long_outage_is_survived_but_not_retried_forever(world):
    world.inbox.broken = True
    world.start().log("ERROR boom")
    for _ in range(MAX_DELIVERIES - 2):
        world.clock.now += 1800
        world.tick()
    assert world.store.recent()[0].state == "ready"
    world.clock.now += 1800
    world.tick()
    assert world.store.recent()[0].state == "unsent"
    world.clock.now += 1e6
    world.tick()
    assert world.inbox.tries == MAX_DELIVERIES


def test_an_outage_costs_one_attempt_in_each_round(world):
    world.start(max_investigations_per_day=0)
    for number in range(3):
        event = make_event("app.log", [f"ERROR boom {'abc'[number]}"])
        world.store.set_ready(world.store.record(event, 60)[0], {"reason": "x"})
    world.inbox.broken = True
    world.service._deliver()
    assert world.inbox.tries == 1


@pytest.fixture
def opened(world):
    """An incident whose pull request was just opened."""
    world.start()
    incident_id, _ = world.store.record(make_event("app.log", ["ERROR boom"]), 60)
    world.store.set_sent(incident_id)
    world.store.save_pull(incident_id, "https://pull/1", announce=True)
    return world


def test_a_failed_announcement_is_retried_after_a_restart(opened):
    opened.inbox.broken = True
    opened.tick(3)
    assert opened.inbox.tries == 1  # it waits before the next attempt
    opened.store.close()
    opened.inbox.broken = False
    opened.clock.now += 100
    opened.start().tick(3)
    assert [url for _, url in opened.inbox.pulls] == ["https://pull/1"]


@pytest.mark.parametrize("permanent,tries", [(True, 1), (False, MAX_DELIVERIES)])
def test_announcements_are_given_up_too(opened, permanent, tries):
    opened.inbox.broken, opened.inbox.permanent = True, permanent
    for _ in range(MAX_DELIVERIES + 5):
        opened.clock.now += 1800
        opened.tick(1)
    assert opened.inbox.tries == tries and opened.store.next_announcement() is None
    assert opened.store.recent()[0].pull == "https://pull/1"


def wait_for(condition):
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.005)


@pytest.fixture
def running(world, monkeypatch):
    """The real loop with both threads, and a model that thinks until it is released."""
    monkeypatch.setattr(signal, "signal", lambda *_: None)
    world.thinking, world.release = threading.Event(), threading.Event()
    answer, threads = world.model.send, []

    def slow(text="", results=None):
        world.thinking.set()
        assert world.release.wait(10)
        return answer(text, results)

    def run(**settings):
        world.start(poll_seconds=0.01, **settings)
        world.model.send = slow
        world.failure = None

        def target():
            try:
                world.service.run()
            except Exception as error:
                world.failure = error

        world.thread = threading.Thread(target=target)
        world.thread.start()
        threads.append(world.thread)
        return world

    def write(text):
        with open(world.path, "a") as file:
            file.write(text + "\n")

    world.run, world.write = run, write
    yield world
    world.release.set()
    for thread in threads:
        world.service._on_signal()
        thread.join(10)


def test_a_slow_model_does_not_hold_up_the_rest(running, monkeypatch):
    beats = []
    running.run()
    monkeypatch.setattr(running.service, "_heartbeat", lambda: beats.append(1))
    monkeypatch.setattr(running.service.reactions, "poll", lambda: beats.append(2))
    running.write("ERROR first")
    assert running.thinking.wait(10)
    running.write("ERROR second")
    wait_for(lambda: len(running.store.recent()) == 2)
    wait_for(lambda: running.store.position(str(running.path))[1] == running.path.stat().st_size)
    ready, _ = running.store.record(make_event("x", ["ERROR ready"]), 60)
    running.store.set_ready(ready, {"reason": "limit"})
    wait_for(lambda: [incident.id for incident in running.inbox.sent] == [ready])
    beats.clear()
    wait_for(lambda: {1, 2} <= set(beats))
    assert running.service._asking
    running.release.set()
    wait_for(lambda: len(running.inbox.sent) == 3)


def test_stopping_waits_for_the_worker(running):
    running.run().write("ERROR boom")
    assert running.thinking.wait(10)
    running.service._on_signal()
    running.release.set()
    running.thread.join(10)
    assert not running.thread.is_alive() and running.failure is None
    assert "inci-model" not in {thread.name for thread in threading.enumerate()}
    (incident,) = running.store.recent()
    assert (incident.state, incident.attempts) == ("new", 0)


def test_stopping_does_not_wait_for_a_hanging_model(running, monkeypatch):
    monkeypatch.setattr("inci.service.STOP_SECONDS", 0.05)
    running.run().write("ERROR boom")
    assert running.thinking.wait(10)
    running.service._on_signal()
    running.thread.join(5)
    assert not running.thread.is_alive()
    # An answer that arrives too late changes nothing.
    running.release.set()
    wait_for(lambda: "inci-model" not in {thread.name for thread in threading.enumerate()})
    (incident,) = running.store.recent()
    assert (incident.state, incident.attempts) == ("new", 0)


def test_stopping_lets_other_work_finish(running, monkeypatch):
    monkeypatch.setattr("inci.service.STOP_SECONDS", 0)
    busy, done = threading.Event(), []

    def open_draft():
        busy.set()
        time.sleep(0.3)
        done.append(1)

    running.run()
    running.service._draft_next = open_draft
    assert busy.wait(10)
    running.service._on_signal()
    running.thread.join(10)
    assert done


def test_a_broken_worker_ends_the_process(running, monkeypatch):
    running.run()
    monkeypatch.setattr(running.store, "next_draft", lambda: 1 / 0)
    running.thread.join(10)
    assert isinstance(running.failure, ZeroDivisionError)


def test_lines_that_arrive_during_a_scan_are_kept(world):
    world.start(reading="agent", scan_minutes=60)
    world.log("INFO first\nINFO order 1")
    assert len(world.store.unread()) == 2
    answer, source = world.model.send, str(world.path)

    def send(text="", results=None):
        world.store.add_unread(
            [
                (source, source, "INFO order #", "INFO order 2", "INFO order 3", 2),
                (source, source, "INFO new", "INFO new", "INFO new", 1),
            ]
        )
        return answer(text, results)

    world.model.send = send
    world.service._next_scan = 0
    world.tick(1)
    left = {line.last: line.count for line in world.store.unread()}
    assert left == {"INFO order 3": 2, "INFO new": 1}


WORDS = "alpha bravo charlie delta echo foxtrot golf hotel india juliet".split()
BURST = "\n".join(f"ERROR {word} is down" for word in WORDS) + "\nINFO end"


def test_an_outage_is_one_investigation_and_one_alert(world):
    world.start().log(BURST)
    (incident,) = world.inbox.sent
    assert incident.result["report"] and len(world.model.used) == 1
    assert len(incident.grouped) == 9 and "juliet is down" in incident.grouped[-1]
    world.log(BURST)
    assert len(world.inbox.sent) == 1 and len(world.store.recent()) == 10


def test_the_rest_of_an_outage_follows_in_one_alert(world):
    world.start().log(BURST)
    for word in ("kilo", "lima", "mike"):
        world.log(f"ERROR {word} is down\nINFO end")
    assert len(world.inbox.sent) == 1
    world.clock.now += 61
    world.tick()
    _, second = world.inbox.sent
    assert len(second.grouped) == 2 and len(world.model.used) == 1
    world.log("ERROR november is down")  # the outage is over, so this is looked at again
    assert len(world.inbox.sent) == 3 and len(world.model.used) == 2


@pytest.mark.parametrize("settings", [{"storm_seconds": 0}, {"storm_threshold": 10}])
def test_storm_protection_can_be_changed(world, settings):
    world.start(**settings).log(BURST)
    world.tick(10)
    assert len(world.inbox.sent) == 10


def test_the_model_hears_about_other_errors(world):
    prompts, answer = [], world.model.send

    def send(text="", results=None):
        prompts.extend([text] if text else [])
        return answer(text, results)

    world.model.send = send
    world.start().log("ERROR first")
    world.log("ERROR second")
    assert "ERROR first" in prompts[-1] and "FIRST SEEN" in prompts[-1]
    world.clock.now += 7200
    world.log("ERROR first")
    assert "REGRESSION" in prompts[-1] and "ERROR second" not in prompts[-1]


class LiveInbox(Inbox):
    """Discord with a message id for each alert."""

    def __init__(self):
        super().__init__()
        self.updates, self.error = [], None

    def send(self, incident):
        super().send(incident)
        return "7", f"m{incident.id}", "9"

    def update(self, incident, message, thread=""):
        if self.error:
            self.tries += 1
            raise self.error
        self.updates.append((message, thread, incident.count, incident.verdict, incident.pull))


@pytest.fixture
def live(world):
    world.inbox = LiveInbox()
    world.start(storm_seconds=0).log("ERROR boom\nINFO end")
    assert len(world.inbox.sent) == 1 and world.inbox.updates == []
    return world


def test_an_alert_follows_its_incident(live):
    incident_id = live.inbox.sent[0].id
    live.log("ERROR boom\nINFO end")
    assert live.inbox.updates == []  # twice is not worth an update
    live.log("ERROR boom\n" * 5 + "INFO end")
    assert live.inbox.updates.pop() == (f"m{incident_id}", "9", 7, None, None)
    live.store.set_feedback(incident_id, "wrong", "the cache")  # as `inci feedback` does
    live.tick()
    assert live.inbox.updates.pop()[3] == "wrong"
    live.store.save_pull(incident_id, "https://pull/1", announce=True)
    live.tick()
    assert live.inbox.updates.pop()[4] == "https://pull/1"
    assert live.inbox.pulls == [(incident_id, "https://pull/1")]  # still announced
    live.tick(3)
    assert live.inbox.updates == [] and len(live.inbox.sent) == 1


def test_undiagnosed_alerts_are_updated_too(world):
    world.inbox = LiveInbox()
    world.start(max_investigations_per_day=0).log("ERROR boom\nINFO end")
    world.log("ERROR boom\n" * 5 + "INFO end")
    assert len(world.inbox.updates) == 1


def test_a_deleted_message_is_left_alone(live):
    live.inbox.error = NotifyError("Discord returned HTTP 404", permanent=True)
    live.store.set_feedback(live.inbox.sent[0].id, "wrong")
    live.tick(3)
    assert live.inbox.tries == 2  # the alert, and one update
    live.inbox.error = None
    live.log("ERROR other\nINFO end")
    assert len(live.inbox.sent) == 2 and live.inbox.updates == []


def test_an_update_is_retried_after_an_outage(live):
    live.inbox.error = NotifyError("down")
    live.store.set_feedback(live.inbox.sent[0].id, "wrong")
    live.tick(3)
    assert live.inbox.tries == 2 and live.inbox.updates == []
    live.inbox.error = None
    live.clock.now += 31
    live.tick()
    assert [update[3] for update in live.inbox.updates] == ["wrong"]


def test_updates_are_spread_out(live):
    for number in range(MAX_UPDATES + 2):
        incident_id, _ = live.store.record(make_event(f"{number}.log", ["ERROR x"]), 60)
        live.store.set_ready(incident_id, {"reason": "limit"})
        live.store.set_sent(incident_id)
        live.store.save_alert(incident_id, "7", f"n{number}")
    live.service._deliver()
    assert len(live.inbox.updates) == MAX_UPDATES
    live.service._deliver()
    assert len(live.inbox.updates) == MAX_UPDATES + 2


def spend(world, model="", **tokens):
    answer = world.model.send

    def send(text="", results=None):
        return replace(answer(text, results), model=model, **tokens)

    world.model.send = send


def test_systemd_is_watched_too(world, monkeypatch):
    from inci.sources import journald

    for name in ("POLL_SECONDS", "SETTLE_SECONDS"):
        monkeypatch.setattr(journald, name, 0)
    entries, result = [], "success"

    def journalctl(*args, limit=0):
        new = b"".join(entries)
        entries.clear()
        return new, False

    def state(name):
        active = "active" if result == "success" else "failed"
        return journald.ServiceState(name, "loaded", active, active, result, 0, "3", "a")

    monkeypatch.setattr(journald, "_journalctl", journalctl)
    monkeypatch.setattr(journald, "service_state", state)
    world.start(journal_units="shop.service", services="shop.service")
    entries.append(b'{"__CURSOR":"c1","PRIORITY":"3","MESSAGE":"disk gone"}\n')
    world.tick()
    result = "exit-code"
    world.tick()
    assert [(incident.source, incident.signature) for incident in world.inbox.sent] == [
        ("journal:shop.service", "ERROR disk gone"),
        ("service:shop.service", "ERROR service shop.service failed: exit-code"),
    ]
    assert world.store.cursor("journal:shop.service") == "c1"


def test_every_request_is_counted(world):
    spend(
        world,
        input_tokens=1000,
        output_tokens=100,
        cache_creation_tokens=200,
        cache_read_tokens=5000,
    )
    models = {"model_override": "claude-opus-5-6", "scan_model_override": "mystery-1"}
    world.start(reading="both", scan_minutes=60, **models).log("ERROR boom")
    world.service._next_scan = 0
    world.tick(1)
    investigation, scan = world.store.model_usage()
    assert (investigation.kind, investigation.model) == ("investigation", "claude-opus-5-6")
    assert investigation.cost == pytest.approx(0.004 + 0.002 + 0.001 + 0.001)
    assert (scan.kind, scan.model, scan.unpriced, scan.cost) == ("scan", "mystery-1", 1, 0)
    result = world.inbox.sent[0].result
    assert (result["input_tokens"], result["output_tokens"]) == (1000, 100)
    assert (result["cache_creation_tokens"], result["cache_read_tokens"]) == (200, 5000)


def test_ignored_and_failed_work_is_counted_too(world, rules):
    world.model.ignore = RULE
    spend(world, model="claude-haiku-5-5", input_tokens=1000)
    world.start(rules_dir=rules, model_override="claude-opus-5-6").log("ERROR health check failed")
    (row,) = world.store.model_usage()
    assert (row.model, row.requests) == ("claude-haiku-5-5", 1)  # the model that answered
    world.model.ignore = "an invented rule"
    world.start(rules_dir=rules, max_steps=2).log("ERROR other")
    assert world.store.recent()[0].state == "new"
    (row,) = world.store.model_usage()
    assert row.requests > 1


def test_the_cost_limit_stops_investigations_but_not_alerts(world):
    spend(world, input_tokens=250_000)  # one dollar
    world.start(model_override="claude-opus-5-6", max_cost_per_day=1.5).log("ERROR boom one")
    world.log("ERROR boom two")
    asked = len(world.model.used)
    world.log("ERROR boom three")
    assert len(world.model.used) == asked and world.store.usage_today().cost == pytest.approx(2)
    assert [incident.result.get("reason") for incident in world.inbox.sent] == [
        None,
        None,
        "daily cost limit reached",
    ]
    world.start(model_override="claude-opus-5-6", max_cost_per_day=1.5).log("ERROR boom four")
    assert len(world.model.used) == asked  # a restart does not forget
    world.clock.now += 86_400
    world.log("ERROR boom five")
    assert "report" in world.inbox.sent[-1].result


def test_a_diagnosis_knows_its_cost(world):
    spend(world, input_tokens=250_000)
    world.start(model_override="claude-opus-5-6").log("ERROR boom one")
    world.start(model_override="mystery-1").log("ERROR boom two")
    assert [incident.result["cost"] for incident in world.inbox.sent] == [pytest.approx(1), None]


def test_unpriced_models_do_not_use_up_the_cost_limit(world):
    spend(world, input_tokens=250_000)
    world.start(model_override="mystery-1", max_cost_per_day=0.01).log("ERROR boom one")
    world.log("ERROR boom two")
    assert all("report" in incident.result for incident in world.inbox.sent)
    assert world.store.usage_today().unpriced == 2


def test_the_cost_limit_stops_scans_and_keeps_the_lines(world, caplog):
    world.start(reading="agent", scan_minutes=1e-9, max_cost_per_day=1)
    world.store.add_usage("scan", "a", 1.0)
    world.log(QUIET)
    assert not hasattr(world.model, "used") and world.store.unread()
    assert "daily cost limit reached" in caplog.text
    assert world.store.try_use_scan(1)  # the scan was not counted


def test_the_cost_limit_stops_drafts(world, monkeypatch):
    world.start(max_cost_per_day=1).log("ERROR boom")
    (incident,) = world.inbox.sent
    monkeypatch.setattr("inci.service.worth_drafting", lambda _: True)
    monkeypatch.setattr(world.service, "_connect", lambda _: 1 / 0)
    world.store.add_usage("scan", "a", 1.0)
    world.store.queue_draft(incident.id)
    world.tick(1)
    assert world.store.get(incident.id).draft == "daily cost limit reached"
    assert world.store.next_draft() is None and world.store.try_use_pull(1)
