import json
import os
import subprocess
import sys

import pytest

from inci.agent.tools import Toolbox
from inci.redact import Redactor
from inci.sources import journald
from inci.sources.detector import LineReader
from inci.sources.journald import (
    JournalError,
    JournalWatcher,
    ServiceWatcher,
    parse_entry,
    service_state,
)
from inci.store import Store

UNIT, NAME = "shop.service", "journal:shop.service"
NOW = 1_700_000_000.0


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t.db")


def cursor(number):
    return f"s=1;i={number:x};t={int((NOW + number) * 1e6):x};x=1"


def entry(number, message="hello", priority="6", **fields):
    values = {
        "__CURSOR": cursor(number),
        "__REALTIME_TIMESTAMP": str(int((NOW + number) * 1e6)),
        "PRIORITY": priority,
        "SYSLOG_IDENTIFIER": "shop",
        "_PID": "7",
        "MESSAGE": message,
    }
    return values | fields


class Journal:
    """Stands in for journalctl: it knows cursors, times and how to go backwards."""

    def __init__(self):
        self.entries, self.asked, self.forgotten, self.error, self.more = [], [], set(), "", False

    def __call__(self, *args, limit=0):
        self.asked.append(args)
        if self.error:
            raise JournalError(self.error)
        options = dict(arg.removeprefix("--").partition("=")[::2] for arg in args)
        found = list(self.entries)
        if after := options.get("after-cursor"):
            known = [item["__CURSOR"] for item in found]
            if after in self.forgotten or after not in known:
                raise JournalError("Failed to seek to cursor: Invalid argument")
            found = found[known.index(after) + 1 :]
        since = options.get("since", "")
        if since.startswith("@"):
            start = float(since[1:]) * 1e6
            found = [item for item in found if int(item["__REALTIME_TIMESTAMP"]) >= start]
        if "lines" in options:
            found = found[-int(options["lines"]) :]
        if "reverse" in options:
            found.reverse()
        return b"".join(json.dumps(item).encode() + b"\n" for item in found), self.more


@pytest.fixture
def journal(monkeypatch):
    fake = Journal()
    monkeypatch.setattr(journald, "_journalctl", fake)
    return fake


def watch(store, reader=LineReader, now=NOW):
    return JournalWatcher([UNIT], store, reader, clock=lambda: now)


def polls(watcher, start):
    """Two polls, so that a finished stack trace is flushed."""
    events = watcher.poll(start) + watcher.poll(start + 10)
    watcher.commit()
    return [event.signature for event in events]


def test_skips_history_then_reads_only_what_is_new(store, journal):
    journal.entries = [entry(-60, "ERROR old")]
    watcher = watch(store)
    assert polls(watcher, 0) == []
    assert journal.asked[0] == (f"--unit={UNIT}", f"--since=@{NOW:.6f}")
    journal.entries.append(entry(1, "ERROR new"))
    assert polls(watcher, 20) == ["ERROR new"]
    assert journal.asked[-1] == (f"--unit={UNIT}", f"--after-cursor={cursor(1)}")
    assert store.cursor(NAME) == cursor(1)
    assert polls(watcher, 40) == []


def test_continues_after_a_restart(store, journal):
    watcher = watch(store)
    polls(watcher, 0)
    # Nothing was read yet, but the time from which to read is kept.
    journal.entries = [entry(5, "ERROR while Inci was down")]
    watcher = watch(store, now=NOW + 100)
    assert polls(watcher, 0) == ["ERROR while Inci was down"]
    journal.entries.append(entry(6, "ERROR second"))
    assert polls(watch(store, now=NOW + 100), 0) == ["ERROR second"]


def test_an_unfinished_error_is_read_again_after_a_restart(store, journal):
    watcher = watch(store)
    polls(watcher, 0)
    before = store.cursor(NAME)
    journal.entries = [entry(1, "Traceback (most recent call last):")]
    assert watcher.poll(20) == []
    watcher.commit()
    assert store.cursor(NAME) == before


def test_polls_every_five_seconds(store, journal):
    watcher = watch(store)
    for now in (0, 2, 4, 5):
        watcher.poll(now)
    assert len(journal.asked) == 2


def test_does_not_wait_if_there_is_more(store, journal):
    watcher = watch(store)
    journal.entries, journal.more = [entry(1)], True
    watcher.poll(0)
    watcher.poll(0.1)
    assert len(journal.asked) == 2


def test_a_forgotten_cursor_falls_back_without_repeating(store, journal):
    journal.entries = [entry(1, "ERROR seen")]
    watcher = watch(store)
    assert polls(watcher, 0) == ["ERROR seen"]
    journal.forgotten.add(cursor(1))
    journal.entries.append(entry(2, "ERROR unseen"))
    journal.asked.clear()
    assert watcher.poll(20) == []  # it waits for the rest of the error
    assert journal.asked[1] == (f"--unit={UNIT}", "--since=5 minutes ago")
    assert [event.signature for event in watcher.poll(30)] == ["ERROR unseen"]


@pytest.mark.parametrize("old", ["garbage", "s=1;t=ffffffffffffffff"])
def test_a_quiet_unit_falls_back_only_once(store, journal, old, caplog):
    store.save_cursor(NAME, old)
    watcher = watch(store)
    polls(watcher, 0)
    polls(watcher, 20)
    assert caplog.text.count("reading from 5 minutes ago") == 1
    journal.entries = [entry(1, "ERROR later")]
    assert polls(watcher, 40) == ["ERROR later"]


def test_an_unreadable_journal_is_logged_once_and_keeps_its_place(store, journal, caplog):
    store.save_cursor(NAME, cursor(1))
    journal.entries = [entry(1), entry(2, "ERROR meanwhile")]
    journal.error = "No journal files were opened due to insufficient permissions"
    watcher = watch(store)
    assert polls(watcher, 0) == [] and store.cursor(NAME) == cursor(1)
    assert caplog.text.count("insufficient permissions") == 1
    journal.error = ""
    assert polls(watcher, 20) == ["ERROR meanwhile"]


@pytest.mark.parametrize(
    "message,lines",
    [
        ("plain", ["plain"]),
        (list("café".encode()), ["café"]),
        ([255, 104, 105], ["\ufffdhi"]),
        (None, []),
        ([], []),
        (["one", [116, 119, 111]], ["one", "two"]),
        ("first\n\n  second\r\n", ["first", "  second"]),
        ("\x1b[31mred\x1b[0m", ["red"]),
        ("x" * 30_000, ["x" * 20_000]),
    ],
)
def test_reads_every_form_of_message(message, lines):
    assert parse_entry(json.dumps(entry(1, message)).encode()).lines == lines


@pytest.mark.parametrize("line", [b"", b"{", b"[]", b"7", b"{}", b'{"__CURSOR": null}'])
def test_skips_what_is_not_an_entry(line):
    assert parse_entry(line) is None


def test_odd_fields_do_not_matter():
    found = parse_entry(json.dumps({"__CURSOR": "c", "PRIORITY": ["3", "4"]}).encode())
    assert (found.priority, found.writer, found.lines, found.tag) == (6, "?", [], "")


@pytest.mark.parametrize(
    "priority,message,signature",
    [
        ("0", "disk gone", "EMERG disk gone"),
        ("1", "disk gone", "CRITICAL disk gone"),
        ("2", "disk gone", "CRITICAL disk gone"),
        ("3", "disk gone", "ERROR disk gone"),
        ("3", "ERROR disk gone", "ERROR disk gone"),
        ("3", "CustomError: no trace", "ERROR CustomError: no trace"),
        ("3", '{"level":"error","msg":"disk gone"}', "ERROR disk gone"),
        ("4", "disk gone", None),
        ("6", "ERROR disk gone", "ERROR disk gone"),
    ],
)
def test_priority_marks_errors(store, journal, priority, message, signature):
    watcher = watch(store)
    journal.entries = [entry(1, message, priority)]
    assert polls(watcher, 0) == ([signature] if signature else [])


TRACE = """\
Traceback (most recent call last):
  File "/srv/shop.py", line 3, in pay
    raise ValueError("no card")
ValueError: no card"""


def test_priority_does_not_split_a_stack_trace(store, journal):
    watcher = watch(store)
    # Each line is a message of its own when a program writes them to its error output.
    lines = enumerate(TRACE.splitlines(), 1)
    journal.entries = [entry(number, line, "3") for number, line in lines]
    events = watcher.poll(0) + watcher.poll(10)
    assert [(event.signature, event.text) for event in events] == [("ValueError: no card", TRACE)]
    # The same as one message, which is the same error.
    journal.entries.append(entry(9, TRACE, "3"))
    (again,) = watcher.poll(20) + watcher.poll(30)
    assert again.fingerprint == events[0].fingerprint and again.source == NAME


def test_the_ai_reader_sees_the_priority_too(store, journal):
    seen = []
    watcher = watch(store, lambda name: LineReader(name, "", False, lambda *row: seen.append(row)))
    journal.entries = [entry(1, "disk gone", "3"), entry(2, "fine")]
    assert polls(watcher, 0) == []
    assert seen == [(NAME, NAME, "ERROR disk gone"), (NAME, NAME, "fine")]


def test_the_agent_can_read_and_search_the_journal(store, journal, make_settings):
    journal.entries = [entry(1, "order 7 token=hunter22"), entry(2, "disk gone", "3")]
    watcher = watch(store)
    box = Toolbox(make_settings(), lambda: [], Redactor(), (), watcher)
    assert NAME in box.run("list_logs", {})[0]
    output, failed = box.run("read_log", {"path": NAME})
    assert not failed and output.splitlines() == [
        "2023-11-14T22:13:21Z shop[7]: order 7 token=[REDACTED]",
        "2023-11-14T22:13:22Z shop[7]: ERROR disk gone",
    ]
    assert "1 matching" in box.run("search_log", {"path": NAME, "text": "DISK"})[0]
    assert f"== {NAME}: 1 matching" in box.run("search_all_logs", {"text": "order 7"})[0]
    for other in ("journal:ssh.service", "journal:", "journal:shop.service --all", UNIT):
        assert box.run("read_log", {"path": other})[1]
    watcher.commit()
    assert store.cursor(NAME) == f"@{NOW:.6f}"  # looking at it does not count as reading it
    journal.error = "journalctl took too long"
    assert box.run("read_log", {"path": NAME}) == ("journalctl took too long", True)
    assert "could not read journal" in box.run("search_all_logs", {"text": "order"})[0]


# The real command, with a small program in the place of journalctl


@pytest.fixture
def program(tmp_path, monkeypatch):
    def install(name, body):
        path = tmp_path / "bin" / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(f"#!{sys.executable} -I\nimport json, os, sys, time\n{body}\n")
        path.chmod(0o755)

    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    return install


def test_the_command_has_no_shell_and_no_tokens(program, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "private")
    program("journalctl", "print(json.dumps([sys.argv[1:], sorted(os.environ)]))")
    data, more = journald._journalctl("--unit=a;touch x")
    args, names = json.loads(data)
    assert not more and "ANTHROPIC_API_KEY" not in names
    assert args == [
        "--output=json",
        "--all",
        "--no-pager",
        "--output-fields=__CURSOR,__REALTIME_TIMESTAMP,PRIORITY,_SYSTEMD_UNIT,"
        "SYSLOG_IDENTIFIER,_PID,MESSAGE",
        "--unit=a;touch x",
    ]


def test_failure_says_why(program):
    program("journalctl", "sys.exit('Failed to seek:\\n Invalid argument')")
    with pytest.raises(JournalError, match="journalctl failed: Failed to seek: Invalid argument"):
        journald._journalctl()


def test_missing_programs_are_survived(program, store, caplog):
    watcher, services = watch(store), ServiceWatcher([UNIT], store)
    for now in (0, 10):
        assert watcher.poll(now) == [] and services.poll(now) == []
    watcher.commit()
    services.commit()
    assert caplog.text.count("cannot run journalctl") == 1
    assert caplog.text.count("cannot run systemctl") == 1
    assert store.cursor(f"service:{UNIT}") == ""


def test_endless_output_is_cut(program):
    program("journalctl", "while True: print('x' * 99)")
    data, more = journald._journalctl(limit=1000)
    assert more and len(data) == 1000


def test_a_slow_journal_keeps_what_it_got(program, monkeypatch):
    monkeypatch.setattr(journald, "TIMEOUT", 0.5)
    program("journalctl", "print('one', flush=True); time.sleep(30)")
    assert journald._journalctl() == (b"one\n", True)
    program("journalctl", "time.sleep(30)")
    with pytest.raises(JournalError, match="too long"):
        journald._journalctl()


def test_an_entry_that_is_too_large_is_skipped(store, monkeypatch, caplog):
    whole = json.dumps(entry(3, "x" * 5000)).encode()
    monkeypatch.setattr(journald, "_journalctl", lambda *_, limit=0: (whole[:2000], True))
    watcher = watch(store)
    polls(watcher, 0)
    assert store.cursor(NAME) == cursor(3) and "too large" in caplog.text


# Services


class Systemd:
    def __init__(self):
        self.state, self.asked, self.code = {}, [], 0
        self.set()

    def set(self, active="active", sub="running", result="success", restarts=0, run="a", load=None):
        self.state = {
            "LoadState": load or "loaded",
            "ActiveState": active,
            "SubState": sub,
            "Result": result,
            "NRestarts": restarts,
            "ExecMainStatus": 0 if result == "success" else 3,
            "InvocationID": run,
        }

    def __call__(self, command, **options):
        assert "shell" not in options
        self.asked.append(command)
        output = "".join(f"{name}={value}\n" for name, value in self.state.items())
        return subprocess.CompletedProcess(command, self.code, output.encode(), b"no bus")


@pytest.fixture
def systemd(monkeypatch):
    fake = Systemd()
    monkeypatch.setattr(journald.subprocess, "run", fake)
    return fake


@pytest.fixture
def step(store, systemd):
    """Change the state of the service, and return what is reported about it."""
    watcher, clock = ServiceWatcher([UNIT], store), iter(range(0, 1000, 5))

    def go(**state):
        systemd.set(**state)
        events = watcher.poll(next(clock))
        watcher.commit()
        return [event.signature for event in events]

    return go


CRASHED = {"active": "activating", "sub": "auto-restart", "result": "exit-code"}


def test_a_failed_service_is_reported_once(step, systemd):
    assert step() == []
    failed = {"active": "failed", "sub": "failed", "result": "exit-code"}
    assert step(**failed) == [f"ERROR service {UNIT} failed: exit-code"]
    assert step(**failed) == []
    assert step(run="b") == []
    assert step(**failed, run="b") == [f"ERROR service {UNIT} failed: exit-code"]
    assert systemd.asked[0][:2] == ["systemctl", "show"] and systemd.asked[0][-2:] == ["--", UNIT]


def test_a_failure_during_a_quick_restart_is_seen(step):
    failed = {"active": "failed", "sub": "failed", "result": "exit-code"}
    step(**failed, run="a")
    assert len(step(**failed, run="b")) == 1


def test_a_crash_and_its_restart_are_one_report(step):
    step()
    assert step(**CRASHED) == [f"ERROR service {UNIT} crashed: exit-code"]
    assert step(run="b", restarts=1) == []
    assert step(**CRASHED, run="b", restarts=1) == [f"ERROR service {UNIT} crashed: exit-code"]


def test_restarts_between_two_checks_are_seen(step):
    step(restarts=4)
    expected = [f"ERROR service {UNIT} stopped and was restarted by systemd"]
    assert step(restarts=5, run="b") == expected
    assert step(restarts=5, run="b") == []
    assert step(restarts=0, run="c") == []  # started by a person, so systemd counts from zero


@pytest.mark.parametrize(
    "state",
    [
        {"active": "failed", "sub": "failed", "result": "oom-kill"},
        {"active": "activating", "sub": "auto-restart", "result": "oom-kill"},
        {"active": "active", "sub": "oom-kill", "result": "success"},
    ],
)
def test_running_out_of_memory(step, state):
    step()
    assert step(**state) == [f"ERROR service {UNIT} was killed for using too much memory"]


@pytest.mark.parametrize(
    "state",
    [
        {"active": "inactive", "sub": "dead"},
        {"active": "inactive", "sub": "dead", "result": "exec-condition"},
        {"active": "deactivating", "sub": "stop-post", "result": "exit-code"},
        {"active": "inactive", "sub": "dead", "load": "not-found"},
    ],
)
def test_normal_states_are_quiet(step, state):
    step()
    assert step(**state) == []


def test_old_failures_are_not_news_after_a_restart(store, systemd):
    systemd.set(active="failed", sub="failed", result="signal")
    first = ServiceWatcher([UNIT], store)
    (event,) = first.poll(0)  # it is down now, so this matters even at the first look
    assert event.source == f"service:{UNIT}" and "failed (failed), result signal" in event.text
    first.commit()
    assert ServiceWatcher([UNIT], store).poll(0) == []
    systemd.set(restarts=3, run="b")
    (event,) = ServiceWatcher([UNIT], store).poll(0)  # this happened while Inci was down
    assert "was restarted by systemd" in event.signature
    store.save_cursor(f"service:{UNIT}", "[broken")
    assert ServiceWatcher([UNIT], store).poll(0) == []


def test_services_are_checked_every_five_seconds(store, systemd):
    watcher = ServiceWatcher([UNIT, UNIT], store)
    for now in (0, 2, 4, 5):
        watcher.poll(now)
    assert len(systemd.asked) == 2


def test_a_refusing_systemd_is_survived(store, systemd, monkeypatch):
    systemd.code = 1
    with pytest.raises(JournalError, match="systemctl failed: no bus"):
        service_state(UNIT)
    assert ServiceWatcher([UNIT], store).poll(0) == []

    def hang(*args, **options):
        raise subprocess.TimeoutExpired("systemctl", 1)

    monkeypatch.setattr(journald.subprocess, "run", hang)
    assert ServiceWatcher([UNIT], store).poll(0) == []


def test_path_is_kept_for_the_commands():
    assert journald._environment()["PATH"] == os.environ["PATH"]
