import os

import pytest

from inci.sources.files import Watcher
from inci.store import Store


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t.db")


@pytest.fixture
def path(tmp_path):
    path = tmp_path / "app.log"
    path.write_text("ERROR old\n")
    return path


def append(path, text):
    with open(path, "a") as f:
        f.write(text)


def signatures(events):
    return [e.signature for e in events]


def settle(watcher, now):
    return signatures(watcher.poll(now) + watcher.poll(now + 5))


def test_skips_history_then_reports_new_errors(path, store):
    watcher = Watcher([str(path)], store)
    assert settle(watcher, 0) == []
    append(path, "ERROR new\n")
    assert settle(watcher, 10) == ["ERROR new"]


def test_waits_for_split_lines_and_traces(path, store):
    watcher = Watcher([str(path)], store)
    watcher.poll(0)
    append(path, "ERROR fai")
    assert watcher.poll(10) == []
    append(path, "led\nTraceback (most recent call last):\n")
    assert watcher.poll(10.1) == []
    append(path, '  File "a.py", line 1, in f\nKeyError: 1\n')
    assert settle(watcher, 10.2) == ["KeyError: 1"]


def test_rotation_loses_nothing(path, store):
    watcher = Watcher([str(path)], store)
    watcher.poll(0)
    append(path, "ERROR before\n")
    os.rename(path, f"{path}.1")
    path.write_text("ERROR after\n")
    assert settle(watcher, 10) == ["ERROR before", "ERROR after"]


def test_truncation(path, store):
    watcher = Watcher([str(path)], store)
    append(path, "padding " * 50 + "\n")
    watcher.poll(0)
    path.write_text("ERROR x\n")
    assert settle(watcher, 10) == ["ERROR x"]


def test_restart_resumes_and_keeps_unfinished_error(path, store):
    watcher = Watcher([str(path)], store)
    watcher.poll(0)
    watcher.commit()
    append(path, "ERROR while pending\n")
    watcher.poll(10)
    watcher.commit()  # still pending, so the position must not move past it
    assert settle(Watcher([str(path)], store), 20) == ["ERROR while pending"]


def test_new_file_matching_glob_is_read_in_full(tmp_path, path, store):
    watcher = Watcher([str(tmp_path / "*.log")], store)
    watcher.poll(0)
    (tmp_path / "second.log").write_text("ERROR fresh\n")
    assert settle(watcher, 10) == ["ERROR fresh"]


def test_forgets_deleted_files(path, store):
    watcher = Watcher([str(path)], store)
    watcher.poll(0)
    path.unlink()
    watcher.poll(10)
    assert watcher._tails
    watcher.poll(100)
    assert not watcher._tails


def test_file_unreadable_at_startup_does_not_replay_history(path, store, monkeypatch):
    watcher = Watcher([str(path)], store)
    real_open = open

    def denied(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("builtins.open", denied)
    assert watcher.poll(0) == []
    monkeypatch.setattr("builtins.open", real_open)
    assert settle(watcher, 10) == []
