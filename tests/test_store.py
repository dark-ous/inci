import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from inci.sources.detector import make_event
from inci.store import Store


class Clock:
    now = 1_700_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    return Store(tmp_path / "t.db", clock)


EVENT = make_event("app.log", ["ERROR boom"])


def test_repeats_are_counted_until_quiet(store, clock):
    first, new = store.record(EVENT, 60)
    assert new
    clock.now += 50
    assert store.record(EVENT, 60) == (first, False)
    clock.now += 61
    second, new = store.record(EVENT, 60)
    assert new and second != first
    assert store.get(first).count == 2


def test_lifecycle_and_history(store, clock):
    first, _ = store.record(EVENT, 60)
    store.set_ready(first, {"report": "disk full"})
    assert store.next_in_state("ready").result == {"report": "disk full"}
    store.set_sent(first)
    assert store.next_in_state("ready") is None
    clock.now += 100
    second, _ = store.record(EVENT, 60)
    assert [i.id for i in store.previous(store.get(second))] == [first]


def test_retry_backs_off(store, clock):
    incident_id, _ = store.record(EVENT, 60)
    assert store.retry_later(store.get(incident_id)) == 1
    assert store.next_in_state("new") is None
    clock.now += 31
    assert store.next_in_state("new").id == incident_id


def test_daily_limit_resets(store, clock):
    assert [store.try_use_investigation(2) for _ in range(3)] == [True, True, False]
    clock.now += 86_400
    assert store.try_use_investigation(2)
    assert not store.try_use_investigation(0)


def test_threads_can_share_it(store):
    def work(number):
        store.add_unread([("app.log", "app.log", "shape", "first", f"last {number}", 1)])
        store.recent()
        return store.record(EVENT, 60)[1], store.try_use_scan(50)

    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(work, range(200)))
    assert sum(new for new, _ in results) == 1 and sum(used for _, used in results) == 50
    assert [incident.count for incident in store.recent()] == [200]
    assert [line.count for line in store.unread()] == [200]


def test_a_failed_change_is_undone(store):
    row = ("app.log", "app.log", "shape", "first", "last", 1)
    with pytest.raises(sqlite3.Error):
        store.add_unread([row, (*row[:-1], None)])
    assert store.unread() == []
    store.add_unread([row])
    assert len(store.unread()) == 1


def test_only_lines_that_were_read_are_cleared(store):
    row = ("app.log", "app.log", "shape", "first", "first", 3)
    store.add_unread([row, (*row[:2], "other", *row[3:])])
    read = store.unread()
    store.add_unread([(*row[:4], "later", 2)])
    store.clear_unread(read)
    (line,) = store.unread()
    assert (line.first, line.last, line.count) == ("later", "later", 2)
    store.clear_unread()
    assert store.unread() == []


def test_announcements_wait_and_finish(store, clock):
    incident_id, _ = store.record(EVENT, 60)
    store.save_pull(incident_id, "https://pull/1")
    assert store.next_announcement() is None  # `inci pr` already showed it to the person
    store.save_pull(incident_id, "https://pull/1", announce=True)
    item = store.next_announcement()
    assert (item.incident_id, item.url, item.attempts) == (incident_id, "https://pull/1", 0)
    assert store.retry_announcement(item) == 1 and store.next_announcement() is None
    clock.now += 31
    assert store.next_announcement().attempts == 1
    store.finish_announcement(incident_id)
    assert store.next_announcement() is None and store.has_pull(EVENT.fingerprint)
