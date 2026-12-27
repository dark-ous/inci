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
