import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from inci.sources.detector import make_event
from inci.store import Store, Usage, next_milestone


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


def error(name):
    return make_event("app.log", [f"ERROR {name}"])


def open_all(store, names, seconds=60, threshold=3):
    ids = []
    for name in names:
        ids.append(store.record(error(name), 3600)[0])
        store.join_storm(ids[-1], seconds, threshold)
    return ids


def test_knows_an_error_that_came_back(store, clock):
    first = store.get(store.record(EVENT, 60)[0])
    assert (first.is_regression, first.earlier, first.last_before) == (False, 0, None)
    store.record(error("other"), 60)
    clock.now += 100
    second = store.get(store.record(EVENT, 60)[0])
    assert (second.is_regression, second.earlier) == (True, 1)
    assert second.last_before == clock.now - 100
    assert not store.get(first.id).is_regression


def test_other_errors_from_the_same_time(store, clock):
    store.record(error("old"), 60)
    clock.now += 1000
    near, _ = store.record(error("near"), 60)
    incident = store.get(store.record(EVENT, 60)[0])
    assert [other.id for other in store.others(incident, 60)] == [near]


def test_a_storm_gets_one_lead(store):
    ids = open_all(store, "abcde")
    assert [store.get(n).state for n in ids] == ["new"] + ["grouped"] * 4
    lead = store.get(ids[0])
    assert lead.lead is None and lead.grouped == tuple(
        f"#{n} ERROR {name}" for n, name in zip(ids[1:], "bcde", strict=True)
    )
    assert store.get(ids[1]).lead == ids[0]
    assert f"#{ids[0]}" in store.get(ids[1]).result["reason"]


def test_a_few_or_slow_errors_are_not_a_storm(store, clock):
    assert {store.get(n).state for n in open_all(store, "abc")} == {"new"}
    clock.now += 61
    for name in "defgh":
        clock.now += 30
        open_all(store, name)
    assert {incident.state for incident in store.recent()} == {"new"}


def test_a_slow_lead_still_collects_errors(store, clock):
    lead = open_all(store, "abcde")[0]
    clock.now += 50
    open_all(store, "fghi")
    clock.now += 50  # the lead itself opened too long ago to count
    late = open_all(store, "j")[0]
    assert store.get(late).lead == lead


def test_errors_after_the_alert_are_summed_up_later(store, clock):
    first = open_all(store, "abcd")[0]
    store.set_ready(first, {"report": {}})
    store.set_sent(first)
    second, *rest = open_all(store, "efg")
    follow_up = store.get(second)
    assert follow_up.state == "ready" and f"#{first}" in follow_up.result["reason"]
    assert len(follow_up.grouped) == 2 and {store.get(n).lead for n in rest} == {second}
    assert store.next_in_state("ready") is None and store.next_in_state("new") is None
    clock.now += 61
    assert store.next_in_state("ready").id == second


def test_an_ignored_lead_passes_the_role_on(store):
    ids = open_all(store, "abcde")
    store.set_ignored(ids[0], "never report a")
    lead = store.next_in_state("new")
    assert lead.id == ids[1] and lead.result is None and lead.lead is None
    assert len(lead.grouped) == 3 and store.get(ids[0]).grouped == ()
    assert store.get(ids[4]).lead == ids[1]


def test_an_alert_is_outdated_when_something_changes(store, clock):
    incident_id, _ = store.record(EVENT, 60)
    store.save_alert(incident_id, "7", "5", "9")
    store.set_shown(store.get(incident_id))
    assert store.next_outdated_alert() is None

    def refresh():
        alert = store.next_outdated_alert()
        assert (alert.message, alert.thread, alert.attempts) == ("5", "9", 0)
        store.set_shown(alert.incident)
        assert store.next_outdated_alert() is None
        return alert.incident

    updates = []
    for _ in range(59):
        store.record(EVENT, 60)
        if store.next_outdated_alert():
            updates.append(refresh().count)
    assert updates == [5, 10, 25, 50]
    store.set_reaction(incident_id, "right")
    assert refresh().verdict == "right"
    store.set_feedback(incident_id, "wrong")
    assert refresh().verdict == "wrong"
    store.save_pull(incident_id, "https://pull/1")
    assert refresh().pull == "https://pull/1"


def test_a_change_during_an_update_is_not_lost(store):
    incident_id, _ = store.record(EVENT, 60)
    store.save_alert(incident_id, "7", "5")
    sent = store.get(incident_id)
    store.set_feedback(incident_id, "wrong")
    store.set_shown(sent)
    assert store.next_outdated_alert().incident.verdict == "wrong"


def test_milestones_never_end():
    seen, count = [], 0
    while count < 100_000:
        count = next_milestone(count)
        seen.append(count)
    assert seen[:3] == [5, 10, 25] and seen[-4:] == [20_000, 40_000, 80_000, 160_000]


def test_alerts_from_an_older_version_are_left_alone(store):
    incident_id, _ = store.record(EVENT, 60)
    store.save_alert(incident_id, "7", "5")
    store._db.execute("DELETE FROM live_alerts")
    store.set_feedback(incident_id, "wrong")
    assert store.next_outdated_alert() is None


def test_usage_adds_up(store):
    store.add_usage("scan", "a", 0.5, 1, 2, 3, 4)
    store.add_usage("scan", "a", None, 10, 20, 30, 40)
    (row,) = store.model_usage()
    assert (row.requests, row.unpriced, row.cost) == (2, 1, 0.5)
    tokens = (row.input_tokens, row.output_tokens, row.cache_creation_tokens, row.cache_read_tokens)
    assert tokens == (11, 22, 33, 44)


def test_spending_of_today_survives_a_restart_but_not_midnight(store, clock, tmp_path):
    clock.now = 86_400 * 20_000.0
    assert store.usage_today() == Usage()
    store.add_usage("scan", "a", 0.5, 1, 2, 3, 4)
    store.add_usage("draft", "b", 0.25, 1)
    store.add_usage("draft", "mystery", None, 10)
    store.close()
    store = Store(tmp_path / "t.db", clock)
    clock.now += 86_399
    today = store.usage_today()
    assert (today.cost, today.requests, today.unpriced, today.input_tokens) == (0.75, 3, 1, 12)
    clock.now += 1
    assert store.usage_today() == Usage()
    assert sum(row.cost for row in store.model_usage()) == 0.75


def test_read_only_sees_changes_but_makes_none(store, clock, tmp_path):
    path = tmp_path / "t.db"
    reader = Store(path, clock, read_only=True)
    incident_id, _ = store.record(EVENT, 60)
    assert reader.get(incident_id).signature == "ERROR boom"  # still only in the WAL
    for change in (
        lambda: reader.set_sent(incident_id),
        lambda: reader.add_usage("scan", "a", 1.0),
        lambda: reader._db.execute("CREATE TABLE x (y)"),
    ):
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            change()
    assert store.get(incident_id).state == "new"


def test_read_only_needs_a_database(tmp_path):
    with pytest.raises(sqlite3.OperationalError):
        Store(tmp_path / "missing.db", read_only=True)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root may write anywhere")
def test_read_only_works_in_a_folder_that_cannot_be_written(tmp_path):
    folder = tmp_path / "backup #1?"  # characters that mean something in a URI
    folder.mkdir()
    store = Store(folder / "t.db")
    store.record(EVENT, 60)
    store.close()
    folder.chmod(0o555)
    try:
        reader = Store(folder / "t.db", read_only=True)
        assert len(reader.recent()) == 1
        reader.close()
        assert [path.name for path in folder.iterdir()] == ["t.db"]
    finally:
        folder.chmod(0o755)


def test_find(store, clock):
    boom, _ = store.record(EVENT, 60)
    other, _ = store.record(make_event("web.log", ["ERROR 100% of disk_a used"]), 60)
    store.set_ready(boom, {"report": {"title": "Kaputt", "confidence": "high"}})
    store.set_feedback(boom, "wrong", "it was the cache")

    def ids(**filters):
        return [key for key, _ in store.find(**filters)]

    assert ids() == [other, boom]
    assert ids(state="ready") == ids(confidence="high") == ids(sources=["app.log"]) == [boom]
    assert ids(confidence="none") == [other] and ids(sources=[]) == []
    assert ids(text="kaputt") == ids(text="THE CACHE") == [boom]
    assert ids(text="100%") == ids(text="disk_a") == [other]
    assert ids(text="1%0") == ids(text="disk-a") == ids(text="' OR 1=1 --") == []
    assert ids(state="ready", text="disk") == []
    assert store.verdicts() == [("high", "unknown", "wrong", 1)]
