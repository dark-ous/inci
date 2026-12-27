import httpx2
import pytest

from inci.agent.investigate import _briefing
from inci.notify.discord import Notifier
from inci.notify.feedback import POLL_SECONDS, Reactions, stats, verdict_of
from inci.redact import Redactor
from inci.sources.detector import make_event
from inci.store import Store

REPORT = {
    "title": "t",
    "category": "unknown",
    "root_cause": "old cause",
    "confidence": "high",
    "evidence": [],
    "suggested_fix": "f",
}


def reaction(name, count, me=False):
    return {"emoji": {"name": name}, "count": count, "me": me}


class Clock:
    now = 1_700_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t.db", Clock())


def diagnosed(store, text="ERROR boom"):
    store._clock.now += 100
    incident_id, _ = store.record(make_event("app.log", [text]), 60)
    store.set_ready(incident_id, {"report": REPORT, "model": "m"})
    return incident_id


@pytest.mark.parametrize(
    "reactions,expected",
    [
        ([], None),
        ([reaction("✅", 1)], "right"),
        ([reaction("❌", 2), reaction("✅", 1)], "wrong"),
        ([reaction("❌", 1), reaction("✅", 1)], None),
        ([reaction("✅", 1, me=True)], None),
        ([reaction("🎉", 5)], None),
    ],
)
def test_verdict(reactions, expected):
    assert verdict_of({"reactions": reactions}) == expected


def test_alert_is_remembered_and_reactions_are_followed(store, make_settings):
    message = {"id": "5", "channel_id": "7", "reactions": []}
    asked = []

    def discord(request):
        asked.append(request)
        return httpx2.Response(200, json=message)

    client = httpx2.Client(transport=httpx2.MockTransport(discord))
    settings = make_settings(
        discord_webhook_url="https://discord.example/hook?thread_id=9",
        discord_bot_token="bot-token",
    )
    incident_id = diagnosed(store)
    sent = Notifier(settings, Redactor(), client).send(store.get(incident_id))
    assert dict(asked[0].url.params) == {"thread_id": "9", "wait": "true"}
    assert "React with" in asked[0].content.decode()
    store.save_alert(incident_id, *sent)

    reactions = Reactions(settings, store, client)
    message["reactions"] = [reaction("❌", 1)]
    reactions.poll(0)
    assert asked[-1].method == "GET" and asked[-1].url.path.endswith("/channels/7/messages/5")
    assert store.get(incident_id).verdict == "wrong"
    message["reactions"] = []
    reactions.poll(1)
    assert store.get(incident_id).verdict == "wrong"  # too soon to ask again
    reactions.poll(POLL_SECONDS)
    assert store.get(incident_id).verdict is None
    # An answer on the command line is more deliberate, so reactions do not replace it.
    store.set_feedback(incident_id, "right", "yes")
    message["reactions"] = [reaction("❌", 3)]
    reactions.poll(POLL_SECONDS * 2)
    assert store.get(incident_id).verdict == "right"


def test_discord_problems_are_survived(store, make_settings):
    store.save_alert(diagnosed(store), "7", "5")
    client = httpx2.Client(transport=httpx2.MockTransport(lambda request: httpx2.Response(403)))
    Reactions(make_settings(discord_bot_token="bot-token"), store, client).poll(0)


def test_no_requests_without_a_bot(store, make_settings):
    store.save_alert(diagnosed(store), "7", "5")
    client = httpx2.Client(transport=httpx2.MockTransport(lambda request: 1 / 0))
    Reactions(make_settings(), store, client).poll(0)


def test_next_diagnosis_sees_the_correction(store):
    first = diagnosed(store)
    store.set_feedback(first, "wrong", "it was the cache")
    current = store.get(diagnosed(store))
    briefing = _briefing(current, store.previous(current))
    assert "marked this diagnosis as wrong" in briefing and "it was the cache" in briefing
    # A confirmed diagnosis is preferred over a newer one nobody checked.
    store.set_feedback(first, "right")
    diagnosed(store)
    current = store.get(diagnosed(store))
    assert "A person confirmed" in _briefing(current, store.previous(current))


def test_stats(store):
    assert stats(store) == "No diagnoses yet."
    ids = [diagnosed(store, f"ERROR {word}") for word in ("a", "b", "c")]
    assert "reviewed by a person: 0" in stats(store)
    store.set_feedback(ids[0], "right")
    store.set_feedback(ids[1], "wrong")
    text = stats(store)
    assert "Diagnoses: 3, reviewed by a person: 2" in text and "1 of 2 right (50%)" in text


def test_opens_a_database_from_an_older_version(tmp_path):
    path = tmp_path / "old.db"
    old = Store(path)
    old._db.executescript("DROP TABLE feedback; DROP TABLE alerts; DROP TABLE storms;")
    diagnosed_id, _ = old.record(make_event("app.log", ["ERROR boom"]), 60)
    old.close()
    assert Store(path).get(diagnosed_id).verdict is None
