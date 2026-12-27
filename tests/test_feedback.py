import httpx2
import pytest

from inci.agent.investigate import _briefing
from inci.notify import Notifier
from inci.notify.feedback import POLL_SECONDS, Reactions, spend_today, stats, verdict_of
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


def test_stats_show_tokens_cost_and_steps(store):
    first, second = diagnosed(store, "ERROR a"), diagnosed(store, "ERROR b")
    for incident_id, steps in ((first, 3), (second, 6)):
        result = {"report": REPORT, "model": "m", "steps": steps, "cache_read_tokens": 0}
        store.set_ready(incident_id, result)
    store.add_usage("investigation", "claude-opus-5-6", 0.5, 1000, 200, 30, 4000)
    store.add_usage("investigation", "claude-opus-5-6", 0.25, 1000, 200, 30, 4000)
    store.add_usage("scan", "claude-haiku-5-5", 0.01, 500, 10)
    text = stats(store)
    assert "Average steps per diagnosis: 4.5" in text
    assert "Tokens: 2,500 in, 60 written to cache, 8,000 read from cache, 410 out" in text
    assert "Estimated cost: $0.7600\n" in text and "npriced" not in text
    assert "2 requests, $0.7500" in text and "1 request, $0.0100" in text


def test_stats_say_what_has_no_price(store):
    store.add_usage("scan", "mystery-1", None, 500, 10)
    text = stats(store)
    assert "Estimated cost: unpriced" in text and "$" not in text
    store.add_usage("draft", "claude-opus-5-6", 2.5, 500, 10)
    text = stats(store)
    assert "Estimated cost: $2.50 + 1 unpriced" in text
    assert "Unpriced: 1 of 2 requests, no known price for mystery-1" in text


def test_stats_show_today_and_the_limit(store):
    assert "Today (UTC): $0.0000 of the $5.00 daily limit" in stats(store, daily_limit=5)
    store.add_usage("draft", "claude-opus-5-6", 4.5, 500)
    assert stats(store).splitlines()[-1] == "Today (UTC): $4.50"
    store.add_usage("draft", "mystery-1", None, 500)
    store.add_usage("draft", "claude-opus-5-6", 0.5, 500)
    assert spend_today(store, 5) == (
        "Today (UTC): $5.00 of the $5.00 daily limit + 1 request without a known price, "
        "limit reached"
    )
    store._clock.now += 86_400
    assert stats(store).splitlines()[-1] == "Today (UTC): $0.0000"


def test_stats_do_not_price_diagnoses_from_older_versions(store):
    old = {"report": REPORT, "model": "claude-opus-5-6", "steps": 2}
    store.set_ready(diagnosed(store), old | {"input_tokens": 90_000, "output_tokens": 1000})
    text = stats(store)
    assert "Not included: 1 diagnosis from" in text and "90,000 tokens in" in text
    assert "$" not in text


def test_stats_show_ignored_rules_and_noise(store):
    for word, repeats in (("a", 1), ("b token=hunter22", 7), ("c", 3)):
        for _ in range(repeats):
            incident_id, _ = store.record(make_event(f"{word[0]}.log", [f"ERROR {word}"]), 60)
        if word != "a":
            store.set_ignored(incident_id, "Never report health checks.")
    store._clock.now += 100
    store.record(make_event("c.log", ["ERROR c"]), 60)
    text = stats(store)
    assert text.startswith("No diagnoses yet.") and "hunter22" not in text
    assert "2x Never report health checks." in text
    errors = text.split("Noisiest errors:\n")[1].split("\n\n")[0].splitlines()
    assert errors[0].split()[:4] == ["7x", "in", "1", "incident"] and "ERROR b" in errors[0]
    assert errors[1].split()[:4] == ["4x", "in", "2", "incidents"] and "ERROR c" in errors[1]
    logs = text.split("Noisiest logs:\n")[1].splitlines()
    assert [line.split()[-1] for line in logs] == ["b.log", "c.log", "a.log"]


def test_only_diagnosed_alerts_are_judged(store):
    judged = diagnosed(store, "ERROR a")
    other, _ = store.record(make_event("app.log", ["ERROR b"]), 60)
    store.set_ready(other, {"reason": "daily limit"})
    for incident_id in (judged, other):
        store.save_alert(incident_id, "7", "5")
    assert [row[0] for row in store.recent_alerts(1000, 20)] == [judged]
