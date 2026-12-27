import json
from dataclasses import replace

import httpx2
import pytest

from inci.notify import Notifier, NotifyError, discord_payload, render_text
from inci.redact import Redactor
from inci.sources.detector import make_event
from inci.store import Store

URL = "https://discord.example/hook/private-part"
REPORT = {
    "title": "Orders table is missing",
    "category": "database",
    "root_cause": "The migration never ran. [click](https://evil.example)",
    "confidence": "high",
    "evidence": [{"source": "app.log", "quote": "``` password=hunter22"}],
    "suggested_fix": "Run the migration.",
    "open_questions": "",
}


@pytest.fixture
def incident(tmp_path):
    store = Store(tmp_path / "t.db")
    incident_id, _ = store.record(make_event("app.log", ["ERROR boom"]), 60)

    def make(result):
        store.set_ready(incident_id, result)
        return store.get(incident_id)

    return make


def notifier(make_settings, status=204):
    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return httpx2.Response(status)

    client = httpx2.Client(transport=httpx2.MockTransport(handler))
    return Notifier(make_settings(discord_webhook_url=URL), Redactor(), client), sent


def test_sends_safe_embed(incident, make_settings):
    target, sent = notifier(make_settings)
    target.send(incident({"report": REPORT}))
    (payload,) = sent
    text = json.dumps(payload)
    assert "hunter22" not in text and "](" not in text
    assert payload["allowed_mentions"] == {"parse": []}


def test_respects_discord_size_limits(incident):
    long = {
        k: v * 500 if isinstance(v, str) and k not in ("confidence", "category") else v
        for k, v in REPORT.items()
    }
    long |= {"evidence": [{"source": "s", "quote": "q" * 3000}], "open_questions": "o" * 5000}
    embed = discord_payload(replace(incident({"report": long}), grouped=("#2 " + "g" * 300,) * 30))[
        "embeds"
    ][0]
    assert len(embed["title"]) <= 256
    assert all(len(f["value"]) <= 1024 for f in embed["fields"])
    total = len(embed["title"] + embed["description"] + embed["footer"]["text"])
    assert total + sum(len(f["name"] + f["value"]) for f in embed["fields"]) <= 6000


def test_redaction_cannot_break_size_limits(incident, make_settings):
    target, sent = notifier(make_settings)
    target.send(incident({"report": REPORT | {"suggested_fix": "token=a " * 128}}))
    assert all(len(f["value"]) <= 1024 for f in sent[0]["embeds"][0]["fields"])


def test_undiagnosed_alert_shows_the_error(incident):
    embed = discord_payload(incident({"reason": "daily limit reached"}))["embeds"][0]
    assert "daily limit reached" in embed["description"] and "boom" in str(embed["fields"])


def test_failure_does_not_leak_webhook(incident, make_settings):
    target, _ = notifier(make_settings, status=404)
    with pytest.raises(NotifyError) as error:
        target.send(incident({"report": REPORT}))
    assert "404" in str(error.value) and "private-part" not in str(error.value)


@pytest.mark.parametrize(
    "status,permanent",
    [(400, True), (401, True), (404, True), (429, False), (500, False), (503, False)],
)
def test_knows_which_failures_are_permanent(make_settings, status, permanent):
    target, _ = notifier(make_settings, status)
    with pytest.raises(NotifyError) as error:
        target.send_pull(1, "https://pull/1")
    assert error.value.permanent is permanent


def test_an_unreachable_discord_is_not_permanent(make_settings):
    def refuse(request):
        raise httpx2.ConnectError("refused")

    client = httpx2.Client(transport=httpx2.MockTransport(refuse))
    with pytest.raises(NotifyError) as error:
        Notifier(make_settings(discord_webhook_url=URL), Redactor(), client).channels[0].send_test()
    assert error.value.permanent is False


def test_prints_without_webhook(incident, make_settings, capsys):
    Notifier(make_settings(), Redactor()).send(incident({"report": REPORT}))
    assert "Run the migration." in capsys.readouterr().out


def fields(incident):
    embed = discord_payload(incident)["embeds"][0]
    return {field["name"]: field["value"] for field in embed["fields"]}


def test_shows_if_the_error_is_new(incident):
    new = incident({"report": REPORT})
    assert fields(new)["Status"] == "FIRST SEEN" and "Status: FIRST SEEN" in render_text(new)
    back = replace(new, earlier=1, last_before=1_700_000_000.0)
    expected = "REGRESSION: happened once before, last on 2023-11-14 22:13 UTC"
    assert fields(back)["Status"] == expected and f"Status: {expected}" in render_text(back)


def test_an_outage_alert_lists_the_other_errors(incident, make_settings):
    found = incident({"report": REPORT})
    assert not any("same time" in name for name in fields(found))
    grouped = tuple(f"#{n} password=hunter22 @everyone {'x' * 300}" for n in range(2, 32))
    target, sent = notifier(make_settings)
    target.send(replace(found, grouped=grouped))
    embed = sent[0]["embeds"][0]
    (listed,) = [
        f["value"] for f in embed["fields"] if f["name"] == "Started at the same time (30)"
    ]
    assert "#2 " in listed and "and 24 more" in listed and "hunter22" not in listed
    assert len(listed) <= 1024
    assert fields(replace(found, lead=1))["Reported with"] == "#1"


def recorder(make_settings, url, status=200, **settings):
    asked = []

    def handler(request):
        asked.append(request)
        return httpx2.Response(status, json={"id": "5", "channel_id": "7"})

    client = httpx2.Client(transport=httpx2.MockTransport(handler))
    settings = make_settings(discord_webhook_url=url, **settings)
    return Notifier(settings, Redactor(), client), asked


@pytest.mark.parametrize("url,thread", [(URL, ""), (URL + "?thread_id=9", "9")])
def test_updates_the_same_message(incident, make_settings, url, thread):
    target, asked = recorder(make_settings, url)
    found = incident({"report": REPORT})
    sent = target.send(found)
    assert sent == ("7", "5", thread)
    target.update(replace(found, count=50, verdict="wrong", pull="https://pull/1"), "5", thread)
    request = asked[1]
    assert request.method == "PATCH" and request.url.path == "/hook/private-part/messages/5"
    assert dict(request.url.params) == ({"thread_id": thread} if thread else {})
    assert "authorization" not in request.headers  # the webhook needs no bot
    payload = json.loads(request.content)
    assert "username" not in payload and payload["allowed_mentions"] == {"parse": []}
    shown = {field["name"]: field["value"] for field in payload["embeds"][0]["fields"]}
    assert shown["Seen"] == "50×" and shown["Draft pull request"] == "https://pull/1"
    assert shown["Review"] == "Marked wrong by a person"
    assert "hunter22" not in request.content.decode()


def test_the_thread_of_the_message_wins(incident, make_settings):
    target, asked = recorder(make_settings, URL + "?thread_id=new")
    found = incident({"report": REPORT})
    target.update(found, "5", "old")
    target.update(found, "5")
    assert [request.url.params["thread_id"] for request in asked] == ["old", "new"]


@pytest.mark.parametrize("status,permanent", [(404, True), (429, False), (500, False)])
def test_a_failed_update_hides_the_webhook(incident, make_settings, status, permanent):
    target, _ = recorder(make_settings, URL, status)
    with pytest.raises(NotifyError) as error:
        target.update(incident({"report": REPORT}), "5")
    assert error.value.permanent is permanent and "private-part" not in str(error.value)


def test_an_update_without_a_webhook_does_nothing(incident, make_settings, capsys):
    Notifier(make_settings(), Redactor()).update(incident({"report": REPORT}), "5")
    assert capsys.readouterr().out == ""


def test_no_hint_to_draft_what_is_drafted(incident, make_settings, tmp_path):
    target, asked = recorder(make_settings, URL, github_repo="me/shop", source_dir=tmp_path)
    found = incident({"report": REPORT})
    target.update(found, "5")
    target.update(replace(found, pull="https://pull/1"), "5")
    assert ["inci pr" in request.content.decode() for request in asked] == [True, False]


def test_text_shows_the_review_and_pull_request(incident):
    found = incident({"report": REPORT})
    text = render_text(replace(found, verdict="wrong", note="the cache", pull="https://pull/1"))
    assert "Marked wrong by a person" in text and "the cache" in text
    assert text.count("https://pull/1") == 1
