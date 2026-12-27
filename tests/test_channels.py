"""The channels besides Discord, and how alerts are spread over all of them."""

import hashlib
import hmac
import html
import json
import re
import smtplib
from dataclasses import replace

import httpx2
import pytest

from inci.notify import Notifier, NotifyError, digest
from inci.notify.base import clip_escaped, one_line
from inci.notify.email import Email
from inci.notify.pagerduty import pagerduty_payload
from inci.notify.slack import escape, slack_payload
from inci.notify.telegram import MAX_MESSAGE, telegram_text
from inci.redact import Redactor
from inci.service import DIGEST_RETRY_SECONDS, MAX_DELIVERIES, Service
from inci.sources.detector import make_event
from inci.store import Period, Store

REPORT = {
    "title": "Orders <table> & co",
    "category": "database",
    "root_cause": "The migration <!channel> never ran & <https://evil.example|click>",
    "confidence": "high",
    "evidence": [{"source": "app.log", "quote": "``` password=hunter22 </pre><b>x"}],
    "suggested_fix": "Run <b>it</b>.",
    "open_questions": "",
}
LONG = REPORT | {
    "title": "<&>" * 300,
    "root_cause": "<&>" * 3000,
    "suggested_fix": "&" * 9000,
    "open_questions": "<" * 9000,
    "evidence": [{"source": "s", "quote": "&<>" * 3000}],
}
ALL = {
    "discord_webhook_url": "https://discord.example/hook/private",
    "slack_webhook_url": "https://slack.example/private",
    "telegram_bot_token": "12345:private",
    "telegram_chat_id": "-100",
    "pagerduty_routing_key": "private-key",
    "webhook_url": "https://hook.example/private",
    "webhook_secret": "private-secret",
}
MAIL = {
    "smtp_host": "mail.example",
    "smtp_from": "Inci <inci@x.example>",
    "smtp_to": "a@x.example,b@x.example",
}


class Clock:
    now = 1_700_000_000.0

    def __call__(self):
        return self.now


class Web:
    """Every HTTP service at once. `broken` maps a part of a host name to a status or an error."""

    def __init__(self):
        self.asked, self.broken = [], {}

    def __call__(self, request):
        self.asked.append(request)
        for host, problem in self.broken.items():
            if host in request.url.host:
                if isinstance(problem, Exception):
                    raise problem
                return httpx2.Response(problem)
        return httpx2.Response(200, json={"id": "5", "channel_id": "7"})

    @property
    def client(self):
        return httpx2.Client(transport=httpx2.MockTransport(self))

    def hosts(self):
        found = [request.url.host for request in self.asked]
        self.asked.clear()
        return found


@pytest.fixture
def web():
    return Web()


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t.db", Clock())


@pytest.fixture
def incident(store):
    def make(result=None, line="ERROR boom <x> & token=hunter22"):
        incident_id, _ = store.record(make_event("app.log", [line]), 60)
        store.set_ready(incident_id, result or {"report": REPORT})
        return store.get(incident_id)

    return make


def body(request):
    return json.loads(request.content)


# What each channel sends


def test_clipping_never_cuts_an_escape():
    assert clip_escaped("a<b", 6, html.escape) == "a&lt;b"
    assert clip_escaped("<<<<", 10, html.escape) == "&lt;&lt;…"
    assert clip_escaped("abcdef", 4, html.escape) == "abc…"


def test_slack_blocks(incident, web, make_settings):
    settings = make_settings(slack_webhook_url=ALL["slack_webhook_url"])
    Notifier(settings, Redactor(), web.client).send(incident())
    payload = body(web.asked[0])
    assert payload["unfurl_links"] is False and payload["unfurl_media"] is False
    assert payload["text"] == "#1 Orders &lt;table&gt; &amp; co"
    text = json.dumps(payload)
    assert not re.search("<[!@#h]", text) and "hunter22" not in text
    assert "&lt;!channel&gt;" in text and "Seen" in text and "app.log" in text
    assert "inci feedback 1 right|wrong" in text
    assert text.count("```") == 2  # the quote cannot end its own block


def test_slack_limits(incident):
    grouped = ("#2 " + "<" * 300,) * 30
    found = replace(incident({"report": LONG}), grouped=grouped, lead=1, verdict="wrong")
    payload = slack_payload(found, "hint")
    assert len(payload["blocks"]) <= 50
    for block in payload["blocks"]:
        if "text" in block:
            assert len(block["text"]["text"]) <= 3000
        assert len(block.get("fields", [])) <= 10
        assert all(len(field["text"]) <= 2000 for field in block.get("fields", []))
    assert not re.search(r"&(?!amp;|lt;|gt;)", json.dumps(payload))


def test_slack_links_a_pull_request(web, make_settings):
    settings = make_settings(slack_webhook_url=ALL["slack_webhook_url"])
    Notifier(settings, Redactor(), web.client).send_pull(1, "https://pull/1?a=1&b=2")
    (block,) = body(web.asked[0])["blocks"]
    assert "<https://pull/1?a=1&amp;b=2>" in block["text"]["text"]
    assert escape("<&>") == "&lt;&amp;&gt;"


def test_telegram_message(incident, web, make_settings):
    settings = make_settings(telegram_bot_token="12345:private", telegram_chat_id="-100")
    Notifier(settings, Redactor(), web.client).send(incident())
    (request,) = web.asked
    assert str(request.url) == "https://api.telegram.org/bot12345:private/sendMessage"
    payload = body(request)
    assert payload["chat_id"] == "-100" and payload["parse_mode"] == "HTML"
    assert payload["link_preview_options"] == {"is_disabled": True}
    assert "Orders &lt;table&gt; &amp; co" in payload["text"]
    assert "hunter22" not in payload["text"] and "&lt;/pre&gt;&lt;b&gt;x" in payload["text"]


@pytest.mark.parametrize("report", [REPORT, LONG])
def test_telegram_limits_and_closed_tags(incident, report):
    found = replace(incident({"report": report}), grouped=("#2 " + "&" * 300,) * 30)
    text = telegram_text(found, "hint")
    assert len(text) <= MAX_MESSAGE and "Confidence" in text and text.endswith("hint")
    opened, closed = re.findall(r"<(\w+)>", text), re.findall(r"</(\w+)>", text)
    assert sorted(opened) == sorted(closed)
    assert not re.search(r"&(?!amp;|lt;|gt;|quot;|#x27;)", text)


def test_pagerduty_event(incident, web, make_settings):
    settings = make_settings(pagerduty_routing_key="private-key")
    target, found = Notifier(settings, Redactor(), web.client), incident()
    target.send(found)
    (request,) = web.asked
    payload = body(request)
    assert str(request.url) == "https://events.pagerduty.com/v2/enqueue"
    assert payload["event_action"] == "trigger" and payload["routing_key"] == "private-key"
    assert payload["dedup_key"] == f"inci:{found.fingerprint}"
    assert payload["payload"]["severity"] == "error" and payload["payload"]["source"] == "app.log"
    assert "hunter22" not in request.content.decode()
    # Nobody is woken up by a pull request, a digest or a test.
    target.send_pull(1, "https://pull/1")
    target.send_digest("All quiet", [])
    assert len(web.asked) == 1
    target.channels[0].send_test()
    assert body(web.asked[1])["event_action"] == "resolve"


def test_pagerduty_limits(incident):
    payload = pagerduty_payload(incident({"report": LONG | {"title": "a\n" * 3000}}), "k")
    summary = payload["payload"]["summary"]
    assert len(summary) <= 1024 and "\n" not in summary


def test_signed_webhook(incident, web, make_settings):
    settings = make_settings(webhook_url=ALL["webhook_url"], webhook_secret="private-secret")
    target = Notifier(settings, Redactor(), web.client)
    target.send(incident())
    target.send_pull(1, "https://pull/1")
    target.send_digest("t", ["l"])
    target.channels[0].send_test()
    for request in web.asked:
        expected = hmac.new(b"private-secret", request.content, hashlib.sha256).hexdigest()
        assert request.headers["X-Inci-Signature-256"] == f"sha256={expected}"
        assert request.headers["Content-Type"] == "application/json"
    documents = [body(request) for request in web.asked]
    assert [d["event"] for d in documents] == ["incident", "pull_request", "digest", "test"]
    sent = documents[0]["incident"]
    assert sent["id"] == 1 and sent["report"]["confidence"] == "high" and "sent_at" in documents[0]
    assert "hunter22" not in web.asked[0].content.decode()


def test_webhook_without_a_secret(incident, web, make_settings):
    settings = make_settings(webhook_url="http://localhost:1/x")
    Notifier(settings, Redactor(), web.client).send(incident({"reason": "limit"}))
    assert "X-Inci-Signature-256" not in web.asked[0].headers
    assert body(web.asked[0])["incident"]["not_diagnosed"] == "limit"


@pytest.mark.parametrize(
    "name", ["discord_webhook_url", "slack_webhook_url", "webhook_url", "pagerduty_routing_key"]
)
@pytest.mark.parametrize("problem", [404, httpx2.ConnectError("private")])
def test_failures_hide_credentials(incident, web, make_settings, name, problem, caplog):
    web.broken = {"": problem}
    with pytest.raises(NotifyError) as error:
        Notifier(make_settings(**{name: ALL[name]}), Redactor(), web.client).send(incident())
    assert error.value.permanent is (problem == 404)
    assert "private" not in str(error.value) + caplog.text


# Email


class Mail:
    def __init__(self, error=None, refused=None):
        self.error, self.refused, self.sent, self.closed = error, refused or {}, [], 0

    def __call__(self):
        return self

    def send_message(self, message):
        if self.error:
            raise self.error
        self.sent.append(message)
        return self.refused

    def quit(self):
        self.closed += 1
        raise smtplib.SMTPServerDisconnected("too late to matter")


def test_email(incident, make_settings):
    mail, found = Mail(), incident({"report": REPORT | {"title": "a\r\nBcc: x@x.example\u2028b"}})
    channel = Email(make_settings(**MAIL), mail)
    channel.send(found, "hint")
    channel.send_pull(found, "Draft", "https://pull/1")
    alert, pull = mail.sent
    assert alert["Subject"] == "[Inci] #1 a Bcc: x@x.example b" and alert["Bcc"] is None
    assert alert["To"] == "a@x.example, b@x.example"
    assert "Run <b>it</b>." in alert.get_content() and "hint" in alert.get_content()
    assert alert["Auto-Submitted"] == "auto-generated" and mail.closed == 2
    # The draft answers the alert, and both belong to the thread of this error.
    assert pull["Subject"] == f"Re: {alert['Subject']}"
    assert pull["In-Reply-To"] == alert["Message-ID"]
    thread = f"<inci-{found.fingerprint}@x.example>"
    assert alert["In-Reply-To"] == thread and pull["References"].split()[0] == thread


def test_the_same_error_again_joins_the_thread(incident, make_settings, store):
    mail, first = Mail(), incident()
    channel = Email(make_settings(**MAIL), mail)
    channel.send(first, "")
    channel.send(first, "")
    store._clock.now += 7200
    channel.send(incident(), "")
    one, again, later = mail.sent
    assert one["Message-ID"] == again["Message-ID"] != later["Message-ID"]
    assert one["References"] == later["References"]


@pytest.mark.parametrize(
    "error,permanent",
    [
        (smtplib.SMTPAuthenticationError(535, b"private"), True),
        (smtplib.SMTPDataError(451, b"private"), False),
        (smtplib.SMTPRecipientsRefused({"private@x.example": (550, b"private")}), True),
        (smtplib.SMTPRecipientsRefused({"private@x.example": (450, b"private")}), False),
        (smtplib.SMTPNotSupportedError("private"), True),
        (smtplib.SMTPServerDisconnected("private"), False),
        (ConnectionRefusedError("private"), False),
        (TimeoutError("private"), False),
    ],
)
def test_email_failures(incident, make_settings, error, permanent):
    with pytest.raises(NotifyError) as failure:
        Email(make_settings(**MAIL), Mail(error)).send(incident(), "")
    assert failure.value.permanent is permanent and "private" not in str(failure.value)


def test_a_partly_refused_email_is_not_sent_again(incident, make_settings, caplog):
    mail = Mail(refused={"private@x.example": (550, b"no")})
    Email(make_settings(**MAIL), mail).send(incident(), "")
    assert "refused 1 of the recipients" in caplog.text and "private" not in caplog.text


@pytest.mark.parametrize("tls,kind", [("starttls", "SMTP"), ("ssl", "SMTP_SSL"), ("none", "SMTP")])
def test_email_connection(make_settings, monkeypatch, tls, kind):
    steps = []

    def server(name):
        class Server:
            def __init__(self, host, port, **options):
                steps.append((name, host, port, options["timeout"]))
                self.verified = options.get("context")

            def starttls(self, context):
                steps.append(("starttls", context.check_hostname))

            def login(self, user, password):
                steps.append(("login", user, password))

            def send_message(self, message):
                return {}

            def quit(self):
                pass

        return Server

    for name in ("SMTP", "SMTP_SSL"):
        monkeypatch.setattr(smtplib, name, server(name))
    login = {} if tls == "none" else {"smtp_user": "u", "smtp_password": "p"}
    Email(make_settings(**MAIL, smtp_tls=tls, **login)).send_test()
    expected = [(kind, "mail.example", 587, 15)]
    expected += [("starttls", True)] if tls == "starttls" else []
    assert steps == expected + ([("login", "u", "p")] if login else [])


def test_a_failed_login_closes_the_connection(make_settings, monkeypatch):
    closed = []

    class Server:
        def __init__(self, *_, **__):
            pass

        def starttls(self, context):
            raise smtplib.SMTPNotSupportedError("no")

        def close(self):
            closed.append(1)

    monkeypatch.setattr(smtplib, "SMTP", Server)
    with pytest.raises(NotifyError) as error:
        Email(make_settings(**MAIL)).send_test()
    assert closed and error.value.permanent  # nothing was sent without encryption


def test_one_line():
    assert one_line("a\r\n\tb\x00c\u2028d") == "a b c d"


# Several channels at once


@pytest.fixture
def world(store, web, make_settings):
    class World:
        clock = store._clock

        def start(self, **settings):
            config = make_settings(**settings)
            target = Notifier(config, Redactor(), web.client, store)
            self.service = Service(config, store, target)
            return self

        def deliver(self, wait=0):
            self.clock.now += wait
            self.service._deliver()
            return web.hosts()

        def ready(self, line="ERROR boom"):
            incident_id, _ = store.record(make_event("app.log", [line]), 60)
            store.set_ready(incident_id, {"report": REPORT})
            return incident_id

    return World()


HOSTS = {
    "discord.example",
    "slack.example",
    "api.telegram.org",
    "events.pagerduty.com",
    "hook.example",
}


def test_everyone_gets_each_alert_once(world, store):
    number = world.start(**ALL).ready()
    assert set(world.deliver()) == HOSTS
    assert world.deliver(1e6) == [] and store.get(number).state == "sent"
    store.save_pull(number, "https://pull/1", announce=True)
    asked = world.deliver()
    assert set(asked) == HOSTS - {"events.pagerduty.com"}
    assert asked.count("slack.example") == 1


def test_only_the_channel_that_failed_is_tried_again(world, store, web):
    number = world.start(**ALL).ready()
    web.broken = {"slack": 503}
    assert set(world.deliver()) == HOSTS
    assert store.get(number).state == "sent"  # so a draft, for example, does not wait for Slack
    assert world.deliver() == []  # too soon
    assert world.deliver(31) == ["slack.example"]
    web.broken = {}
    assert world.deliver(31) == []  # the pauses grow
    assert world.deliver(31) == ["slack.example"]
    assert world.deliver(1e6) == []


def test_retries_survive_a_restart(world, web):
    world.start(**ALL).ready()
    web.broken = {"telegram": httpx2.ConnectError("down")}
    world.deliver()
    web.broken = {}
    assert world.start(**ALL).deliver(31) == ["api.telegram.org"]


def test_a_late_discord_message_is_still_kept_current(world, store, web):
    number = world.start(**ALL).ready()
    web.broken = {"discord": 503}
    world.deliver()
    assert store.recent_alerts(1e9, 5) == []
    web.broken = {}
    world.deliver(31)
    assert store.recent_alerts(1e9, 5) == [(number, "7", "5")]
    store.set_feedback(number, "wrong")
    assert world.deliver() == ["discord.example"]


def test_an_alert_that_everyone_refuses_is_unsent(world, store, web):
    number = world.start(**ALL).ready()
    web.broken = {"": 404}
    world.deliver()
    assert store.get(number).state == "unsent"
    assert world.deliver(1e6) == []


def test_a_refusal_is_not_repeated_while_others_are_down(world, store, web):
    world.start(discord_webhook_url=ALL["discord_webhook_url"], webhook_url=ALL["webhook_url"])
    number = world.ready()
    web.broken = {"discord": 404, "hook": 503}
    assert world.deliver() == ["discord.example", "hook.example"]
    assert store.get(number).state == "ready"
    assert world.deliver(31) == ["hook.example"]
    web.broken = {}
    assert world.deliver(61) == ["hook.example"] and store.get(number).state == "sent"


def test_a_crash_after_sending_does_not_repeat_it(world, store):
    number = world.start(slack_webhook_url=ALL["slack_webhook_url"]).ready()
    store.settle_channel("alert", number, "Slack", "sent")  # and then the process died
    assert world.deliver() == [] and store.get(number).state == "sent"
    other = world.ready("ERROR other")
    store.settle_channel("alert", other, "Slack", "failed")
    assert world.deliver() == [] and store.get(other).state == "unsent"


def test_giving_up_on_a_channel(world, store, web, caplog):
    world.start(**ALL).ready()
    web.broken = {"slack": 503}
    world.deliver()
    tries = sum(len(world.deliver(1801)) for _ in range(MAX_DELIVERIES + 5))
    assert tries == MAX_DELIVERIES - 1 and "giving up: Slack" in caplog.text


def test_a_channel_that_was_removed_is_dropped(world, store, web):
    world.start(**ALL).ready()
    web.broken = {"slack": 503}
    world.deliver()
    world.start(discord_webhook_url=ALL["discord_webhook_url"])
    assert world.deliver(31) == [] and store.next_delivery() is None


def test_a_failed_pull_request_message_is_tried_again(world, store, web):
    number = world.start(**ALL).ready()
    world.deliver()
    store.save_pull(number, "https://pull/1", announce=True)
    web.broken = {"telegram": 503}
    world.deliver()
    web.broken = {}
    world.clock.now += 31
    world.service._deliver()
    assert "https://pull/1" in body(web.asked[-1])["text"]
    assert web.hosts() == ["api.telegram.org"]


def test_prints_without_channels(world, store, web, capsys):
    number = world.start().ready()
    assert world.deliver() == []
    assert "Orders <table> & co" in capsys.readouterr().out
    store.save_pull(number, "https://pull/1", announce=True)
    world.deliver()
    assert "https://pull/1" in capsys.readouterr().out


def test_half_a_character_can_be_sent(world, store, web):
    world.start(**ALL).ready()
    store.set_ready(1, {"report": REPORT | {"title": "bad \ud83d end"}})
    assert set(world.deliver()) == HOSTS and store.get(1).state == "sent"


# The digest

DAY = 86400


def test_a_quiet_digest(world, store, web):
    world.start(slack_webhook_url=ALL["slack_webhook_url"], digest_hours=24)
    assert world.deliver() == [] and world.deliver(DAY - 1) == []
    world.clock.now += 1
    world.service._deliver()
    text = json.dumps(body(web.asked[0]))
    assert "All quiet" in text and "Ignored because of your rules: 0" in text
    assert "$0.0000" in text
    web.hosts()
    assert world.deliver(DAY - 1) == [] and world.start(
        slack_webhook_url=ALL["slack_webhook_url"], digest_hours=24
    ).deliver(1) == ["slack.example"]


def test_no_digest_unless_asked(world, store):
    world.start(slack_webhook_url=ALL["slack_webhook_url"])
    world.deliver()
    assert world.deliver(DAY * 30) == [] and store.due_digest(0) is None


def test_what_a_digest_says(store):
    store.record(make_event("a", ["ERROR before"]), 60)
    store._clock.now += 1
    store.add_usage("scan", "m", 5.0)
    store.add_usage("scan", "m", None)
    assert store.due_digest(DAY) is None
    since = store._clock.now
    store._clock.now += 100
    ids = [store.record(make_event("a", [f"ERROR {word}"]), 60)[0] for word in "bcdef"]
    store.record(make_event("a", ["ERROR c"]), 60)
    store.set_ready(ids[1], {"report": REPORT | {"title": "Many\nlines"}})
    store.set_unsent(ids[0])
    store.set_ignored(ids[2], "Never report d.")
    store._group([ids[3]], ids[4])
    store.add_usage("scan", "m", 0.25)
    store.add_usage("scan", "m", None)
    store._clock.now = since + DAY
    period = store.due_digest(DAY)
    title, lines = digest(store, period)
    assert title == "Inci digest: 4 incidents"
    assert lines == [
        "2023-11-14 22:13 UTC to 2023-11-15 22:13 UTC",
        f"#{ids[1]} 2× Many lines",
        f"#{ids[0]} 1× ERROR b (alert could not be sent)",
        f"#{ids[4]} 1× ERROR f",
        "1 incident reported together with another one",
        "Ignored because of your rules: 1",
        "Estimated model cost: $0.2500 (requests without a known price: 1)",
    ]
    store.finish_digest(period)
    store._clock.now += DAY
    title, lines = digest(store, store.due_digest(DAY))
    assert title == "Inci digest: All quiet" and lines[-1] == "Estimated model cost: $0.0000"


def test_a_long_digest_is_shortened(store):
    for number in range(15):
        store.record(make_event(f"{number}.log", ["ERROR x"]), 60)
    now = store._clock.now
    title, lines = digest(store, Period(now, now + 1, 1.5, 0, 0, 0))
    assert "15 incidents" in title and "and 5 more; see inci incidents" in lines
    assert lines[-1] == "Estimated model cost: $1.50"


def test_a_digest_is_redacted_and_harmless_everywhere(world, store, web):
    world.start(**ALL, digest_hours=24).deliver()
    store.record(make_event("a", ["ERROR <!here> [x](https://evil.example) token=hunter22"]), 60)
    world.clock.now += DAY
    world.service._deliver()
    sent = {request.url.host: request.content.decode() for request in web.asked}
    assert set(sent) == HOSTS - {"events.pagerduty.com"}
    assert not any("hunter22" in text for text in sent.values())
    assert "<!here>" not in sent["slack.example"] + sent["api.telegram.org"]
    assert "](" not in sent["discord.example"]


def test_a_digest_that_nobody_got_is_tried_again(world, store, web, monkeypatch):
    now = [0.0]
    monkeypatch.setattr("inci.service.time.monotonic", lambda: now[0])
    world.start(slack_webhook_url=ALL["slack_webhook_url"], digest_hours=24).deliver()
    web.broken = {"slack": 503}
    assert world.deliver(DAY) == ["slack.example"] and world.deliver() == []
    web.broken = {}
    now[0] += DIGEST_RETRY_SECONDS
    assert world.deliver() == ["slack.example"] and world.deliver() == []
