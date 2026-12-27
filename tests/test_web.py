import http.client
import json
import re
import threading
import time
from importlib.resources import files

import pytest

from inci.sources.detector import make_event
from inci.store import Store
from inci.web import UIServer, is_loopback, server
from inci.web.data import Dashboard

NOW = 86_400 * 20_000 + 40_000.0
OWN_SECRET = "my-very-own-api-key"
SECRETS = (OWN_SECRET, "hunter22", "bob@example.com", "opensesame")
XSS = "<img src=x onerror=alert(1)>"


class Clock:
    now = NOW

    def __call__(self):
        return self.now


REPORT = {
    "title": f"Checkout fails {XSS} token=opensesame",
    "category": "code_bug",
    "root_cause": f"The key {OWN_SECRET} is wrong.",
    "confidence": "high",
    "evidence": [{"source": "app.log", "quote": "password=hunter22"}],
    "suggested_fix": "Ask bob@example.com.",
    "open_questions": "Is password=hunter22 old?",
}
TOKENS = {
    "input_tokens": 1000,
    "output_tokens": 100,
    "cache_creation_tokens": 200,
    "cache_read_tokens": 5000,
}


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    return Store(tmp_path / "inci.db", clock)


@pytest.fixture
def web(make_settings, clock, monkeypatch):
    """Starts a server and returns a function that asks it for something."""
    monkeypatch.setattr(server, "POLL_SECONDS", 0.01)
    running = []

    def start(host="127.0.0.1", **settings):
        ui = UIServer(make_settings(anthropic_api_key=OWN_SECRET, **settings), host, 0)
        ui.data._clock = clock
        threading.Thread(target=ui.serve_forever, args=(0.01,), daemon=True).start()
        running.append(ui)

        def get(path, method="GET", **headers):
            connection = http.client.HTTPConnection("127.0.0.1", ui.server_address[1], timeout=5)
            connection.request(method, path, headers=headers)
            get.response = connection.getresponse()
            if path == "/api/events" and get.response.status == 200:
                return connection
            body = get.response.read().decode()
            connection.close()
            is_json = get.response.getheader("Content-Type") == "application/json"
            return json.loads(body) if is_json else body

        get.server = ui
        return get

    yield start
    for ui in running:
        ui.shutdown()
        ui.server_close()


def diagnosed(store, line=f"ERROR {XSS} password=hunter22", source="app.log", **report):
    incident_id, _ = store.record(make_event(source, [line]), 60)
    result = {"report": REPORT | report, "model": "claude-opus-5-6", "steps": 4, "cost": 0.25}
    store.set_ready(incident_id, result | TOKENS)
    return incident_id


def test_a_missing_database_is_shown_as_empty_and_not_created(web, tmp_path):
    get = web()
    summary = get("/api/summary")
    assert summary["database"] is False and summary["incidents"]["total"] == 0
    assert get("/api/incidents")["incidents"] == [] and get("/api/incidents/1") == {
        "error": "not found"
    }
    assert get.response.status == 404 and list(tmp_path.iterdir()) == []


def test_reading_never_changes_the_database(web, store, tmp_path):
    incident_id = diagnosed(store)
    store.close()
    before = (tmp_path / "inci.db").read_bytes()
    get = web()
    for path in ("/api/summary", "/api/incidents?q=checkout", f"/api/incidents/{incident_id}"):
        get(path)
        assert get.response.status == 200
    assert (tmp_path / "inci.db").read_bytes() == before


def test_a_database_that_cannot_be_read(web, tmp_path):
    get = web()
    (tmp_path / "inci.db").write_text("not a database, although it is long enough" * 50)
    assert "Cannot read the database" in get("/api/summary")["error"]
    assert get.response.status == 503
    (tmp_path / "inci.db").write_bytes(b"")  # no tables, as before the first run
    assert "Cannot read the database" in get("/api/incidents")["error"]


def test_summary(web, store, clock):
    right, wrong = diagnosed(store), diagnosed(store, "ERROR two", confidence="low")
    diagnosed(store, "ERROR three")
    store.record(make_event("app.log", ["ERROR two"]), 60)
    store.set_feedback(right, "right")
    store.set_feedback(wrong, "wrong")
    clock.now -= 86_400
    store.add_usage("scan", "claude-opus-5-6", 2.0, 10)
    clock.now += 86_400
    store.add_usage("scan", "claude-opus-5-6", 1.5, 20)
    store.add_usage("scan", "mystery-1", None, 5)
    summary = web(max_cost_per_day=1.5)("/api/summary")
    assert summary["incidents"] == {
        "total": 3,
        "seen": 4,
        "states": [{"name": "ready", "count": 3}],
    }
    accuracy = summary["accuracy"]
    assert (accuracy["diagnoses"], accuracy["reviewed"], accuracy["right"]) == (3, 2, 1)
    assert {row["name"]: row["right"] for row in accuracy["by_confidence"]} == {"high": 1, "low": 0}
    today, total = summary["usage"]["today"], summary["usage"]["all_time"]
    assert (today["cost"], today["input_tokens"], today["unpriced"]) == (1.5, 25, 1)
    assert (total["cost"], total["input_tokens"]) == (3.5, 35)
    assert summary["cap"] == {
        "limit": 1.5,
        "spent": 1.5,
        "reached": True,
        "resets_at": 86_400 * 20_001,
    }
    cap = web()("/api/summary")["cap"]
    assert cap["limit"] is None and cap["reached"] is False


def test_incident_detail(web, store):
    first, second = diagnosed(store), diagnosed(store, "ERROR two")
    store.save_pull(first, "https://github.com/o/r/pull/7")
    store.queue_draft(first)
    store.finish_draft(first, "opened")
    store.set_feedback(first, "wrong", "it was the cache")
    store.save_pull(second, "javascript:alert(1)")
    get = web()
    found = get(f"/api/incidents/{first}")
    assert found["pull"] == "https://github.com/o/r/pull/7" and found["draft"] == "opened"
    assert (found["verdict"], found["note"]) == ("wrong", "it was the cache")
    assert (found["model"], found["steps"], found["cost"]) == ("claude-opus-5-6", 4, 0.25)
    assert found["tokens"] == TOKENS and found["confidence"] == "high"
    assert found["evidence"] == [{"source": "app.log", "quote": "password=[REDACTED]"}]
    assert get(f"/api/incidents/{second}")["pull"] is None


def test_incident_without_a_diagnosis(web, store):
    incident_id, _ = store.record(make_event("app.log", ["ERROR boom"]), 60)
    get = web()
    assert get(f"/api/incidents/{incident_id}")["reason"] is None
    store.set_ready(incident_id, {"reason": "daily cost limit reached"})
    found = get(f"/api/incidents/{incident_id}")
    assert found["reason"] == "daily cost limit reached" and found["evidence"] == []
    assert found["cost"] is None and found["tokens"] == {}


def test_secrets_never_leave(web, store):
    incident_id = diagnosed(store, source="logs/bob@example.com.log")
    store.set_feedback(incident_id, "wrong", f"ask bob@example.com about {OWN_SECRET}")
    store.queue_draft(incident_id)
    store.finish_draft(incident_id, "failed: token=opensesame")
    ignored, _ = store.record(make_event("b.log", ["ERROR password=hunter22 b"]), 60)
    store.set_ignored(ignored, f"Never report {OWN_SECRET} or bob@example.com.")
    get = web(discord_webhook_url="https://discord.example/abcdef")
    paths = ["/api/summary", "/api/incidents", *(f"/api/incidents/{n}" for n in (1, 2))]
    everything = "".join(json.dumps(get(path)) for path in paths)
    assert "REDACTED" in everything and "[EMAIL]" in everything
    for secret in (*SECRETS, "discord.example"):
        assert secret not in everything


def test_search_and_filters_cannot_be_used_to_guess_secrets(web, store):
    diagnosed(store, source="logs/bob@example.com.log")
    get = web()
    for secret in SECRETS:
        for guess in (secret, secret[:5]):
            found = get(f"/api/incidents?q={guess}")
            assert found["matched"] == 0 and sum(b["count"] for b in buckets(found)) == 0
    assert get("/api/incidents?source=logs/bob@example.com.log")["matched"] == 0
    (shown,) = get("/api/summary")["sources"]
    assert get(f"/api/incidents?source={shown}")["matched"] == 1


def test_a_long_title_is_redacted_before_it_is_cut(web, store):
    diagnosed(store, title="x" * 185 + " " + OWN_SECRET)
    (row,) = web()("/api/incidents")["incidents"]
    assert OWN_SECRET[:4] not in row["title"]


def buckets(found):
    return found["timeline"]["buckets"]


def test_incidents_are_filtered(web, store):
    one = diagnosed(store, "ERROR one")
    two = diagnosed(store, "ERROR two", source="web.log", confidence="low")
    three, _ = store.record(make_event("web.log", ["ERROR three 100%"]), 60)
    get = web()

    def ids(query=""):
        found = get(f"/api/incidents?{query}")
        assert found["matched"] == sum(bucket["count"] for bucket in buckets(found))
        return [row["id"] for row in found["incidents"]]

    assert ids() == [three, two, one]
    assert ids("state=new") == ids("confidence=none") == ids("q=100%25") == [three]
    assert ids("confidence=low") == ids("source=web.log&state=ready") == [two]
    assert ids("q=CHECKOUT&confidence=high") == [one]
    assert ids("source=other.log") == ids("state=x'+OR+1=1+--") == []
    found = get("/api/incidents?limit=1")
    assert len(found["incidents"]) == 1 and found["matched"] == 3 and found["complete"]


def test_timeline(web, store, clock):
    for days in (100, 8, 2, 0):
        clock.now = NOW - days * 86_400
        diagnosed(store, f"ERROR after {'x' * days}")
    get = web()
    for name, number, size, expected in (
        ("24h", 24, 3600, 1),
        ("7d", 28, 6 * 3600, 2),
        ("30d", 30, 86_400, 3),
        ("all", 30, 4 * 86_400, 4),
    ):
        found = get(f"/api/incidents?range={name}")
        shown = buckets(found)
        assert (len(shown), found["timeline"]["bucket_seconds"]) == (number, size)
        assert found["matched"] == sum(bucket["count"] for bucket in shown) == expected
        assert shown[-1]["start"] <= NOW < shown[-1]["start"] + size and shown[-1]["count"] >= 1


def test_the_oldest_incident_is_always_on_the_timeline(make_settings, store, clock):
    diagnosed(store)
    data = Dashboard(make_settings(), clock)
    for hours in range(0, 24 * 130, 7):
        clock.now = NOW + hours * 3600
        assert sum(bucket["count"] for bucket in buckets(data.incidents({}))) == 1


@pytest.mark.parametrize("query", ["range=year", "limit=many"])
def test_bad_requests(web, query):
    get = web()
    assert get(f"/api/incidents?{query}")["error"] and get.response.status == 400


@pytest.mark.parametrize(
    "path",
    [
        "/api/incidents/0",
        "/api/incidents/" + "9" * 30,
        "/api/incidents/-1",
        "/api/incidents/1/x",
        "/api/",
        "/../data.py",
        "/static/app.js",
        "//[",
        "/%2e%2e/server.py",
    ],
)
def test_unknown_addresses(web, store, path):
    get = web()
    assert get(path) == {"error": "not found"} and get.response.status == 404


def test_every_answer_has_the_security_headers(web, store):
    get = web()
    for path, method in (
        ("/", "GET"),
        ("/app.js", "GET"),
        ("/app.css", "GET"),
        ("/logo.svg", "GET"),
        ("/api/summary", "GET"),
        ("/api/events", "GET"),
        ("/nothing", "GET"),
        ("/api/summary", "POST"),
        ("/api/incidents/1", "DELETE"),
    ):
        get(path, method)
        header = get.response.getheader
        policy = header("Content-Security-Policy")
        assert policy.startswith("default-src 'self';") and "unsafe" not in policy
        assert header("X-Content-Type-Options") == "nosniff"
        assert header("X-Frame-Options") == "DENY" and header("Cache-Control") == "no-store"
        assert header("Access-Control-Allow-Origin") is None
        assert (get.response.status == 501) == (method != "GET")


def test_other_websites_cannot_point_their_name_here(web, store):
    get = web()
    for host in (
        "evil.example",
        "evil.example:8765",
        "127.0.0.1.evil.example",
        "",
        "[",
        "10.0.0.1",
    ):
        for path in ("/", "/api/summary", "/api/events"):
            get(path, Host=host)
            assert get.response.status == 403
    for host in ("localhost:9000", "127.0.0.1", "[::1]:8765"):
        get("/api/summary", Host=host)
        assert get.response.status == 200


def test_any_name_works_when_it_is_open_to_others(web, store):
    get = web(host="0.0.0.0")
    assert get("/api/summary", Host="server.example")["database"]
    assert get.server.tunnel_target.startswith("127.0.0.1:")


@pytest.mark.parametrize(
    "host,expected",
    [
        ("127.0.0.1", True),
        ("127.8.8.8", True),
        ("::1", True),
        ("localhost", True),
        ("0.0.0.0", False),
        ("::", False),
        ("", False),
        ("10.0.0.1", False),
        ("localhost.evil.example", False),
    ],
)
def test_is_loopback(host, expected):
    assert is_loopback(host) is expected


def test_events_follow_the_database(web, tmp_path, clock):
    get = web()
    connection = get("/api/events")
    assert get.response.getheader("Content-Type") == "text/event-stream"

    def event():
        lines = [get.response.readline() for _ in range(3)]
        assert lines == [b"event: change\n", b"data: {}\n", b"\n"]

    event()  # at once, although there is no database yet
    store = Store(tmp_path / "inci.db", clock)
    event()
    version = get.server.data.version()
    store.record(make_event("app.log", ["ERROR boom"]), 60)
    assert get.server.data.version() != version
    event()
    connection.close()


def test_closed_pages_end_their_thread_quietly(web, monkeypatch, capfd, caplog):
    monkeypatch.setattr(server, "PING_SECONDS", 0)
    get = web()
    before = threading.active_count()
    for _ in range(3):
        connection = get("/api/events")
        get.response.readline()
        get.response.close()
        connection.close()
    deadline = time.monotonic() + 5
    while threading.active_count() > before and time.monotonic() < deadline:
        time.sleep(0.01)
    assert threading.active_count() <= before
    assert "Traceback" not in capfd.readouterr().err + caplog.text


def test_a_bug_is_not_explained_to_the_browser(web, monkeypatch, caplog):
    get = web()
    monkeypatch.setattr(get.server.data, "summary", lambda: {}[OWN_SECRET])
    assert OWN_SECRET not in json.dumps(get("/api/summary"))
    assert get.response.status == 500 and "KeyError" in caplog.text


def test_untrusted_text_stays_json_and_the_page_only_makes_text_of_it(web, store):
    incident_id = diagnosed(store)
    get = web()
    assert XSS in get(f"/api/incidents/{incident_id}")["text"]  # as data, not as a page
    assert get.response.getheader("Content-Type") == "application/json"

    static = files("inci.web") / "static"
    script = (static / "app.js").read_text()
    unsafe = r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc|\beval\b|new Function"
    unsafe += r"|DOMParser|createContextualFragment|setHTML|javascript:"
    assert not re.search(unsafe, script)
    page = (static / "index.html").read_text()
    # The strict policy would block all of these.
    assert not re.search(r"<style|\sstyle=|\son\w+=|https?://", page)
    assert all('src="/' in tag for tag in re.findall(r"<script[^>]*>", page))
