from inci.sources.detector import Detector

TRACE = """2026-01-01 10:00:00 ERROR shop: GET /orders/{n} failed
Traceback (most recent call last):
  File "/app/shop.py", line 10, in handle
    run()
KeyError: 'a'

During handling of the above exception, another exception occurred:

Traceback (most recent call last):
  File "/app/shop.py", line 2{n}, in orders
    query()
sqlite3.OperationalError: no such table: orders
2026-01-01 10:00:01 INFO shop: next request"""


def detect(text, source="app.log"):
    detector = Detector(source)
    events = [detector.feed(line) for line in text.splitlines()] + [detector.flush()]
    return [e for e in events if e]


def test_groups_chained_traceback_into_one_event():
    (event,) = detect(TRACE.replace("{n}", "1"))
    assert event.signature == "sqlite3.OperationalError: no such table: orders"
    assert "KeyError" in event.text and "next request" not in event.text


def test_same_error_has_same_fingerprint():
    first, second = (detect(TRACE.replace("{n}", n))[0] for n in "17")
    assert first.fingerprint == second.fingerprint


def test_different_errors_differ():
    a, b = detect("ERROR no such table: orders\nERROR no such table: users")
    assert a.fingerprint != b.fingerprint


def test_back_to_back_bare_tracebacks_are_separate():
    block = 'Traceback (most recent call last):\n  File "a.py", line 1, in f\n    x\n'
    assert len(detect(f"{block}KeyError: 'a'\n{block}ValueError: b")) == 2


def test_common_formats():
    lines = [
        '{"level":"error","msg":"boom"}',
        "ts=1 level=error msg=boom",
        "2026/01/01 10:00:00 [error] 12#12: upstream timed out",
        '1.2.3.4 - - [01/Jan/2026] "GET / HTTP/1.1" 502 157',
    ]
    assert len(detect("\n".join(lines))) == 4


def test_ignores_normal_lines():
    lines = ["INFO no errors found", '1.2.3.4 "GET / HTTP/1.1" 200 5120', "level=info error=nil"]
    assert detect("\n".join(lines)) == []
