import json
import time

import pytest

from inci.sources.detector import (
    MAX_LINES,
    Detector,
    LineReader,
    make_event,
    shape_of,
    strip_ansi,
)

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


def one(text):
    (event,) = detect(text)
    return event


NODE = """/app/server.js:12
    throw new Error("boom")
    ^

TypeError: Cannot read properties of undefined (reading 'id')
    at Object.<anonymous> (/app/node_modules/express/lib/router.js:4:1)
    at getOrder (/app/src/orders.js:12:11)
    at async node:internal/main/run_main_module:23:47 {
  code: 'E_ORDER'
}

Node.js v22.1.0
listening on 80"""

JAVA = """2026-01-01 10:00:00 ERROR [http-8] c.s.Orders - request failed
org.springframework.dao.DataException: could not load
\tat org.springframework.Dao.run(Dao.java:88)
\t... 40 common frames omitted
Caused by: java.lang.IllegalStateException: pool is closed
\tat java.base/java.util.Objects.check(Objects.java:9)
\tat com.shop.OrdersKt.find(Orders.kt:42)
\t... 23 more
2026-01-01 10:00:01 INFO next"""

GO = """panic: runtime error: index out of range [5] with length 3 [recovered]
\tpanic: again
[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x47]

goroutine 1 [running]:
main.recoverer.func1()
\t/app/recover.go:7 +0x1d
panic({0x4a1b60?, 0xc000018030?})
\t/usr/local/go/src/runtime/panic.go:770 +0x132
main.(*Server).handle(0xc000012345, {0x1, 0x2})
\t/app/main.go:12 +0x1d
created by main.main in goroutine 5
\t/app/main.go:20 +0x85
exit status 2
2026/01/01 10:00:01 started (again)"""

RUST = """thread 'worker-3' (812) panicked at src/main.rs:5:10:
index out of bounds: the len is 3 but the index is 99
stack backtrace:
   0: rust_begin_unwind
             at /rustc/90b35a6/library/std/src/panicking.rs:584:5
   1: app::handler::h0123456789abcdef
             at ./src/main.rs:5:10
note: run with `RUST_BACKTRACE=full` for a verbose backtrace
INFO next"""


@pytest.mark.parametrize(
    "log,signature,last",
    [
        (NODE, "TypeError: Cannot read properties of undefined (reading 'id')", "}"),
        (JAVA, "java.lang.IllegalStateException: pool is closed", "\t... 23 more"),
        (GO, "panic: runtime error: index out of range [5] with length 3", "exit status 2"),
        (
            RUST,
            "panicked at src/main.rs:5:10: index out of bounds: the len is 3 but the index is 99",
            "note: run with `RUST_BACKTRACE=full` for a verbose backtrace",
        ),
    ],
)
def test_traces_of_other_languages_are_one_event(log, signature, last):
    event = one(log)
    assert event.signature == signature
    assert event.text.splitlines()[-1] == last


@pytest.mark.parametrize(
    "log,same,other",
    [
        (NODE, ("orders.js:12:11", "orders.js:14:9"), ("getOrder", "getUser")),
        (JAVA, ("Orders.kt:42", "Orders.kt:47"), ("OrdersKt.find", "OrdersKt.save")),
        (GO, ("0xc000012345", "0xc0000abcde"), (".handle(", ".render(")),
        (RUST, ("h0123456789abcdef", "hfedcba9876543210"), ("app::handler", "app::render")),
    ],
)
def test_the_apps_own_frame_is_in_the_fingerprint(log, same, other):
    assert same[0] in log and other[0] in log
    assert one(log).fingerprint == one(log.replace(*same)).fingerprint
    assert one(log).fingerprint != one(log.replace(*other)).fingerprint


def test_older_rust_and_uncaught_java():
    assert one("thread 'main' panicked at 'boom', src/main.rs:2:5\nnote: run").signature == (
        "panicked at 'boom', src/main.rs:2:5"
    )
    event = one(
        'Exception in thread "main" java.lang.Error: boom\n\tat com.shop.App.main(App.kt:3)'
    )
    assert event.signature == "java.lang.Error: boom"


def test_an_exception_name_alone_is_not_an_error():
    assert detect("ValueError: handled, going on\nINFO fine\nTypeError: also handled") == []


def test_back_to_back_traces_are_separate():
    node = "Error: {}\n    at f (/app/a.js:1:2)\n"
    assert len(detect(node.format("a") + node.format("b"))) == 2
    assert len(detect("panic: a\n\ngoroutine 1 [running]:\npanic: b")) == 2


def test_the_root_cause_of_a_very_long_trace_is_kept():
    frames = "\n".join(f"\tat com.shop.A.f{n}(A.java:{n})" for n in range(MAX_LINES * 2))
    event = one(f"java.lang.Error: top\n{frames}\nCaused by: java.io.IOException: disk\n{frames}")
    assert event.signature == "java.io.IOException: disk"
    assert len(event.text.splitlines()) == MAX_LINES + 1


def test_colors_do_not_matter():
    plain = "ERROR shop: boom"
    colored = "\x1b[1;31mERROR\x1b[0m shop: \x1b]8;;http://x\x07boom\x1b]8;;\x07"
    assert strip_ansi(colored) == plain
    assert one(colored) == one(plain) and shape_of(colored) == shape_of(plain)
    assert one('\x1b[31m{"level":50,"msg":"boom"}\x1b[0m').signature == "ERROR boom"
    lines = []
    LineReader("a", on_line=lambda source, identity, line: lines.append(line)).feed(colored)
    assert lines == [plain]


@pytest.mark.parametrize(
    "fields,signature",
    [
        ({"level": 50, "msg": "boom"}, "ERROR boom"),
        ({"level": "60", "msg": "boom"}, "FATAL boom"),
        ({"severity": "CRITICAL", "message": "boom"}, "CRITICAL boom"),
        ({"log": {"level": "error"}, "message": "boom"}, "ERROR boom"),
        ({"level": "error", "msg": "failed", "error": "refused"}, "ERROR failed: refused"),
        ({"level": "error", "err": {"message": "refused"}}, "ERROR refused"),
        ({"level": "info", "msg": '"GET / HTTP/1.1" 502 157'}, 'INFO "GET / HTTP/1.1" 502 157'),
        ({"status": "ERROR", "msg": "boom"}, "boom"),
    ],
)
def test_json_errors(fields, signature):
    assert one(json.dumps(fields)).signature == signature


@pytest.mark.parametrize(
    "fields",
    [
        {"level": 30, "msg": "fine"},
        {"level": 40, "msg": "slow"},
        {"level": "info", "msg": "fine", "last_status": "ERROR"},
        {"level": "warn", "msg": "retrying", "stack": "Error: x\n    at f (/a.js:1:2)"},
        {"level": True, "msg": "fine"},
        {"msg": "fine"},
        {},
    ],
)
def test_json_that_is_not_an_error(fields):
    assert detect(json.dumps(fields)) == []


@pytest.mark.parametrize("field", ["stack", "stack_trace", "exc_info", "error.stack", "error"])
def test_stack_traces_inside_json(field):
    stack = NODE[NODE.index("TypeError") :].split("\n\n")[0]
    value = {"stack": stack} if field == "error" else stack
    line = {
        "level": "error",
        "time": 1,
        "msg": "request 7 failed",
        field: value,
        "trace_id": "ab12",
    }
    event = one(json.dumps(line) + '\n{"level":"info","msg":"next"}')
    assert event.signature.startswith("TypeError: Cannot read")
    assert event.text.splitlines()[:2] == ["ERROR request 7 failed", "  trace_id: ab12"]
    assert "\n    at getOrder (/app/src/orders.js:12:11)\n" in event.text
    moved = json.dumps(line | {"time": 2, "trace_id": "cd34"})
    assert one(moved).fingerprint == event.fingerprint
    assert one(moved.replace("getOrder", "getUser")).fingerprint != event.fingerprint


def test_a_python_traceback_inside_json():
    trace = 'Traceback (most recent call last):\n  File "/a.py", line 3, in f\n    x\nKeyError: 1'
    event = one(json.dumps({"message": "failed", "exc_info": trace}))
    assert event.signature == "KeyError: 1" and trace in event.text


def test_json_lines_do_not_swallow_each_other():
    line = '{"level":"error","msg":"%s"}'
    assert len(detect("\n".join(line % word for word in ("a", "b", "c")))) == 3


@pytest.mark.parametrize(
    "line",
    [
        '{"level":"error","msg":"\\ud800","x":"\\ud800"}',
        '{"level":"error","msg":" ","stack":" \\n "}',
        '{"level":"error"}',
        '{"level":"error","msg":' + "[" * 9000 + "]" * 9000 + "}",
        '{"level":"error","msg":"x","deep":' + "[" * 900 + "]" * 900 + "}",
        '{"level":"error","msg":' + "9" * 9000 + "}",
        '{"level":"error", broken}',
    ],
)
def test_strange_json_is_survived(line):
    event = one(line)
    assert event.signature and event.text.encode()


def test_make_event_understands_json_too():
    """The AI reader passes the raw line, and must arrive at the same fingerprint."""
    line = '{"level":"error","msg":"boom","request":"a1"}'
    assert make_event("app.log", [line]).fingerprint == one(line).fingerprint


@pytest.mark.parametrize(
    "first,second",
    [
        ("GET https://api.x/v1/a?user=bob&n=1 failed", "GET https://api.x/v1/a?user=eve failed"),
        ("GET /a?token=abc failed", "GET /a?token=xyz&page=q failed"),
        ("GET https://x.io/files/a8Fk3xQ failed", "GET https://x.io/files/Zq1p7Lw failed"),
        ("dial tcp [fe80::1ff:fe23:4567]:80: refused", "dial tcp [2001:db8::8a2e]:80: refused"),
        ("lost fe80::1: timeout", "lost 2001:db8::ff00:42: timeout"),
        ("no session 'a8Fk3x'", "no session 'Zq1p7L'"),
        ("no user 'bob@x.com'", "no user 'eve.b@y.org'"),
    ],
)
def test_changing_parts_do_not_split_an_error(first, second):
    assert one(f"ERROR {first}").fingerprint == one(f"ERROR {second}").fingerprint
    assert shape_of(first) == shape_of(second)


@pytest.mark.parametrize(
    "first,second",
    [
        ("no key 'user_id'", "no key 'email'"),
        ("no table 'users_2026_01'", "no table 'orders_2026_01'"),
        ("GET https://x.io/users failed", "GET https://x.io/orders failed"),
        ("a::b failed", "a::c failed"),
    ],
)
def test_names_still_tell_errors_apart(first, second):
    assert one(f"ERROR {first}").fingerprint != one(f"ERROR {second}").fingerprint


@pytest.mark.parametrize(
    "part",
    ["a.", "a$", ":", "::1 ", "?a", "?a=", "'", "'a", "http://", "\x1b[", "\x1b]", " ", "\tat ",
     " at a (", "main.f(", ")", ") ", "goroutine 1", "thread '", "0", "a1", "\t/a.go", "1: "],
)  # fmt: skip
@pytest.mark.parametrize("start", ["", "ERROR ", "    at ", "TypeError: "])
def test_long_lines_are_fast(start, part):
    line = start + (part * 20_000)[:20_000]
    started = time.monotonic()
    detect(f"ERROR x\n{line}\n{line}!")
    detect(f"panic: x\n{line}\n{line}!")
    detect(json.dumps({"level": "error", "msg": line, "stack": f"{line}\n{line}!"}))
    assert time.monotonic() - started < 2
