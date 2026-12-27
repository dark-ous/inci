import struct

import httpx2
import pytest
from pydantic import ValidationError

from inci.agent.tools import Toolbox
from inci.redact import Redactor
from inci.sources import containers
from inci.sources.containers import (
    ContainerWatcher,
    DockerApi,
    KubernetesApi,
    Unreachable,
    parse_line,
)
from inci.store import Store

ID = "a" * 64


def stamp(second):
    return f"2099-01-01T00:00:{second:02}.000000001Z"


def frame(text, stream=1):
    data = text.encode()
    return bytes([stream, 0, 0, 0]) + struct.pack(">I", len(data)) + data


class Server:
    """Answers GET requests from a table and records everything it is asked."""

    def __init__(self):
        self.routes, self.asked, self.down = {}, [], False

    def __call__(self, request):
        self.asked.append((request.method, request.url.path, dict(request.url.params)))
        self.headers = request.headers
        if self.down:
            raise httpx2.ConnectError("refused")
        answer = self.routes.get(request.url.path)
        if callable(answer):
            answer = answer(dict(request.url.params))
        if answer is None:
            return httpx2.Response(403)
        if isinstance(answer, bytes):
            kind = "application/vnd.docker.multiplexed-stream" if answer[1:4] == b"\0\0\0" else ""
            return httpx2.Response(200, content=answer, headers={"content-type": kind})
        return httpx2.Response(200, json=answer)

    def client(self):
        return httpx2.Client(transport=httpx2.MockTransport(self), base_url="http://test")


@pytest.fixture
def server():
    return Server()


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t.db")


def docker_item(name="shop-api", state="running", status="Up 2 hours"):
    return {"Id": ID, "Names": [f"/{name}"], "State": state, "Status": status, "Image": "shop:1"}


def polls(watcher, start):
    """Two polls, so that a finished stack trace is flushed."""
    events = watcher.poll(start) + watcher.poll(start + 10)
    watcher.commit()
    return [event.signature for event in events]


def test_parse_line():
    assert parse_line("1970-01-01T00:00:01.5Z hi") == (1_500_000_000, "hi")
    assert parse_line("1970-01-01T02:00:01+02:00 hi") == (1_000_000_000, "hi")
    assert parse_line("no time") is None


def docker(server, store, *patterns):
    return ContainerWatcher(DockerApi("", list(patterns or ["shop-*"]), server.client()), store)


def test_docker_reads_only_new_lines_of_matching_containers(server, store):
    log = [frame("2020-01-01T00:00:00Z ERROR old\n")]
    server.routes["/containers/json"] = [docker_item(), docker_item("database")]
    server.routes[f"/containers/{ID}/logs"] = lambda params: b"".join(log)
    watcher = docker(server, store)
    assert polls(watcher, 0) == []
    log += [
        frame(f"{stamp(1)} Traceback (most recent call last):\n", 2),
        frame(f'{stamp(2)}   File "a.py", line 1, in f\n{stamp(3)} KeyError: 1\n', 2),
    ]
    assert polls(watcher, 20) == ["KeyError: 1"]
    assert polls(watcher, 40) == []
    # A restart of Inci continues where it stopped.
    log.append(frame(f"{stamp(4)} ERROR new\n"))
    assert polls(docker(server, store), 0) == ["ERROR new"]
    assert {method for method, *_ in server.asked} == {"GET"}
    assert all("database" not in path for _, path, _ in server.asked)


def test_docker_plain_stream_and_cut_frame(server, store):
    api = DockerApi("", ["*"], server.client())
    server.routes["/containers/json"] = [docker_item()]
    (container,) = api.containers()
    server.routes[f"/containers/{ID}/logs"] = f"{stamp(1)} hello\n".encode()
    watcher = ContainerWatcher(api, store)
    assert watcher.lines(container) == ["hello"]
    server.routes[f"/containers/{ID}/logs"] = (frame(f"{stamp(1)} a\n") * 2)[:-3]
    assert watcher.lines(container) == ["a"]


def test_docker_crash_is_reported_but_a_normal_stop_is_not(server, store):
    server.routes["/containers/json"] = [docker_item()]
    server.routes[f"/containers/{ID}/logs"] = b""
    watcher = docker(server, store)
    polls(watcher, 0)
    server.routes["/containers/json"] = [docker_item(state="exited", status="Exited (143) 1s ago")]
    assert polls(watcher, 20) == []
    server.routes["/containers/json"] = [docker_item(state="exited", status="Exited (137) 1s ago")]
    (signature,) = polls(watcher, 40)
    assert "137" in signature and "memory" in signature
    assert polls(watcher, 60) == []
    # Already stopped when Inci starts: old news.
    assert polls(docker(server, Store(":memory:")), 0) == []


def test_docker_outage_is_survived(server, store):
    server.routes["/containers/json"] = [docker_item()]
    server.routes[f"/containers/{ID}/logs"] = b""
    watcher = docker(server, store)
    polls(watcher, 0)
    server.down = True
    assert polls(watcher, 20) == []
    server.down = False
    server.routes[f"/containers/{ID}/logs"] = frame(f"{stamp(1)} ERROR during outage\n")
    assert polls(watcher, 40) == ["ERROR during outage"]


def test_docker_access_check(server):
    api = DockerApi("", ["*"], server.client())
    assert api.excess_access() == []
    wide = httpx2.Client(
        transport=httpx2.MockTransport(lambda request: httpx2.Response(404)), base_url="http://test"
    )
    assert len(DockerApi("", ["*"], wide).excess_access()) == 2


PODS = "/api/v1/namespaces/shop/pods"


def pod(name="api-7d9f8b6c5-x2x4z", restarts=0, state=None, last=None):
    owner = {"kind": "ReplicaSet", "name": "api-7d9f8b6c5"}
    status = {
        "name": "api",
        "ready": True,
        "restartCount": restarts,
        "state": state or {"running": {}},
        "lastState": last or {},
    }
    return {
        "metadata": {"name": name, "ownerReferences": [owner]},
        "status": {"phase": "Running", "containerStatuses": [status]},
    }


@pytest.fixture
def k8s(server, store, tmp_path):
    token = tmp_path / "token"
    token.write_text("abc\n")
    api = KubernetesApi("", ["shop/api-*"], str(token), client=server.client())
    return ContainerWatcher(api, store)


def test_k8s_replicas_share_one_fingerprint(server, k8s):
    names = ["api-7d9f8b6c5-aaaaa", "api-7d9f8b6c5-bbbbb"]
    server.routes[PODS] = {"items": [pod(name) for name in names]}
    for name in names:
        server.routes[f"{PODS}/{name}/log"] = f"{stamp(1)} ERROR boom\n".encode()
    events = k8s.poll(0) + k8s.poll(10)
    assert len(events) == 2 and len({event.fingerprint for event in events}) == 1
    assert len({event.source for event in events}) == 2
    assert server.headers["authorization"] == "Bearer abc"


def test_k8s_reads_the_log_from_before_a_restart(server, k8s):
    name = pod()["metadata"]["name"]
    server.routes[PODS] = {"items": [pod()]}
    server.routes[f"{PODS}/{name}/log"] = b""
    polls(k8s, 0)
    killed = {"terminated": {"reason": "OOMKilled", "exitCode": 137}}
    server.routes[PODS] = {"items": [pod(restarts=1, last=killed)]}
    server.routes[f"{PODS}/{name}/log"] = lambda params: (
        f"{stamp(1)} ERROR last words\n" if "previous" in params else f"{stamp(2)} INFO up\n"
    ).encode()
    signatures = polls(k8s, 20)
    assert "ERROR last words" in signatures
    assert any("too much memory" in signature for signature in signatures)
    assert polls(k8s, 40) == []
    server.routes[PODS] = {"items": [pod(restarts=2, last=killed)]}
    assert any("too much memory" in signature for signature in polls(k8s, 60))


def test_k8s_crash_loop_is_reported_even_at_startup(server, k8s):
    state = {"waiting": {"reason": "ImagePullBackOff"}}
    server.routes[PODS] = {"items": [pod(state=state)]}
    assert polls(k8s, 0) == ["ERROR container shop/api/api is in ImagePullBackOff"]


def test_agent_tools_cover_containers(server, k8s, make_settings):
    name = pod()["metadata"]["name"]
    server.routes[PODS] = {"items": [pod(), pod("other-1")]}
    server.routes[f"{PODS}/{name}/log"] = f"{stamp(1)} password=hunter22 failed\n".encode()
    event = {"type": "Warning", "reason": "BackOff", "message": "restarting", "involvedObject": {}}
    server.routes["/api/v1/namespaces/shop/events"] = {"items": [event]}
    box = Toolbox(make_settings(), lambda: [], Redactor(), [k8s])
    path = f"k8s:shop/{name}/api"
    listing, _ = box.run("list_logs", {})
    assert path in listing and "other-1" not in listing
    assert box.run("read_log", {"path": path}) == ("password=[REDACTED] failed", False)
    assert box.run("read_log", {"path": "k8s:shop/other-1/api"})[1]
    assert box.run("read_log", {"path": "k8s:kube-system/x/y"})[1]
    assert "BackOff" in box.run("container_status", {})[0]
    server.down = True
    assert box.run("read_log", {"path": path})[1]


@pytest.mark.parametrize(
    "values",
    [
        {"docker_url": "unix:///var/run/docker.sock"},
        {"k8s_pods": "*/*"},
        {"k8s_pods": "shop/*"},
        {"k8s_api_url": "http://cluster"},
    ],
)
def test_unsafe_or_incomplete_settings_are_refused(make_settings, values):
    with pytest.raises(ValidationError):
        make_settings(**values)


def test_poll_is_rate_limited(server, store):
    server.routes["/containers/json"] = []
    watcher = docker(server, store)
    watcher.poll(0)
    watcher.poll(containers.POLL_SECONDS - 1)
    assert len(server.asked) == 1


def ended(code, reason="Error"):
    return {"terminated": {"reason": reason, "exitCode": code}}


@pytest.mark.parametrize(
    "state,last,expected",
    [
        (ended(1), None, "ERROR container shop/api/api exited with code 1"),
        (None, ended(3), "ERROR container shop/api/api exited with code 3"),
        (ended(128, "StartError"), None, "exited with code 128 (StartError)"),
        (ended(0, "ContainerStatusUnknown"), None, "exited with code 0 (ContainerStatusUnknown)"),
        (ended(137, "OOMKilled"), None, "too much memory"),
        (None, ended(137, "OOMKilled"), "too much memory"),
        ({"waiting": {"reason": "CrashLoopBackOff"}}, ended(1), "is in CrashLoopBackOff"),
        (ended(0, "Completed"), None, ""),
        (None, ended(0, "Completed"), ""),
    ],
)
def test_k8s_exits(server, k8s, state, last, expected):
    server.routes[PODS] = {"items": []}
    polls(k8s, 0)
    server.routes[PODS] = {"items": [pod(state=state, last=last)]}
    signatures = polls(k8s, 20)
    assert len(signatures) == bool(expected) and expected in "".join(signatures)
    assert polls(k8s, 40) == []


def test_k8s_exits_during_a_deploy_are_normal(server, k8s):
    server.routes[PODS] = {"items": [pod()]}
    polls(k8s, 0)
    leaving = pod(state=ended(143))
    leaving["metadata"]["deletionTimestamp"] = "2099-01-01T00:00:00Z"
    leaving["status"]["phase"] = "Failed"
    server.routes[PODS] = {"items": [leaving]}
    assert polls(k8s, 20) == []


def test_k8s_old_exits_are_not_reported_at_startup(server, k8s):
    evicted = {"phase": "Failed", "reason": "Evicted"}
    old = {"metadata": {"name": "api-old"}, "status": evicted}
    server.routes[PODS] = {"items": [pod(last=ended(1)), old]}
    assert polls(k8s, 0) == []


@pytest.mark.parametrize("containers", [[], [{"name": "api", "state": ended(137)}]])
def test_k8s_evicted_pods_are_reported_once(server, k8s, make_settings, containers):
    server.routes[PODS] = {"items": []}
    polls(k8s, 0)
    status = {
        "phase": "Failed",
        "reason": "Evicted",
        "message": "The node was low on resource: memory.",
        "containerStatuses": containers,
    }
    pods = [pod(f"api-7d9f8b6c5-{n}") | {"status": status} for n in ("aaaaa", "bbbbb")]
    server.routes[PODS] = {"items": pods}
    events = k8s.poll(20)
    assert {event.signature for event in events} == {"ERROR pod shop/api failed: Evicted"}
    assert len(events) == 2 and len({event.fingerprint for event in events}) == 1
    assert "low on resource" in events[0].text
    assert polls(k8s, 40) == []
    # There is no log to ask for, and the agent is told so.
    name = "k8s:shop/api-7d9f8b6c5-aaaaa"
    assert f"{PODS}/api-7d9f8b6c5-aaaaa" not in {path for _, path, _ in server.asked}
    box = Toolbox(make_settings(), lambda: [], Redactor(), [k8s])
    assert name + "  " not in box.run("list_logs", {})[0]
    assert "has no log" in box.run("read_log", {"path": name})[0]


def test_k8s_failed_pod_without_a_reason(server, k8s):
    server.routes[PODS] = {"items": []}
    polls(k8s, 0)
    crashed, unknown = pod("api-1", state=ended(2)), pod("api-2")
    crashed["status"]["phase"] = unknown["status"]["phase"] = "Failed"
    server.routes[PODS] = {"items": [crashed, unknown]}
    assert polls(k8s, 20) == [
        "ERROR container shop/api/api exited with code 2",
        "ERROR pod shop/api failed",
    ]


NAME = pod()["metadata"]["name"]
LOG = f"{PODS}/{NAME}/log"


class PodLog:
    """Cuts and filters a log exactly like Kubernetes: by whole seconds, then by bytes."""

    def __init__(self):
        self.now, self.previous = [], []

    def add(self, second, text, nanos=1):
        self.now.append(f"2099-01-01T00:00:{second:02}.{nanos:09}Z {text}\n")

    def __call__(self, params):
        lines = self.previous if "previous" in params else self.now
        since = params.get("sinceTime", "")[:19]
        kept = "".join(line for line in lines if line[:19] >= since)
        return kept.encode()[: int(params["limitBytes"])]


@pytest.fixture
def burst(server, k8s, monkeypatch):
    monkeypatch.setattr(containers, "MAX_BYTES", 200)
    monkeypatch.setattr(containers, "MAX_BURST", 3000)
    log = PodLog()
    server.routes[PODS] = {"items": [pod()]}
    server.routes[LOG] = log
    polls(k8s, 0)
    return log


def test_k8s_lines_in_one_second_are_read_once(server, k8s, store, burst):
    burst.add(1, "ERROR a", 5)
    assert polls(k8s, 20) == ["ERROR a"]
    burst.add(1, "ERROR b", 5)  # the very same time, but written later
    burst.add(1, "ERROR c", 6)
    assert polls(k8s, 40) == ["ERROR b", "ERROR c"]
    assert polls(k8s, 60) == []
    burst.add(1, "ERROR d", 6)
    # The count survives a restart of Inci.
    assert polls(ContainerWatcher(k8s.api, store), 0) == ["ERROR d"]


@pytest.mark.parametrize("nanos", [lambda n: n, lambda n: 7])
def test_k8s_burst_larger_than_one_request(server, k8s, burst, nanos):
    wanted = [f"ERROR {chr(97 + n)}" for n in range(24)]
    for number, text in enumerate(wanted):
        burst.add(1, text, nanos(number))
    burst.add(2, "ERROR after")
    assert polls(k8s, 20) == [*wanted, "ERROR after"]
    assert polls(k8s, 40) == []


def test_k8s_long_burst_continues_at_the_next_poll(server, k8s, burst):
    wanted = [f"ERROR {chr(97 + n // 26)}{chr(97 + n % 26)}" for n in range(150)]
    for number, text in enumerate(wanted):
        burst.add(number // 10, text, number)
    found = polls(k8s, 20)
    assert 0 < len(found) < len(wanted)
    for start in range(40, 200, 20):
        found += polls(k8s, start)
    assert found == wanted


def test_k8s_burst_that_cannot_be_read_is_skipped_with_a_warning(server, k8s, burst, caplog):
    burst.add(1, "ERROR " + "x" * 10_000)
    burst.add(2, "ERROR after")
    found = [signature for start in range(20, 100, 20) for signature in polls(k8s, start)]
    assert found == ["ERROR after"] and "some lines were skipped" in caplog.text


def test_k8s_burst_before_a_restart_is_read_to_the_end(server, k8s, burst):
    wanted = [f"ERROR {chr(97 + n // 26)}{chr(97 + n % 26)}" for n in range(150)]
    for number, text in enumerate(wanted):
        burst.add(number // 10, text, number)
    burst.previous, burst.now = burst.now, []
    burst.add(30, "ERROR new life")
    server.routes[PODS] = {"items": [pod(restarts=1)]}
    found = [signature for start in range(20, 200, 20) for signature in polls(k8s, start)]
    assert found == [*wanted, "ERROR new life"]


def test_k8s_connection_lost_while_reading_loses_nothing(server, k8s, burst, monkeypatch):
    burst.previous = ["2099-01-01T00:00:01.000000001Z ERROR last words\n"]
    burst.add(2, "ERROR up")
    server.routes[PODS] = {"items": [pod(restarts=1)]}
    fetch = k8s.api.fetch

    def lost(*args, **kwargs):
        raise Unreachable("gone")

    monkeypatch.setattr(k8s.api, "fetch", lost)
    assert polls(k8s, 20) == []
    monkeypatch.setattr(k8s.api, "fetch", fetch)
    assert polls(k8s, 40) == ["ERROR last words", "ERROR up"]


def test_position_saved_by_an_older_version(server, k8s, store, burst):
    burst.add(1, "ERROR old")
    polls(k8s, 20)
    _, cursor = store.position(f"k8s:shop/{NAME}/api")
    store.save_position(f"k8s:shop/{NAME}/api", 0, cursor)
    burst.add(2, "ERROR new")
    assert polls(ContainerWatcher(k8s.api, store), 0) == ["ERROR new"]


def test_docker_burst_larger_than_one_request(server, store, monkeypatch):
    monkeypatch.setattr(containers, "MAX_BYTES", 200)
    server.routes["/containers/json"] = [docker_item()]
    log = [frame(f"{stamp(1)} ERROR {chr(97 + n)}\n") for n in range(20)]
    server.routes[f"/containers/{ID}/logs"] = b""
    watcher = docker(server, store)
    polls(watcher, 0)
    server.routes[f"/containers/{ID}/logs"] = lambda params: b"".join(log)
    assert polls(watcher, 20) == [f"ERROR {chr(97 + n)}" for n in range(20)]
    assert polls(watcher, 40) == []
