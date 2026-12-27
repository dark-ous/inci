import struct

import httpx2
import pytest
from pydantic import ValidationError

from inci.agent.tools import Toolbox
from inci.redact import Redactor
from inci.sources import containers
from inci.sources.containers import ContainerWatcher, DockerApi, KubernetesApi, parse_line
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
