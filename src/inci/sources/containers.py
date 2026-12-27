"""Read container logs from Docker and Kubernetes over HTTP, using GET requests only.
`inci check` also sends a few harmless probes to prove that anything more is refused.

Docker's own API cannot be limited to reading, so Inci expects the filter in deploy/docker in
front of it. Kubernetes access is limited by the Role in deploy/k8s.
"""

import logging
import re
import ssl
import struct
import time
from calendar import timegm
from dataclasses import dataclass
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from urllib.parse import quote

import httpx2

from ..config import Settings
from ..store import Store
from .detector import ErrorEvent, LineReader, make_event

log = logging.getLogger(__name__)

POLL_SECONDS = 5.0
SETTLE_SECONDS = 1.0
MAX_BYTES = 2_000_000  # per request, unless one second of the log is larger than that
MAX_BURST = 16_000_000  # per container per poll
TAIL_LINES = 5000
MAX_LINE = 20_000

_STAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d) ?")


class ContainerError(Exception):
    """The API refused or could not be reached."""


class Unreachable(ContainerError):
    """No answer at all, so the same request may work later."""


@dataclass(frozen=True)
class Container:
    name: str  # what the agent sees, e.g. docker:api or k8s:shop/api-7d9f-x2x/api
    identity: str  # the same for every replica
    path: str  # API path of its log; empty if it has none
    params: tuple[tuple[str, str], ...]
    status: str
    problem: str = ""  # set when the state itself is an error
    ongoing: bool = False  # the problem is happening now, rather than in the past
    restarts: int = 0


def parse_line(line: str) -> tuple[int, str] | None:
    """Split "2026-01-01T00:00:00.123456789Z text" into nanoseconds and text."""
    match = _STAMP.match(line)
    if not match:
        return None
    base, fraction, zone = match.groups()
    seconds = timegm(time.strptime(base, "%Y-%m-%dT%H:%M:%S"))
    if zone != "Z":
        offset = int(zone[1:3]) * 3600 + int(zone[4:6]) * 60
        seconds += -offset if zone[0] == "+" else offset
    return seconds * 10**9 + int((fraction or "0").ljust(9, "0")), line[match.end() :]


def unframe(data: bytes) -> bytes:
    """Remove Docker's 8-byte frame headers, dropping a frame that was cut off."""
    out, position = [], 0
    while position + 8 <= len(data):
        size = struct.unpack(">I", data[position + 4 : position + 8])[0]
        if position + 8 + size > len(data):
            break
        out.append(data[position + 8 : position + 8 + size])
        position += 8 + size
    return b"".join(out)


class _Api:
    label = ""

    def __init__(self, client: httpx2.Client):
        self._client = client

    def containers(self) -> list[Container]:
        raise NotImplementedError

    def fetch(
        self, container: Container, since: int, limit: int, previous: bool = False
    ) -> tuple[bytes, bool]:
        """The log from `since` on, or a little earlier. Also says if `limit` cut it short."""
        raise NotImplementedError

    def tail(self, container: Container) -> bytes:
        raise NotImplementedError

    def excess_access(self) -> list[str]:
        """Harmless checks that this access is as limited as it should be."""
        return []

    def _get(self, path: str, params: dict, limit: int) -> tuple[bytes, str]:
        try:
            with self._client.stream("GET", path, params=params) as response:
                if response.status_code != 200:
                    raise ContainerError(f"{self.label} returned HTTP {response.status_code}")
                data = bytearray()
                for chunk in response.iter_bytes():
                    data += chunk
                    if len(data) >= limit:
                        break
                return bytes(data), response.headers.get("content-type", "")
        except (httpx2.HTTPError, OSError) as error:  # OSError: the token file is unreadable
            raise Unreachable(f"{self.label} unreachable: {type(error).__name__}") from error

    def _json(self, path: str, params: dict) -> dict | list:
        try:
            response = self._client.get(path, params=params)
            if response.status_code != 200:
                raise ContainerError(f"{self.label} returned HTTP {response.status_code}")
            return response.json()
        except (httpx2.HTTPError, OSError) as error:  # OSError: the token file is unreadable
            raise Unreachable(f"{self.label} unreachable: {type(error).__name__}") from error
        except ValueError as error:
            raise ContainerError(f"{self.label} sent an unreadable answer") from error


class DockerApi(_Api):
    label = "Docker"
    # 130 and 143 mean it was asked to stop.
    _EXITED = re.compile(r"^Exited \((?!0\)|130\)|143\))(\d+)\)")

    def __init__(self, url: str, patterns: list[str], client: httpx2.Client | None = None):
        super().__init__(client or httpx2.Client(base_url=url, timeout=15))
        self._patterns = patterns

    def containers(self) -> list[Container]:
        found = []
        for item in self._json("/containers/json", {"all": "true"}):
            name = (item.get("Names") or ["/?"])[0].lstrip("/")
            if not any(fnmatchcase(name, pattern) for pattern in self._patterns):
                continue
            status, problem = item.get("Status", ""), ""
            if item.get("State") == "restarting":
                problem = f"ERROR container {name} keeps restarting"
            elif match := self._EXITED.match(status):
                problem = f"ERROR container {name} exited with code {match[1]}"
                if match[1] == "137":
                    problem += " (killed: often out of memory, or a forced stop)"
            found.append(
                Container(
                    name=f"docker:{name}",
                    identity=f"docker:{name}",
                    path=f"/containers/{quote(item['Id'], safe='')}/logs",
                    params=(("stdout", "true"), ("stderr", "true"), ("timestamps", "true")),
                    status=f"{status}, image {item.get('Image', '?')}",
                    problem=problem,
                    ongoing=item.get("State") == "restarting",
                )
            )
        return found

    def excess_access(self) -> list[str]:
        found = []
        # The container does not exist, so nothing happens even if the request is let through.
        probe = "/containers/inci-access-check"
        for method, action, meaning in (
            ("POST", "start", "control containers, which can lead to root access"),
            ("GET", "json", "read container settings, which often hold passwords"),
        ):
            try:
                status = self._client.request(method, f"{probe}/{action}").status_code
            except httpx2.HTTPError:
                continue
            if status not in (403, 405):
                found.append(f"Docker access can {meaning}; use the filter in deploy/docker")
        return found

    def _logs(self, container: Container, extra: dict, limit: int) -> tuple[bytes, bool]:
        data, kind = self._get(container.path, {**dict(container.params), **extra}, limit)
        # Containers with a terminal send plain text; older versions send no type.
        framed = "multiplexed" in kind or ("raw-stream" not in kind and data[1:4] == b"\0\0\0")
        return unframe(data) if framed else data, len(data) >= limit

    def fetch(
        self, container: Container, since: int, limit: int, previous: bool = False
    ) -> tuple[bytes, bool]:
        seconds, fraction = divmod(since, 10**9)
        return self._logs(container, {"since": f"{seconds}.{fraction:09}"}, limit)

    def tail(self, container: Container) -> bytes:
        return self._logs(container, {"tail": str(TAIL_LINES)}, MAX_BYTES * 2)[0]


class KubernetesApi(_Api):
    label = "Kubernetes"
    _BAD_WAITING = {
        "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "InvalidImageName",
        "CreateContainerConfigError", "CreateContainerError", "RunContainerError",
    }  # fmt: skip

    def __init__(
        self,
        url: str,
        patterns: list[str],
        token_file: str = "",
        ca_file: str = "",
        client: httpx2.Client | None = None,
    ):
        if client is None:
            context = ssl.create_default_context(cafile=ca_file or None)
            client = httpx2.Client(base_url=url, timeout=15, verify=context)
        super().__init__(client)
        self._patterns = [tuple(p.split("/", 1)) for p in patterns]
        self._token_file = token_file
        client.event_hooks["request"].append(self._authorize)

    def _authorize(self, request: httpx2.Request) -> None:
        if self._token_file:  # read each time, because tokens are rotated
            with open(self._token_file, encoding="ascii") as file:
                request.headers["Authorization"] = f"Bearer {file.read().strip()}"

    def containers(self) -> list[Container]:
        found = []
        for namespace in sorted({namespace for namespace, _ in self._patterns}):
            wanted = [pattern for ns, pattern in self._patterns if ns == namespace]
            path = f"/api/v1/namespaces/{quote(namespace, safe='')}/pods"
            for pod in self._json(path, {"limit": "500"}).get("items", []):
                name = pod["metadata"]["name"]
                if any(fnmatchcase(name, pattern) for pattern in wanted):
                    found += self._pod(namespace, pod, f"{path}/{quote(name, safe='')}/log")
        return found

    def _pod(self, namespace: str, pod: dict, path: str) -> list[Container]:
        metadata, status = pod["metadata"], pod.get("status", {})
        owner = (metadata.get("ownerReferences") or [{}])[0]
        workload = owner.get("name", metadata["name"])
        if owner.get("kind") == "ReplicaSet":  # name-<hash>, new on every deploy
            workload = workload.rsplit("-", 1)[0]
        # A pod that is being deleted stops its containers, often with an exit code.
        deleting = "deletionTimestamp" in metadata
        failed, reason = status.get("phase") == "Failed", status.get("reason", "")
        found = []
        states = status.get("initContainerStatuses", []) + status.get("containerStatuses", [])
        for item in states:
            container = item["name"]
            state = item.get("state", {})
            waiting = state.get("waiting") or {}
            stopped = state.get("terminated") or {}
            last = (item.get("lastState") or {}).get("terminated") or {}
            restarts = item.get("restartCount", 0)
            label = f"{namespace}/{workload}/{container}"
            text = f"{status.get('phase', '?')}, {', '.join(state) or 'unknown'}"
            text += f", ready {item.get('ready')}, restarts {restarts}"
            if stopped:
                text += f", exit {stopped.get('reason')} code {stopped.get('exitCode')}"
            problem = ""
            # What happened to the whole pod explains the exit, and is reported below.
            if not deleting and not (failed and reason):
                problem = _crash(label, stopped) or _crash(label, last)
            if waiting.get("reason") in self._BAD_WAITING:
                text += f", {waiting['reason']}"
                problem = f"ERROR container {label} is in {waiting['reason']}"
            if last.get("reason"):
                text += f", last exit {last['reason']} code {last.get('exitCode')}"
            if "OOMKilled" in (stopped.get("reason"), last.get("reason")):
                problem = f"ERROR container {label} was killed for using too much memory"
            found.append(
                Container(
                    name=f"k8s:{namespace}/{metadata['name']}/{container}",
                    identity=f"k8s:{label}",
                    path=path,
                    params=(("container", container), ("timestamps", "true")),
                    status=text,
                    problem=problem,
                    ongoing=waiting.get("reason") in self._BAD_WAITING,
                    restarts=restarts,
                )
            )
        if failed and (reason or not deleting and not any(c.problem for c in found)):
            # An evicted pod often lists no containers, so it gets an entry of its own.
            found.append(
                Container(
                    name=f"k8s:{namespace}/{metadata['name']}",
                    identity=f"k8s:{namespace}/{workload}",
                    path="",
                    params=(),
                    status=f"Failed, {reason or 'no reason'}: {status.get('message', '')[:300]}",
                    problem=f"ERROR pod {namespace}/{workload} failed"
                    + (f": {reason}" if reason else ""),
                )
            )
        return found

    def fetch(
        self, container: Container, since: int, limit: int, previous: bool = False
    ) -> tuple[bytes, bool]:
        # Kubernetes ignores fractions of a second, so the start can repeat lines.
        start = datetime.fromtimestamp(since // 10**9, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        extra = {"sinceTime": start, "limitBytes": str(limit)}
        if previous:
            extra["previous"] = "true"
        data, _ = self._get(container.path, {**dict(container.params), **extra}, limit)
        return data, len(data) >= limit

    def tail(self, container: Container) -> bytes:
        limit = MAX_BYTES * 2
        extra = {"tailLines": str(TAIL_LINES), "limitBytes": str(limit)}
        return self._get(container.path, {**dict(container.params), **extra}, limit)[0]

    def excess_access(self) -> list[str]:
        found = []
        for namespace in sorted({namespace for namespace, _ in self._patterns}):
            for verb, resource in (("get", "secrets"), ("delete", "pods"), ("create", "pods")):
                # Asks the cluster "may I?". It changes nothing.
                attributes = {"namespace": namespace, "verb": verb, "resource": resource}
                body = {
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectAccessReview",
                    "spec": {"resourceAttributes": attributes},
                }
                path = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
                try:
                    answer = self._client.post(path, json=body).json()
                except (httpx2.HTTPError, OSError, ValueError):
                    continue
                if (answer.get("status") or {}).get("allowed"):
                    found.append(f"Kubernetes access can {verb} {resource} in {namespace}")
        return found

    def events(self) -> list[str]:
        rows = []
        for namespace in sorted({namespace for namespace, _ in self._patterns}):
            path = f"/api/v1/namespaces/{quote(namespace, safe='')}/events"
            items = self._json(path, {"limit": "500"}).get("items", [])
            for item in items:
                when = item.get("lastTimestamp") or item.get("eventTime") or ""
                target = item.get("involvedObject", {}).get("name", "?")
                rows.append(
                    f"{when} {item.get('type')} {namespace}/{target} "
                    f"{item.get('reason')}: {item.get('message', '')[:300]}"
                )
        return sorted(rows)[-30:]


def _crash(label: str, ended: dict) -> str:
    """What to report about a container that ended, or nothing if it finished normally."""
    code, reason = ended.get("exitCode", 0), ended.get("reason") or ""
    if code == 0 and reason in ("", "Completed"):
        return ""
    detail = f" ({reason})" if reason not in ("", "Error") else ""
    return f"ERROR container {label} exited with code {code}{detail}"


@dataclass
class _Follow:
    reader: LineReader
    cursor: int  # time of the newest line that was read
    taken: int  # how many lines with exactly that time were read
    restarts: int
    last_data: float
    problem: str = ""
    in_previous: bool = False  # still reading the log from before a restart
    saved: tuple[int, int] | None = None

    def take(self, lines: list[tuple[int, str]]) -> list[str]:
        """The lines that were not read before. Several can share one time."""
        start, repeated, new = self.cursor, self.taken, []
        for stamp, text in lines:
            if stamp < start:
                continue
            if stamp == start and repeated:
                repeated -= 1
                continue
            if stamp > self.cursor:
                self.cursor, self.taken = stamp, 0
            if stamp == self.cursor:
                self.taken += 1
            new.append(text)
        return new


class ContainerWatcher:
    """Same interface as the file watcher: poll, then commit."""

    def __init__(self, api: _Api, store: Store, new_reader=LineReader):
        self.api = api
        self._store = store
        self._new_reader = new_reader
        self._following: dict[str, _Follow] = {}
        self._first_list = True
        self._next_poll = float("-inf")
        self._failing = ""

    def poll(self, now: float | None = None) -> list[ErrorEvent]:
        now = time.monotonic() if now is None else now
        if now < self._next_poll:
            return []
        self._next_poll = now + POLL_SECONDS
        try:
            containers = self.api.containers()
        except ContainerError as error:
            if str(error) != self._failing:
                log.warning("%s", error)
                self._failing = str(error)
            return []
        self._failing = ""
        events: list[ErrorEvent] = []
        for container in containers:
            follow = self._following.get(container.name) or self._start(container, now)
            events += self._state_change(container, follow)
            if container.path:
                events += self._read(container, follow, now)
        for name in self._following.keys() - {c.name for c in containers}:
            if last := self._following.pop(name).reader.flush():
                events.append(last)
            self._store.forget_position(name)
        self._first_list = False
        return events

    def commit(self) -> None:
        for name, follow in self._following.items():
            position = (follow.taken, follow.cursor)
            if not follow.reader.pending and position != follow.saved:
                self._store.save_position(name, *position)
                follow.saved = position

    # For the agent's tools

    def containers(self) -> list[Container]:
        return self.api.containers()

    def lines(self, container: Container) -> list[str]:
        if not container.path:
            raise ContainerError("this pod has no log; see container_status")
        return [text for _, text in _split(self.api.tail(container))]

    def _start(self, container: Container, now: float) -> _Follow:
        saved = self._store.position(container.name)
        # Skip history on the first run; read containers that appear later in full.
        taken, cursor = saved or (0, time.time_ns() if self._first_list else 0)
        if saved and not taken:  # by a version that did not count, so the line itself was read
            cursor += 1
        reader = self._new_reader(container.name, container.identity)
        follow = _Follow(reader, cursor, taken, container.restarts, now)
        if self._first_list and not container.ongoing:
            follow.problem = container.problem  # it may have happened long ago
        self._following[container.name] = follow
        return follow

    @staticmethod
    def _state_change(container: Container, follow: _Follow) -> list[ErrorEvent]:
        again = container.restarts > follow.restarts
        changed = container.problem != follow.problem
        follow.problem = container.problem
        if not container.problem or not (changed or again):
            return []
        lines = [container.problem, f"  state: {container.status}"]
        return [make_event(container.name, lines, container.identity)]

    def _read(self, container: Container, follow: _Follow, now: float) -> list[ErrorEvent]:
        lines = []
        if container.restarts > follow.restarts:
            # The log starts over after a restart, so the crash is in the previous one.
            follow.restarts = container.restarts
            follow.in_previous = True
        if follow.in_previous:
            lines, follow.in_previous = self._fetch_new(container, follow, previous=True)
        if not follow.in_previous:
            lines += self._fetch_new(container, follow)[0]
        events = [follow.reader.feed(text) for text in lines]
        if lines:
            follow.last_data = now
        if now - follow.last_data >= SETTLE_SECONDS:
            events.append(follow.reader.flush())
        return [event for event in events if event]

    def _fetch_new(
        self, container: Container, follow: _Follow, previous: bool = False
    ) -> tuple[list[str], bool]:
        """The new lines, and whether there is more to get at the next poll."""
        lines, size, limit = [], 0, MAX_BYTES
        while size < MAX_BURST:
            try:
                data, cut = self.api.fetch(container, follow.cursor, limit, previous)
            except ContainerError as error:  # e.g. the container has not started yet
                again = isinstance(error, Unreachable)
                log.log(
                    logging.WARNING if again else logging.DEBUG, "%s: %s", container.name, error
                )
                return lines, again
            new = follow.take(_split(data))
            lines += new
            if not cut:
                return lines, False
            size += limit
            if not new:  # all of it was read before, so ask for more of the same second
                limit *= 2
        if not lines:
            newest = max([follow.cursor, *(stamp for stamp, _ in _split(data + b"\n"))])
            follow.cursor, follow.taken = (newest // 10**9 + 1) * 10**9, 0
            log.warning("%s logs too much at once; some lines were skipped", container.name)
        return lines, True


def _split(data: bytes) -> list[tuple[int, str]]:
    complete = data[: data.rfind(b"\n") + 1]
    lines = complete.decode("utf-8", "replace").split("\n")
    parsed = (parse_line(line[:MAX_LINE].rstrip("\r")) for line in lines)
    return [item for item in parsed if item]


def container_watchers(
    settings: Settings, store: Store, new_reader=LineReader
) -> list[ContainerWatcher]:
    apis: list[_Api] = []
    if settings.docker_patterns:
        apis.append(DockerApi(settings.docker_url, settings.docker_patterns))
    if settings.k8s_patterns:
        apis.append(
            KubernetesApi(
                settings.k8s_api_url,
                settings.k8s_patterns,
                settings.k8s_token_file,
                settings.k8s_ca_file,
            )
        )
    return [ContainerWatcher(api, store, new_reader) for api in apis]
