"""Follow systemd: what its units write to the journal, and whether its services stay up.

Both run systemd's own tools with fixed arguments and without a shell. Reading the journal of
other users needs the systemd-journal group; asking for the state of a service needs nothing.
"""

import json
import logging
import os
import re
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from ..store import Store
from .detector import ErrorEvent, LineReader, make_event, strip_ansi, with_severity

log = logging.getLogger(__name__)

POLL_SECONDS = 5.0
SETTLE_SECONDS = 1.0
TIMEOUT = 10  # seconds for one command
MAX_BYTES = 4_000_000  # per unit per poll
MAX_TAIL_BYTES = 8_000_000  # for the agent's tools
TAIL_ENTRIES = 5000
MAX_LINE = 20_000
FALLBACK_SECONDS = 300
FALLBACK = "5 minutes ago"

_FIELDS = "__CURSOR,__REALTIME_TIMESTAMP,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_PID,MESSAGE"
_TAGS = {0: "EMERG", 1: "CRITICAL", 2: "CRITICAL", 3: "ERROR"}
_CURSOR = re.compile(rb'"__CURSOR"\s*:\s*"([^"\\]+)"')
_CURSOR_TIME = re.compile(r"(?:^|;)t=([0-9a-f]{1,16})(?:;|$)")


class JournalError(Exception):
    """systemd's tools are missing, refused, or did not answer."""


def _environment() -> dict[str, str]:
    """Not our own, because that holds the tokens."""
    return {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C.UTF-8"}


def _journalctl(*args: str, limit: int = MAX_BYTES) -> tuple[bytes, bool]:
    """Complete lines of output, and whether there was more than `limit` or time allowed."""
    command = [
        "journalctl", "--output=json", "--all", "--no-pager", f"--output-fields={_FIELDS}", *args,
    ]  # fmt: skip
    pipe = subprocess.PIPE
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=pipe, stderr=pipe, env=_environment()
        )
    except OSError as error:
        raise JournalError(f"cannot run journalctl: {error.strerror}") from None
    late = threading.Event()

    def give_up() -> None:
        late.set()
        process.kill()

    timer = threading.Timer(TIMEOUT, give_up)
    timer.start()
    try:
        with process:
            data = process.stdout.read(limit)
            full = len(data) >= limit
            if full:
                process.kill()
            problem = process.stderr.read(2000).decode("utf-8", "replace")
    finally:
        timer.cancel()
    if full:
        return data, True
    if late.is_set():
        if b"\n" not in data:
            raise JournalError("journalctl took too long")
        return data, True
    if process.returncode:
        reason = " ".join(problem.split())[:200] or f"exit code {process.returncode}"
        raise JournalError(f"journalctl failed: {reason}")
    return data, False


def _text(value: object) -> str:
    """A field is text, a list of bytes if it is not plain text, or null. It can also be a list
    of those, if the program sent it more than once."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode()
    if isinstance(value, list):
        if all(isinstance(item, int) and 0 <= item < 256 for item in value):
            return bytes(value).decode("utf-8", "replace")
        return "\n".join(_text(item) for item in value)
    return ""


def _number(value: object, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Entry:
    """One message in the journal."""

    cursor: str
    time: int  # microseconds
    priority: int
    writer: str  # e.g. shop[812]
    lines: list[str]

    @property
    def tag(self) -> str:
        return _TAGS.get(self.priority, "")

    def shown(self) -> list[str]:
        """For the agent: when, who and what."""
        when = datetime.fromtimestamp(self.time / 1e6, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        first, *rest = self.lines or [""]
        return [f"{when} {self.writer}: {with_severity(first, self.tag)}", *rest]


def parse_entry(line: bytes) -> Entry | None:
    try:
        data = json.loads(line)
        cursor = data["__CURSOR"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if not isinstance(cursor, str) or not cursor:
        return None
    writer = _text(data.get("SYSLOG_IDENTIFIER")) or _text(data.get("_SYSTEMD_UNIT")) or "?"
    if pid := _text(data.get("_PID")):
        writer += f"[{pid}]"
    message = strip_ansi(_text(data.get("MESSAGE")))
    return Entry(
        cursor=cursor,
        time=_number(data.get("__REALTIME_TIMESTAMP"), 0),
        priority=_number(data.get("PRIORITY"), 6),
        writer=" ".join(writer.split())[:200],
        lines=[text.rstrip("\r")[:MAX_LINE] for text in message.split("\n") if text.strip()],
    )


def _parse(data: bytes) -> list[Entry]:
    complete = data[: data.rfind(b"\n") + 1]
    return [entry for line in complete.split(b"\n") if (entry := parse_entry(line))]


@dataclass
class _Unit:
    name: str  # what the agent sees, e.g. journal:shop.service
    unit: str
    reader: LineReader
    # Up to where it was read. Before the first entry: "@" and the time to read from.
    cursor: str
    saved: str
    last_data: float = float("-inf")
    failing: str = ""


class JournalWatcher:
    """Same interface as the file watcher: poll, then commit."""

    def __init__(
        self,
        units: list[str],
        store: Store,
        new_reader: Callable[[str], LineReader] = LineReader,
        clock: Callable[[], float] = time.time,
    ):
        self._store = store
        self._clock = clock
        self._next_poll = float("-inf")
        self._units: dict[str, _Unit] = {}
        for unit in units:
            name = f"journal:{unit}"
            saved = store.cursor(name)
            # Skip history on the first run, but nothing that is written from now on.
            cursor = saved or f"@{clock():.6f}"
            self._units[name] = _Unit(name, unit, new_reader(name), cursor, saved)

    def names(self) -> list[str]:
        return list(self._units)

    def poll(self, now: float | None = None) -> list[ErrorEvent]:
        now = time.monotonic() if now is None else now
        if now < self._next_poll:
            return []
        self._next_poll = now + POLL_SECONDS
        events: list[ErrorEvent | None] = []
        for unit in self._units.values():
            try:
                entries, more = self._new_entries(unit)
                unit.failing = ""
            except JournalError as error:
                entries, more = [], False
                self._complain(unit, str(error))
            if more:  # do not wait to read the rest
                self._next_poll = now
            for entry in entries:
                # Only the first line can need the tag: the others belong to it.
                for number, line in enumerate(entry.lines):
                    events.append(unit.reader.feed(line, "" if number else entry.tag))
            if entries:
                unit.last_data = now
            elif now - unit.last_data >= SETTLE_SECONDS:
                events.append(unit.reader.flush())
        return [event for event in events if event]

    def commit(self) -> None:
        """Save positions. Call once the events from poll() are stored."""
        for unit in self._units.values():
            if not unit.reader.pending and unit.cursor != unit.saved:
                self._store.save_cursor(unit.name, unit.cursor)
                unit.saved = unit.cursor

    @staticmethod
    def _complain(unit: _Unit, problem: str) -> None:
        if problem != unit.failing:
            log.warning("cannot read %s: %s", unit.name, problem)
            unit.failing = problem

    def _new_entries(self, unit: _Unit) -> tuple[list[Entry], bool]:
        """What was written since the last time, and whether there is still more."""
        only = f"--unit={unit.unit}"
        if unit.cursor.startswith("@"):
            data, more = _journalctl(only, f"--since={unit.cursor}")
            entries = _parse(data)
        else:
            try:
                data, more = _journalctl(only, f"--after-cursor={unit.cursor}")
                entries = _parse(data)
            except JournalError as error:
                # The journal does not know this place any more. If something else is wrong, this
                # fails too, and the cursor is kept for when it works again.
                data, more = _journalctl(only, f"--since={FALLBACK}")
                log.warning("%s: %s; reading from %s", unit.name, error, FALLBACK)
                now, known = self._clock(), _CURSOR_TIME.search(unit.cursor)
                read_until = int(known[1], 16) if known else 0
                if read_until > (now + FALLBACK_SECONDS) * 1e6:  # more than a clock that was set
                    read_until = 0
                entries = [entry for entry in _parse(data) if entry.time > read_until]
                start = min(max((read_until + 1) / 1e6, now - FALLBACK_SECONDS), now)
                unit.cursor = f"@{start:.6f}"  # until there is an entry with a cursor
        if entries:
            unit.cursor = entries[-1].cursor
        elif more and b"\n" not in data:
            # One entry is larger than everything that is read at once.
            found = _CURSOR.search(data)
            unit.cursor = found[1].decode("ascii", "replace") if found else f"@{self._clock():.6f}"
            log.warning("%s: skipped an entry that is too large", unit.name)
        return entries, more

    # For the agent's tools and `inci check`

    def lines(self, name: str) -> list[str]:
        """The newest entries as text, oldest first."""
        if name not in self._units:
            raise JournalError("not an allowed journal; use list_logs")
        only = f"--unit={self._units[name].unit}"
        # Newest first, so that it is the oldest ones that do not fit.
        data, _ = _journalctl(only, "--reverse", f"--lines={TAIL_ENTRIES}", limit=MAX_TAIL_BYTES)
        return [line for entry in reversed(_parse(data)) for line in entry.shown()]

    def newest(self, name: str) -> Entry | None:
        data, _ = _journalctl(f"--unit={self._units[name].unit}", "--lines=1")
        return next(iter(_parse(data)), None)


# Services

_PROPERTIES = "LoadState,ActiveState,SubState,Result,NRestarts,ExecMainStatus,InvocationID"
_FINE = ("", "success", "exec-condition")  # the last one: it was told not to start


@dataclass(frozen=True)
class ServiceState:
    name: str
    load: str
    active: str
    sub: str
    result: str
    restarts: int
    status: str  # exit code, or number of the signal
    run: str  # changes each time the service starts

    @property
    def problem(self) -> str:
        """What is wrong right now, or nothing."""
        if "oom-kill" in (self.result, self.sub):
            return f"ERROR service {self.name} was killed for using too much memory"
        reason = self.result if self.result not in _FINE else "unknown reason"
        if self.active == "failed":
            return f"ERROR service {self.name} failed: {reason}"
        # While it is still stopping, wait for how that ends.
        if self.result not in _FINE and self.active != "deactivating":
            return f"ERROR service {self.name} crashed: {reason}"
        return ""

    def __str__(self) -> str:
        return (
            f"{self.active} ({self.sub}), result {self.result or 'unknown'}, "
            f"exit status {self.status or 'unknown'}, restarts {self.restarts}"
        )


def service_state(name: str) -> ServiceState:
    try:
        result = subprocess.run(
            ["systemctl", "show", f"--property={_PROPERTIES}", "--", name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIMEOUT,
            env=_environment(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise JournalError("systemctl took too long") from None
    except OSError as error:
        raise JournalError(f"cannot run systemctl: {error.strerror}") from None
    if result.returncode:
        reason = " ".join(result.stderr.decode("utf-8", "replace").split())[:200]
        raise JournalError(f"systemctl failed: {reason or f'exit code {result.returncode}'}")
    rows = result.stdout.decode("utf-8", "replace").splitlines()
    values = dict(row.split("=", 1) for row in rows if "=" in row)
    return ServiceState(
        name=name,
        load=values.get("LoadState", ""),
        active=values.get("ActiveState", ""),
        sub=values.get("SubState", ""),
        result=values.get("Result", ""),
        restarts=_number(values.get("NRestarts"), 0),
        status=values.get("ExecMainStatus", ""),
        run=values.get("InvocationID", ""),
    )


@dataclass
class _Known:
    """What was last seen of a service. Kept over a restart, so old failures are not news."""

    problem: str = ""
    run: str = ""
    restarts: int | None = None  # None until it was seen once

    @classmethod
    def load(cls, text: str) -> "_Known":
        try:
            problem, run, restarts = json.loads(text)
            return cls(str(problem), str(run), int(restarts))
        except (ValueError, TypeError):
            return cls()

    def dump(self) -> str:
        return json.dumps([self.problem, self.run, self.restarts])


@dataclass
class _Service:
    name: str
    known: _Known
    saved: str = ""
    failing: str = ""


class ServiceWatcher:
    """Reports services that fail, crash or are restarted, even if they log nothing."""

    def __init__(self, names: list[str], store: Store):
        self._store = store
        self._next_poll = float("-inf")
        self._services = []
        for name in dict.fromkeys(names):
            saved = store.cursor(f"service:{name}")
            self._services.append(_Service(name, _Known.load(saved), saved))

    def names(self) -> list[str]:
        return [service.name for service in self._services]

    def poll(self, now: float | None = None) -> list[ErrorEvent]:
        now = time.monotonic() if now is None else now
        if now < self._next_poll:
            return []
        self._next_poll = now + POLL_SECONDS
        events = []
        for service in self._services:
            try:
                state = service_state(service.name)
                service.failing = ""
            except JournalError as error:
                if str(error) != service.failing:
                    log.warning("cannot check service %s: %s", service.name, error)
                    service.failing = str(error)
                continue
            if problem := self._news(state, service.known):
                source = f"service:{service.name}"
                events.append(make_event(source, [problem, f"  state: {state}"]))
            service.known = _Known(state.problem, state.run, state.restarts)
        return events

    def commit(self) -> None:
        for service in self._services:
            text = service.known.dump()
            if service.known.restarts is not None and text != service.saved:
                self._store.save_cursor(f"service:{service.name}", text)
                service.saved = text

    @staticmethod
    def _news(state: ServiceState, known: _Known) -> str:
        if state.problem and (state.problem, state.run) != (known.problem, known.run):
            return state.problem
        # systemd counts a restart after the failure that caused it, which was reported already.
        reported = bool(known.problem)
        if known.restarts is not None and state.restarts > known.restarts + reported:
            return f"ERROR service {state.name} stopped and was restarted by systemd"
        return ""
