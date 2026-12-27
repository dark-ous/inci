"""Follow log files through rotation, truncation and restarts."""

import glob
import logging
import os
import time
from collections.abc import Callable
from typing import BinaryIO

from ..store import Store
from .detector import ErrorEvent, LineReader

log = logging.getLogger(__name__)

MAX_READ = 1_000_000  # bytes per file per poll
MAX_LINE = 20_000
SETTLE_SECONDS = 1.0  # wait this long for the rest of a stack trace
FORGET_SECONDS = 60.0  # keep a deleted file open this long, in case it is still written to


class _Tail:
    def __init__(self, path: str, handle: BinaryIO, offset: int, now: float, reader: LineReader):
        self.path = path
        self.handle = handle
        self.inode = os.fstat(handle.fileno()).st_ino
        self.offset = offset
        self.partial = b""
        self.reader = reader
        self.last_data = now
        self.saved_offset: int | None = None

    def read(self, now: float) -> list[ErrorEvent]:
        if os.fstat(self.handle.fileno()).st_size < self.offset:  # truncated in place
            self.offset, self.partial = 0, b""
        self.handle.seek(self.offset)
        data = self.handle.read(MAX_READ)
        self.offset += len(data)
        events = []
        if data:
            self.last_data = now
            *lines, self.partial = (self.partial + data).split(b"\n")
            if len(self.partial) > MAX_LINE:
                lines.append(self.partial)
                self.partial = b""
            for line in lines:
                text = line[:MAX_LINE].decode("utf-8", "replace").rstrip("\r")
                events.append(self.reader.feed(text))
        elif now - self.last_data >= SETTLE_SECONDS:
            events.append(self.reader.flush())
        return [event for event in events if event]

    @property
    def safe_offset(self) -> int | None:
        """Where a restart can resume, or None while an error is still being collected."""
        return None if self.reader.pending else self.offset - len(self.partial)


class Watcher:
    def __init__(
        self,
        patterns: list[str],
        store: Store,
        new_reader: Callable[[str], LineReader] = LineReader,
    ):
        self._new_reader = new_reader
        self._patterns = patterns
        self._store = store
        self._tails: dict[str, _Tail] = {}
        self._unreadable: set[str] = set()
        self._skip_history: set[str] = set()
        self._first_poll = True

    def paths(self) -> list[str]:
        found = {p for pattern in self._patterns for p in glob.glob(pattern) if os.path.isfile(p)}
        return sorted(found)

    def poll(self, now: float | None = None) -> list[ErrorEvent]:
        now = time.monotonic() if now is None else now
        events: list[ErrorEvent] = []
        for path in {*self.paths(), *self._tails}:
            try:
                events += self._poll_file(path, now)
                self._unreadable.discard(path)
            except OSError as error:
                if path not in self._unreadable:
                    log.warning("cannot read %s: %s", path, error.strerror)
                    self._unreadable.add(path)
                if self._first_poll:
                    self._skip_history.add(path)
        self._first_poll = False
        return events

    def commit(self) -> None:
        """Save positions. Call once the events from poll() are stored."""
        for tail in self._tails.values():
            offset = tail.safe_offset
            if offset is not None and offset != tail.saved_offset:
                self._store.save_position(tail.path, tail.inode, offset)
                tail.saved_offset = offset

    def _poll_file(self, path: str, now: float) -> list[ErrorEvent]:
        tail = self._tails.get(path)
        if tail is None:
            tail = self._tails[path] = self._open(path, now)
        events = tail.read(now)
        try:
            rotated = os.stat(path).st_ino != tail.inode
        except FileNotFoundError:
            if now - tail.last_data > FORGET_SECONDS and not tail.reader.pending:
                tail.handle.close()
                del self._tails[path]
            return events
        if rotated:
            while more := tail.read(now):
                events += more
            if last := tail.reader.flush():
                events.append(last)
            tail.handle.close()
            tail = self._tails[path] = _Tail(path, open(path, "rb"), 0, now, self._new_reader(path))
            events += tail.read(now)
        return events

    def _open(self, path: str, now: float) -> _Tail:
        handle = open(path, "rb")
        stat = os.fstat(handle.fileno())
        saved = self._store.position(path)
        if saved:
            inode, offset = saved
            start = offset if inode == stat.st_ino and offset <= stat.st_size else 0
        else:
            # Skip history on the very first run; read files that appear later in full.
            skip = self._first_poll or path in self._skip_history
            start = stat.st_size if skip else 0
        return _Tail(path, handle, start, now, self._new_reader(path))
