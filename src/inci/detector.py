"""Turn a stream of log lines into error events. Plain code, no LLM."""

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass

MAX_LINES = 200

_START = re.compile(
    r"\b(?:ERROR|CRITICAL|FATAL|PANIC|EMERG)\b"
    r"|(?i:\blevel[\"']?\s*[=:]\s*[\"']?(?:error|critical|fatal|panic)\b)"
    r"|\[(?:error|crit|alert|emerg)\]"
    r"|^Traceback \(most recent call last\):"
    r"|^panic: "
    r"|\" 5\d\d (?:\d+|-)"  # access log with a 5xx status
)
_TRACEBACK = "Traceback (most recent call last):"
_CHAINED = ("During handling of the above", "The above exception was")
_EXCEPTION = re.compile(r"^[A-Za-z_][\w.]*(?::|$)")
_FRAME = re.compile(r'^\s+File "([^"]+)", line \d+, in (.+)$')
_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?")
_VARIABLE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f-]{27}\b|\b0x[0-9a-f]+\b|\b(?=[a-f]*\d)[0-9a-f]{8,}\b|\d+", re.I
)


@dataclass(frozen=True)
class ErrorEvent:
    source: str
    text: str
    signature: str
    fingerprint: str


def _signature(lines: list[str]) -> str:
    """The most identifying line: the final exception if there is one, else the first line."""
    if any(_TRACEBACK in line for line in lines):
        for line in reversed(lines):
            if _EXCEPTION.match(line) and _TRACEBACK not in line:
                return line.strip()
    return _TIMESTAMP.sub("", lines[0]).strip(" -[]") or lines[0].strip()


def shape_of(line: str) -> str:
    """The line without its numbers, ids and times, so that similar lines compare equal."""
    return _VARIABLE.sub("#", _TIMESTAMP.sub("", line[:500])).strip()


def make_event(source: str, lines: list[str], identity: str = "") -> ErrorEvent:
    """`identity` replaces the source in the fingerprint, e.g. one name for all replicas."""
    signature = _signature(lines)
    frames = [m.groups() for line in lines if (m := _FRAME.match(line))]
    parts = [identity or source, _VARIABLE.sub("#", signature), *(frames[-1] if frames else ())]
    return ErrorEvent(
        source=source,
        text="\n".join(lines),
        signature=signature[:300],
        fingerprint=hashlib.sha256("|".join(parts).encode()).hexdigest()[:16],
    )


class Detector:
    """Groups an error line with the stack trace that follows it."""

    def __init__(self, source: str, identity: str = ""):
        self.source = source
        self.identity = identity
        self._lines: list[str] = []
        self._in_traceback = False

    @property
    def pending(self) -> bool:
        return bool(self._lines)

    def feed(self, line: str) -> ErrorEvent | None:
        if self._lines and self._continues(line):
            if len(self._lines) < MAX_LINES:
                self._lines.append(line)
            return None
        event = self.flush()
        if _START.search(line):
            self._lines = [line]
            self._in_traceback = _TRACEBACK in line
        return event

    def flush(self) -> ErrorEvent | None:
        if not self._lines:
            return None
        lines = [line for line in self._lines if line.strip()]
        event = make_event(self.source, lines, self.identity)
        self._lines, self._in_traceback = [], False
        return event

    def _continues(self, line: str) -> bool:
        if line.startswith(_TRACEBACK):
            # A second bare traceback is a new error unless it is chained to this one.
            chained = any(part.startswith(_CHAINED) for part in self._lines[-3:])
            if chained or not self._in_traceback:
                self._in_traceback = True
                return True
            return False
        if line[:1] in (" ", "\t"):
            return True
        if self._in_traceback:
            if not line.strip() or line.startswith(_CHAINED):
                return True
            previous = self._lines[-1]
            return previous[:1] in (" ", "\t") and bool(_EXCEPTION.match(line))
        return False


class LineReader:
    """Passes each line to the rules, to the AI reader's buffer, or to both."""

    def __init__(
        self,
        source: str,
        identity: str = "",
        rules: bool = True,
        on_line: Callable[[str, str, str], None] | None = None,
    ):
        self._source = source
        self._identity = identity or source
        self._detector = Detector(source, identity) if rules else None
        self._on_line = on_line

    @property
    def pending(self) -> bool:
        return bool(self._detector and self._detector.pending)

    def feed(self, line: str) -> ErrorEvent | None:
        if self._on_line:
            self._on_line(self._source, self._identity, line)
        return self._detector.feed(line) if self._detector else None

    def flush(self) -> ErrorEvent | None:
        return self._detector.flush() if self._detector else None
