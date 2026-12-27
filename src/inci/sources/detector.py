"""Turn a stream of log lines into error events. Plain code, no LLM.

Log lines are untrusted and can be long, so every repetition in a pattern is either bounded or
cannot overlap with what follows it.
"""

import hashlib
import ipaddress
import json
import re
from collections.abc import Callable
from dataclasses import dataclass

MAX_LINES = 200
MAX_CAUSES = 50  # kept beyond that, because the root cause of a Java error comes last
MAX_FIELDS = 2000  # characters of a JSON line's other fields

_START = re.compile(
    r"\b(?:ERROR|CRITICAL|FATAL|PANIC|EMERG)\b"
    r"|(?i:\blevel[\"']?\s*[=:]\s*[\"']?(?:error|critical|fatal|panic)\b)"
    r"|\[(?:error|crit|alert|emerg)\]"
    r"|^Traceback \(most recent call last\):"
    r"|^panic: |^fatal error: |\bpanic serving "  # Go
    r"|^Exception in thread \""  # Java
    r"|\bthread '[^']{0,200}' (?:\(\d{1,20}\) )?panicked at "  # Rust
    r"|\" 5\d\d (?:\d+|-)"  # access log with a 5xx status
)
_TRACEBACK = "Traceback (most recent call last):"
_CHAINED = ("During handling of the above", "The above exception was")
_EXCEPTION = re.compile(r"^[A-Za-z_][\w.]*(?::|$)")
_FRAME = re.compile(r'^\s+File "([^"]+)", line \d+, in (.+)$')

# JavaScript, Java and Kotlin: "TypeError: x is undefined", then lines that start with "at".
_HEADLINE = re.compile(
    r"^(?:Uncaught )?(?:[\w$]{1,100}\.){0,15}[\w$]{0,100}(?:Error|Exception|Throwable|Failure)"
    r"(?: \[\w{1,60}\])?(?::|\s*$)"
)
_AT = re.compile(r"^\s+at \S")
_THREAD = re.compile(r'^Exception in thread "[^"]{0,200}" ')
_CAUSE = "Caused by: "
_JAVA_FRAME = re.compile(r"^\s+at ([^\s()]{1,500})\(([^():]{0,200})(?::\d{1,9})?\)")
_JS_FRAME = re.compile(r"^\s+at (?:([^()]{1,300}) \()?([^\s()]{1,500}?)(?::\d{1,9}){1,2}\)?\s*$")

_GO_START = re.compile(r"^panic: |^fatal error: |\bpanic serving |^goroutine \d{1,20} \[")
_GOROUTINE = re.compile(r"^goroutine \d{1,20} \[")
_GO_CALL = re.compile(r"^[A-Za-z_][\w./%~\[\]-]{0,500}\(.*\)\s*$")
_GO_PLACE = re.compile(r"^\s+(\S{1,500}\.(?:go|s)):\d{1,9}(?: \+0x[0-9a-f]{1,16})?\s*$")

_RUST = re.compile(r"\bthread '[^']{0,200}' (?:\(\d{1,20}\) )?(?=panicked at )")
_RUST_FRAME = re.compile(r"^\s+\d{1,5}: (?:0x[0-9a-f]{1,16} - )?(\S.{0,500})$")
_RUST_HASH = re.compile(r"::h[0-9a-f]{16}$")

# Code of the language itself: the frame that says where an error comes from is above it.
_RUNTIME = re.compile(
    r"^(?:[\w.@-]{0,60}/)?(?:java|javax|jdk|sun|com\.sun|kotlin|kotlinx)\."
    r"|^(?:node:|internal/)|/node_modules/|^<anonymous>$"
    r"|^(?:runtime|testing|net/http)[./]|^panic$"
    r"|^<?(?:std|core|alloc)::|^_{0,2}rust_|^/rustc/"
)

_ANSI = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)|[ -/]?[0-Z\\^_`a-z])"
)
_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?")
_VARIABLE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f-]{27}\b|\b0x[0-9a-f]+\b|\b(?=[a-f]*\d)[0-9a-f]{8,}\b|\d+", re.I
)
_QUERY = re.compile(r"\?[\w.%~+\[\]-]{1,100}=[^\s\"'`<>(),]*")
_URL = re.compile(r"\b(?:https?|wss?)://[^\s\"'`<>(),]+")
_QUOTED = re.compile(r"(?<!\w)([\"'`])([^\s\"'`]{1,200})\1(?!\w)")
_WORD = re.compile(r"[A-Za-z0-9]+")
_IPV6 = re.compile(r"(?<![\w:.])[0-9a-f]{0,4}:[0-9a-f:.]{1,45}(?:%\w{1,16})?(?![\w:])", re.I)

_ERROR_LEVELS = {
    "error", "err", "critical", "crit", "fatal", "panic", "dpanic",
    "alert", "emerg", "emergency", "severe",
}  # fmt: skip
_OTHER_LEVELS = {
    "trace", "verbose", "debug", "info", "information", "informational", "notice", "default",
    "warn", "warning",
}  # fmt: skip
_LEVEL_KEYS = ("level", "severity", "lvl", "levelname", "loglevel", "log.level", "severity_text")
_MESSAGE_KEYS = ("message", "msg", "event")
_ERROR_KEYS = ("error", "err", "error.message", "err.message", "exception.message")
_TRACE_KEYS = ("trace_id", "traceid", "trace.id", "trace.trace_id", "dd.trace_id")
_STACK_KEYS = tuple(
    prefix + name
    for prefix in ("", "error.", "err.", "exception.")
    for name in ("stack", "stack_trace", "stacktrace", "exc_info", "exception", "traceback")
)


@dataclass(frozen=True)
class ErrorEvent:
    source: str
    text: str
    signature: str
    fingerprint: str


def strip_ansi(text: str) -> str:
    """Without the codes that color a terminal."""
    return _ANSI.sub("", text) if "\x1b" in text else text


@dataclass(frozen=True)
class _Record:
    """A log line that is one JSON object."""

    failed: bool
    stack: str
    lines: list[str]  # the same as readable text, with the stack trace unfolded


def _level(value: object) -> tuple[str, bool] | None:
    """The level's name, and whether it means an error. None if it is not a known level."""
    if isinstance(value, bool) or not isinstance(value, str | int):
        return None
    name = str(value).strip().lower()
    if re.fullmatch(r"\d{1,4}", name):  # 50 is error and 60 is fatal in pino and bunyan
        return ("FATAL" if int(name) >= 60 else "ERROR", True) if int(name) >= 50 else ("", False)
    if name in _ERROR_LEVELS:
        return name.upper(), True
    return (name.upper(), False) if name in _OTHER_LEVELS else None


def _as_text(value: object) -> str:
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        value = "\n".join(item.rstrip("\n") for item in value)
    if not isinstance(value, str) or not value.strip():
        return ""
    # JSON can spell half of a character, which no file or database accepts.
    return strip_ansi(value.strip("\r\n").encode("utf-8", "replace").decode())


def _dump(fields: dict) -> str:
    try:
        text = json.dumps(fields, ensure_ascii=False)
    except RecursionError:
        return "{...}"
    return text.encode("utf-8", "replace").decode()


def _parse(line: str) -> _Record | None:
    if not line.startswith("{") or not line.rstrip().endswith("}"):
        return None
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        return None
    fields: dict[str, object] = {}
    for key, value in data.items():
        nested = value if isinstance(value, dict) and value else None
        fields |= {f"{key}.{k}": v for k, v in nested.items()} if nested else {key: value}
    names = {name.lower(): name for name in fields}

    def take(keys: tuple[str, ...], read: Callable):
        """The first of these fields that has a usable value, which is then not repeated."""
        for key in keys:
            if key in names and (found := read(fields[names[key]])):
                del fields[names.pop(key)]
                return found
        return None

    level = take(_LEVEL_KEYS, _level)
    message = take(_MESSAGE_KEYS, _as_text) or ""
    stack = take(_STACK_KEYS, _as_text) or ""
    trace_id = take(_TRACE_KEYS, lambda value: _as_text(str(value))[:200])
    error = take(_ERROR_KEYS, _as_text) or ""
    if error and error not in message and error not in stack:
        message = f"{message}: {error}" if message else error
    if level:
        # A few lines say INFO but report an error, such as an access log with status 500.
        failed = level[1] or bool(_START.search(message))
    else:
        failed = "\n" in stack or bool(_START.search(line))
    if not message:
        message = stack.split("\n", 1)[0] or line[:MAX_FIELDS]
    head = f"{level[0]} {message}" if level and level[0] else message
    lines = head.splitlines()
    if trace_id:
        lines.append(f"  trace_id: {trace_id}")
    if fields:
        lines.append("  " + _dump(fields)[:MAX_FIELDS])
    return _Record(failed, stack, lines + stack.splitlines())


def with_severity(line: str, tag: str) -> str:
    """Start the line with a tag such as ERROR, unless its own words already say that it failed."""
    if not tag or not line.strip():
        return line
    record = _parse(line)
    failed = record.failed if record else _START.search(line)
    return line if failed else f"{tag} {line}"


def _signature(lines: list[str]) -> str:
    """The most identifying line: the final exception if there is one, else the first line."""
    if any(_TRACEBACK in line for line in lines):
        for line in reversed(lines):
            if _EXCEPTION.match(line) and _TRACEBACK not in line:
                return line.strip()
    for line in reversed(lines):
        if line.startswith(_CAUSE):  # the last one is the root cause
            return line.removeprefix(_CAUSE).strip()
    for number, line in enumerate(lines):
        if found := _RUST.search(line):
            panic = line[found.end() :].strip()
            return " ".join([panic, *(lines[number + 1 : number + 2] if panic[-1] == ":" else [])])
        line = _THREAD.sub("", line)
        if _HEADLINE.match(line):
            return line.strip()
        if line.startswith(("panic: ", "fatal error: ")):
            return line.replace(" [recovered]", "").strip()
    return _TIMESTAMP.sub("", lines[0]).strip(" -[]") or lines[0].strip()


def _frame(lines: list[str]) -> tuple[str, ...]:
    """Where it happened, as file and function. Line numbers change with every release."""
    if python := [m.groups() for line in lines if (m := _FRAME.match(line))]:
        return python[-1]
    start = 0
    for number, line in enumerate(lines):
        # In Go, what comes before the call to panic only handles the panic.
        if line.startswith((_CAUSE, "panic(")):
            start = number
    frames = []
    for before, line in zip(["", *lines[start:]], lines[start:], strict=False):
        if m := _GO_PLACE.match(line):
            before = before.removeprefix("created by ").strip()
            call = before.rpartition("(")[0] if before.endswith(")") else before
            frames.append((m[1], call))
        elif m := _JAVA_FRAME.match(line):
            frames.append((m[2], m[1]))
        elif m := _JS_FRAME.match(line):
            rust = _RUST_FRAME.match(before)
            frames.append((m[2], _RUST_HASH.sub("", rust[1]) if rust else m[1] or ""))
    own = [f for f in frames if not any(_RUNTIME.search(part) for part in f)]
    return tuple(_normal(part) for part in (own or frames or [()])[0])


def _is_random(word: str) -> bool:
    """Like a8Fk3x: letters and digits mixed, unlike a name such as address2."""
    return len(word) >= 6 and len(re.findall(r"\d+", word)) >= 2


def _mask_random(text: str) -> str:
    return _WORD.sub(lambda m: "#" if _is_random(m[0]) else m[0], text)


def _mask_quoted(found: re.Match) -> str:
    quote, value = found.groups()
    return f"{quote}{'#' if '@' in value else _mask_random(value)}{quote}"


def _mask_ipv6(found: re.Match) -> str:
    text = found[0]
    for address in (text, text.rstrip(":.")):
        try:
            ipaddress.IPv6Address(address)
        except ValueError:
            continue
        # Not a::b, which is also how some languages write a name.
        return "#" + text[len(address) :] if re.search(r"\d", address) else text
    return text


def _normal(text: str) -> str:
    """The text without the parts that differ between two cases of the same error."""
    text = _QUERY.sub("?#", text)
    text = _URL.sub(lambda m: _mask_random(m[0]), text)
    text = _QUOTED.sub(_mask_quoted, text)
    text = _IPV6.sub(_mask_ipv6, text)
    return _VARIABLE.sub("#", text)


def shape_of(line: str) -> str:
    """The line without its numbers, ids and times, so that similar lines compare equal."""
    return _normal(_TIMESTAMP.sub("", strip_ansi(line)[:500])).strip()


def make_event(source: str, lines: list[str], identity: str = "") -> ErrorEvent:
    """`identity` replaces the source in the fingerprint, e.g. one name for all replicas."""
    lines = [strip_ansi(line) for line in lines]
    if record := _parse(lines[0]):
        lines = record.lines + lines[1:]
    lines = [line for line in lines if line.strip()] or [""]
    signature = _signature(lines)
    parts = [identity or source, _normal(signature), *_frame(lines)]
    if len(lines) > MAX_LINES + MAX_CAUSES:
        lines = [*lines[:MAX_LINES], "...", *lines[-MAX_CAUSES:]]
    return ErrorEvent(
        source=source,
        text="\n".join(lines),
        signature=signature[:300],
        fingerprint=hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest()[:16],
    )


def _kind(line: str) -> str:
    """Which language's stack trace this line begins, if any."""
    if _TRACEBACK in line:
        return "python"
    if _GO_START.search(line):
        return "go"
    if _RUST.search(line):
        return "rust"
    return "exception" if _HEADLINE.match(line) or _THREAD.match(line) else ""


class Detector:
    """Groups an error line with the stack trace that follows it."""

    def __init__(self, source: str, identity: str = ""):
        self.source = source
        self.identity = identity
        self._lines: list[str] = []
        self._trace = ""  # the kind of stack trace seen so far
        self._unsure = False  # "SomeError: ..." is an error only if a stack trace follows

    @property
    def pending(self) -> bool:
        return bool(self._lines)

    def feed(self, line: str, tag: str = "") -> ErrorEvent | None:
        """`tag` is how bad the line is according to its log, e.g. ERROR, or empty."""
        line = strip_ansi(line)
        record = _parse(line)
        if self._lines and not record and self._continues(line):
            self._unsure = False
            extra = MAX_CAUSES if line.startswith(_CAUSE) else 0
            if len(self._lines) < MAX_LINES + extra:
                self._lines.append(line)
            return None
        event = self.flush()
        if record and (record.failed or not tag):
            if record.failed:
                self._lines = [line]
                self._trace = "json" if record.stack else ""
            return event
        kind = _kind(line)
        line = with_severity(line, tag)  # not before, or it would split up a stack trace
        failed = bool(_START.search(line))
        if failed or kind == "exception":
            self._lines, self._trace, self._unsure = [line], kind, not failed
        return event

    def flush(self) -> ErrorEvent | None:
        lines = [] if self._unsure else self._lines
        self._lines, self._trace, self._unsure = [], "", False
        return make_event(self.source, lines, self.identity) if lines else None

    def _continues(self, line: str) -> bool:
        if self._unsure:
            return bool(_AT.match(line)) or line.startswith(_CAUSE)
        if line.startswith(_TRACEBACK):
            # A second bare traceback is a new error unless it is chained to this one.
            chained = any(part.startswith(_CHAINED) for part in self._lines[-3:])
            if chained or self._trace not in ("python", "json"):
                self._trace = "python"
                return True
            return False
        if line[:1] in (" ", "\t"):
            return True
        previous = self._lines[-1]
        if self._trace == "python":
            if not line.strip() or line.startswith(_CHAINED):
                return True
            return previous[:1] in (" ", "\t") and bool(_EXCEPTION.match(line))
        if self._trace == "go":
            return (
                not line.strip()
                or line.startswith(("[signal ", "created by ", "exit status "))
                or bool(_GOROUTINE.match(line) or _GO_CALL.match(line))
            )
        if self._trace == "rust":
            message = previous.rstrip().endswith(":") and _RUST.search(previous)
            return bool(message and not _RUST.search(line)) or line.startswith(
                ("stack backtrace:", "note: ")
            )
        if self._trace == "exception":
            # Node.js prints an error's own fields in braces after the stack.
            return line.startswith(_CAUSE) or line.rstrip() == "}"
        if not self._trace and (_HEADLINE.match(line) or _GOROUTINE.match(line)):
            self._trace = _kind(line)  # the log line came first, and now what it is about
            return True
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

    def feed(self, line: str, tag: str = "") -> ErrorEvent | None:
        line = strip_ansi(line)
        if self._on_line:
            self._on_line(self._source, self._identity, with_severity(line, tag))
        return self._detector.feed(line, tag) if self._detector else None

    def flush(self) -> ErrorEvent | None:
        return self._detector.flush() if self._detector else None
