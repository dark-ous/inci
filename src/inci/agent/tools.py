"""The only things the agent can do. Every tool reads; none can write or run a shell.

Paths are checked against the configured logs and source directory after resolving
symlinks. This is a second layer: the OS user Inci runs as must also be read-only.
"""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

from ..config import Settings
from ..llm import clean_schema
from ..redact import Redactor
from ..sources import (
    Container,
    ContainerError,
    ContainerWatcher,
    JournalError,
    JournalWatcher,
    KubernetesApi,
    strip_ansi,
)

MAX_OUTPUT = 12_000
MAX_SCAN = 5_000_000
MAX_SOURCE_FILE = 1_000_000
MAX_MATCHES = 60
SEARCH_SECONDS = 20  # for one search of the source
REGEX_SECONDS = 5  # for one batch of lines
MAX_LOG_MATCHES = 40  # shared by all logs, when all of them are searched
PROC_NET = Path("/proc/net")
_LISTEN = "0A"
_TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
    "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0B": "CLOSING",
}  # fmt: skip
SENSITIVE = re.compile(
    r"^\.|secret|credential|password|kubeconfig"
    r"|\.(pem|key|p12|pfx|jks|kdbx|jwk|db|sqlite3?|env|tfvars|tfvars\.json)$"
    r"|(^|\.)(npmrc|pypirc)$|^id_(rsa|dsa|ed25519|ecdsa)",
    re.I,
)
_SKIP_DIRS = {"node_modules", "__pycache__", "venv", "dist", "build", "target"}
_GIT_EXCLUDES = [
    f":(exclude,icase,glob)**/{p}"
    for p in (
        ".*", "*secret*", "*credential*", "*password*", "*kubeconfig*", "*.pem", "*.key", "*.p12",
        "*.pfx", "*.jks", "*.kdbx", "*.jwk", "*.env", "*.tfvars", "*.tfvars.json", "npmrc",
        "*.npmrc", "pypirc", "*.pypirc", "id_rsa*", "id_dsa*", "id_ed25519*", "id_ecdsa*",
    )
]  # fmt: skip

# Python cannot interrupt a regular expression, and a bad one can run for hours while blocking
# every thread. The model may have been talked into one by a log line, so they run in a process
# that can be killed.
_MATCHER = """
import json, re, sys
pattern, lines = json.load(sys.stdin)
search = re.compile(pattern, re.I).search
json.dump([number for number, line in enumerate(lines) if search(line)], sys.stdout)
"""


class ToolError(Exception):
    """A message the model can act on."""


def _matching(lines: list[str], text: str, regex: bool) -> list[int]:
    """Indexes of the lines that contain the text or match the regular expression."""
    if not regex:
        text = text.lower()
        return [index for index, line in enumerate(lines) if text in line.lower()]
    try:
        re.compile(text, re.I)
    except (re.error, OverflowError, RecursionError) as error:
        raise ToolError(f"invalid regular expression: {error}") from None
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-c", _MATCHER],
            input=json.dumps([text, lines]).encode(),
            capture_output=True,
            timeout=REGEX_SECONDS,
            env={},
            check=True,
        )
    except subprocess.TimeoutExpired:
        raise ToolError("that regular expression is too slow; use a simpler one") from None
    return json.loads(result.stdout)


_GLOB_PART = re.compile(r"(?:\*\*/)+|\*+|\?|\{[^{}]*\}|[^*?{]+|\{")


def _glob(pattern: str) -> re.Pattern[str]:
    """`*` stays inside one folder, `**` does not, and `{a,b}` means either."""

    def convert(part: re.Match) -> str:
        piece = part[0]
        if piece.endswith("*/"):
            return "(?:.*/)?"
        if piece[0] == "*":
            return "[^/]*" if piece == "*" else ".*"
        if piece == "?":
            return "[^/]"
        if piece[0] == "{" and len(piece) > 1:
            return f"(?:{'|'.join(_glob(item).pattern for item in piece[1:-1].split(','))})"
        return re.escape(piece)

    return re.compile(_GLOB_PART.sub(convert, pattern))


def _socket_address(text: str) -> tuple[str, int]:
    """Decode an address from /proc/net/tcp: 32-bit words in the CPU's byte order, then a port."""
    address, port = text.split(":")
    words = [int(address[n : n + 8], 16) for n in range(0, len(address), 8)]
    ip = ipaddress.ip_address(b"".join(word.to_bytes(4, sys.byteorder) for word in words))
    return f"[{ip}]" if ip.version == 6 else str(ip), int(port, 16)


def _fit(rows: list[str], total: int, kind: str, advice: str = "directory or glob") -> str:
    """As many rows as one answer can hold. Says so first if that is not all of them."""
    shown, size = [], 200  # room for the note
    for row in rows:
        size += len(row) + 1
        if size > MAX_OUTPUT:
            break
        shown.append(row)
    if len(shown) < total:
        note = f"[{total} {kind}, only {len(shown)} shown; narrow it with {advice}]"
        shown.insert(0, note)
    return "\n".join(shown)


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    args: type[BaseModel]
    run: Callable[..., str]

    @property
    def schema(self) -> dict:
        return clean_schema(self.args)


_REGEX = "Treat the text as a Python regular expression"


class NoArgs(BaseModel):
    pass


class ReadLog(BaseModel):
    path: str = Field(description="A path returned by list_logs")
    around: str = Field(
        "", description="Show lines around the last line containing this text. Empty: newest lines."
    )
    lines: int = Field(80, ge=1, le=200, description="How many lines to return, 1 to 200")


class SearchLog(BaseModel):
    path: str = Field(description="A path returned by list_logs")
    text: str = Field(min_length=2, description="Text to find, ignoring case")
    regex: bool = Field(False, description=_REGEX)


class SearchAllLogs(BaseModel):
    text: str = Field(min_length=2, description="Text to find, ignoring case, e.g. a trace id")
    regex: bool = Field(False, description=_REGEX)


class NetworkStatus(BaseModel):
    port: int = Field(0, ge=0, le=65535, description="Only this port. 0: every listening port")


class ListSource(BaseModel):
    directory: str = Field("", description="Only this folder, relative to the source directory")
    glob: str = Field(
        "",
        max_length=200,
        description="Only files like this, e.g. *.py for any folder, or src/**/*.{ts,tsx} for "
        "paths relative to the source directory",
    )


class SearchSource(ListSource):
    text: str = Field(min_length=2, description="Text to find, ignoring case")
    regex: bool = Field(False, description=_REGEX)


class ReadSource(BaseModel):
    path: str = Field(description="Path relative to the source directory")
    start_line: int = Field(1, ge=1, description="First line to return")
    lines: int = Field(120, ge=1, le=250, description="How many lines to return, 1 to 250")


class FileHistory(BaseModel):
    path: str = Field(min_length=1, description="A file, relative to the source directory")


class ShowCommit(BaseModel):
    commit: str = Field(pattern=r"^[0-9a-f]{7,40}$", description="A commit hash")


class ServiceStatus(BaseModel):
    name: str = Field(description="A service name listed in this tool's description")


class Toolbox:
    def __init__(
        self,
        settings: Settings,
        log_paths: Callable[[], list[str]],
        redact: Redactor,
        containers: Sequence[ContainerWatcher] = (),
        journal: JournalWatcher | None = None,
    ):
        self._log_paths = log_paths
        self._containers = containers
        self._journal = journal
        self._redact = redact
        self._source = settings.source_dir.resolve() if settings.source_dir else None
        self._services = settings.service_names
        tools = [
            Tool(
                "list_logs",
                "List the logs you may read: files, containers and systemd units.",
                NoArgs,
                self._list_logs,
            ),
            Tool("read_log", "Read part of a log.", ReadLog, self._read_log),
            Tool(
                "search_log",
                "Find the most recent log lines containing some text or matching a pattern.",
                SearchLog,
                self._search_log,
            ),
            Tool(
                "search_all_logs",
                "Search every log you may read at once, whatever its kind. Use it to follow a "
                "trace or request id, or to see what else failed.",
                SearchAllLogs,
                self._search_all_logs,
            ),
            Tool(
                "system_status",
                "Current CPU load, memory and disk usage of the server.",
                NoArgs,
                self._system_status,
            ),
            Tool(
                "network_status",
                "Which TCP ports this server listens on, and how many connections are in each "
                "state. Ports inside a container are not visible unless it shares the network.",
                NetworkStatus,
                self._network_status,
            ),
        ]
        if self._source:
            tools += [
                Tool("list_source", "List the app's source files.", ListSource, self._list_source),
                Tool("read_source", "Read part of a source file.", ReadSource, self._read_source),
                Tool(
                    "search_source",
                    "Find text or a pattern in the source.",
                    SearchSource,
                    self._search_source,
                ),
            ]
            if (self._source / ".git").exists():
                tools += [
                    Tool("recent_commits", "List the last 15 commits.", NoArgs, self._commits),
                    Tool(
                        "file_history",
                        "List the last 10 commits that changed one source file.",
                        FileHistory,
                        self._file_history,
                    ),
                    Tool("show_commit", "Show one commit's diff.", ShowCommit, self._show_commit),
                ]
        if containers:
            tools.append(
                Tool(
                    "container_status",
                    "State, restarts and last exit of each container, and recent cluster events.",
                    NoArgs,
                    self._container_status,
                )
            )
        if self._services:
            names = ", ".join(self._services)
            tools.append(
                Tool(
                    "service_status",
                    f"State, exit code and restart count of a systemd service: {names}.",
                    ServiceStatus,
                    self._service_status,
                )
            )
        self.tools = {tool.name: tool for tool in tools}

    def run(self, name: str, arguments: dict) -> tuple[str, bool]:
        """Run a tool. Returns (output, is_error); output is always redacted and bounded."""
        try:
            tool = self.tools.get(name)
            if tool is None:
                raise ToolError(f"unknown tool: {name}")
            output, failed = tool.run(**tool.args(**arguments).model_dump()), False
        except ValidationError as error:
            details = "; ".join(
                f"{e['loc'][0] if e['loc'] else ''}: {e['msg']}" for e in error.errors()
            )
            output, failed = f"invalid arguments: {details}", True
        except (ToolError, ContainerError, JournalError, TypeError) as error:
            output, failed = str(error), True
        except (OSError, subprocess.SubprocessError) as error:
            output, failed = f"could not read: {type(error).__name__}", True
        output = self._redact(output)
        if len(output) > MAX_OUTPUT:
            output = output[:MAX_OUTPUT] + "\n[output cut; ask for a smaller part]"
        return output or "(empty)", failed

    # Logs

    def _log(self, path: str) -> str:
        if path not in self._log_paths():
            raise ToolError("not an allowed log file; use list_logs")
        return path

    def _find_containers(self) -> list[tuple[ContainerWatcher, Container]]:
        return [(watcher, c) for watcher in self._containers for c in watcher.containers()]

    def _log_lines(self, path: str) -> list[str]:
        if path.startswith(("docker:", "k8s:")):
            for watcher, container in self._find_containers():
                if container.name == path:
                    return self._container_lines(watcher, container)
        if path in self._journal_names():
            return self._journal.lines(path)
        return self._file_lines(self._log(path))

    @staticmethod
    def _container_lines(watcher: ContainerWatcher, container: Container) -> list[str]:
        return [strip_ansi(line) for line in watcher.lines(container)]

    @staticmethod
    def _file_lines(path: str) -> list[str]:
        with open(path, "rb") as file:
            size = file.seek(0, os.SEEK_END)
            file.seek(max(0, size - MAX_SCAN))
            lines = strip_ansi(file.read(MAX_SCAN).decode("utf-8", "replace")).splitlines()
        return lines[1:] if size > MAX_SCAN else lines

    def _journal_names(self) -> list[str]:
        return self._journal.names() if self._journal else []

    def _list_logs(self) -> str:
        rows = []
        for path in self._log_paths():
            stat = os.stat(path)
            modified = datetime.fromtimestamp(stat.st_mtime).isoformat(" ", "seconds")
            rows.append(f"{path}  {stat.st_size} bytes  modified {modified}")
        rows += [f"{name}  systemd journal" for name in self._journal_names()]
        rows += [f"{c.name}  {c.status}" for _, c in self._find_containers() if c.path]
        return "\n".join(rows)

    def _read_log(self, path: str, around: str, lines: int) -> str:
        content = self._log_lines(path)
        if not around:
            return "\n".join(content[-lines:])
        for index in range(len(content) - 1, -1, -1):
            if around.lower() in content[index].lower():
                start = max(0, index - lines // 2)
                return "\n".join(content[start : start + lines])
        raise ToolError("text not found in the recent part of this log")

    def _search_log(self, path: str, text: str, regex: bool) -> str:
        lines = self._log_lines(path)
        matches = _matching(lines, text, regex)
        shown = "\n".join(lines[index][:500] for index in matches[-40:])
        return f"{len(matches)} matching lines, newest last:\n{shown}"

    def _search_all_logs(self, text: str, regex: bool) -> str:
        logs: list[tuple[str, Callable[[], list[str]]]] = [
            (path, partial(self._file_lines, path)) for path in self._log_paths()
        ]
        logs += [(name, partial(self._journal.lines, name)) for name in self._journal_names()]
        notes, found = [], []
        for watcher in self._containers:
            try:
                running = [c for c in watcher.containers() if c.path]
            except ContainerError as error:  # the files can still be searched
                notes.append(f"[{error}]")
                continue
            logs += [(c.name, partial(self._container_lines, watcher, c)) for c in running]
        deadline = time.monotonic() + SEARCH_SECONDS
        for done, (name, read) in enumerate(logs, 1):
            try:
                lines = read()
            except (OSError, ContainerError, JournalError) as error:
                notes.append(f"[could not read {name}: {type(error).__name__}]")
                continue
            if matches := _matching(lines, text, regex):
                newest = [lines[index].strip()[:250] for index in matches[-MAX_LOG_MATCHES:]]
                found.append((name, len(matches), newest))
            if done < len(logs) and time.monotonic() > deadline:
                notes.append(f"[out of time: only {done} of {len(logs)} logs searched]")
                break
        each = max(1, MAX_LOG_MATCHES // max(1, len(found)))
        rows = [f"{sum(total for _, total, _ in found)} matching lines in {len(found)} logs"]
        for name, total, newest in found:
            rows += [f"== {name}: {total} matching, newest last", *newest[-each:]]
        rows = [*notes[:20], *rows]
        return _fit(rows, len(rows), "rows", "a longer text, or search_log on one log")

    # Source

    def _source_path(self, relative: str) -> Path:
        try:
            path = (self._source / relative).resolve()
        except ValueError:  # a null byte
            raise ToolError("not a valid path") from None
        if not path.is_relative_to(self._source):
            raise ToolError("path is outside the source directory")
        if any(SENSITIVE.search(part) for part in path.relative_to(self._source).parts):
            raise ToolError("this path may hold secrets and is not readable")
        return path

    def _source_file(self, relative: str) -> Path:
        path = self._source_path(relative)
        if not path.is_file():
            raise ToolError("no such file; use list_source")
        if path.stat().st_size > MAX_SOURCE_FILE:
            raise ToolError("file is too large")
        return path

    def _source_files(self, directory: str, glob: str) -> list[str]:
        start = self._source_path(directory)
        if not start.is_dir():
            raise ToolError("no such directory; use list_source")
        wanted = _glob(glob.removeprefix("./"))
        files = []
        for folder, dirs, names in os.walk(start):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not SENSITIVE.search(d))
            relative = Path(folder).relative_to(self._source)
            for name in sorted(names):
                path = str(relative / name)
                if SENSITIVE.search(name):
                    continue
                if not glob or wanted.fullmatch(path if "/" in glob else name):
                    files.append(path)
        return files

    def _read_text(self, relative: str) -> list[str]:
        data = self._source_file(relative).read_bytes()
        if b"\0" in data:
            raise ToolError("binary file")
        return data.decode("utf-8", "replace").splitlines()

    def _list_source(self, directory: str, glob: str) -> str:
        files = self._source_files(directory, glob)
        return _fit(files, len(files), "files") or "no files"

    def _read_source(self, path: str, start_line: int, lines: int) -> str:
        content = self._read_text(path)[start_line - 1 : start_line - 1 + lines]
        return "\n".join(f"{n}: {line}" for n, line in enumerate(content, start_line))

    def _batches(self, files: list[str]) -> Iterator[tuple[int, list[str], list[str]]]:
        """Lines of many files at once: (files read so far, where each line is, the lines)."""
        places, lines, size = [], [], 0
        for done, file in enumerate(files, 1):
            try:
                content = self._read_text(file)
            except (ToolError, OSError):
                content = []
            places += [f"{file}:{number}" for number in range(1, len(content) + 1)]
            lines += content
            size += sum(map(len, content))
            if size > MAX_SCAN or done == len(files):
                yield done, places, lines
                places, lines, size = [], [], 0

    def _search_source(self, text: str, regex: bool, directory: str, glob: str) -> str:
        files = self._source_files(directory, glob)
        shown, total, note = [], 0, ""
        deadline = time.monotonic() + SEARCH_SECONDS
        for done, places, lines in self._batches(files):
            matches = _matching(lines, text, regex)
            total += len(matches)
            for index in matches[: MAX_MATCHES - len(shown)]:
                shown.append(f"{places[index]}: {lines[index].strip()[:300]}")
            if done < len(files) and time.monotonic() > deadline:
                note = f"[out of time: only {done} of {len(files)} files searched; "
                note += "narrow it with directory or glob]\n"
                break
        return note + (_fit(shown, total, "matches") or "no matches")

    def _git(self, *args: str) -> str:
        # A repository's own config can name programs to run, so switch those hooks off.
        command = [
            "git", "-C", str(self._source), "--no-pager",
            "-c", "safe.directory=*", "-c", "core.fsmonitor=false", "-c", "log.showSignature=false",
            *args,
        ]  # fmt: skip
        env = {"PATH": os.defpath, "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1"}
        result = subprocess.run(command, capture_output=True, timeout=15, env=env, check=False)
        if result.returncode:
            raise ToolError("git could not read that")
        return result.stdout.decode("utf-8", "replace")

    def _commits(self) -> str:
        return self._git("log", "-15", "--date=iso", "--format=%h %ad %s")

    def _file_history(self, path: str) -> str:
        file = self._source_path(path)  # may be gone by now, which its history explains
        if file.is_dir():
            raise ToolError("that is a directory; choose one file")
        name = f":(literal){file.relative_to(self._source)}"
        history = self._git("log", "-n", "10", "--date=iso", "--format=%h %ad %s", "--", name)
        return history or "no commits have changed this file; check the path with list_source"

    def _show_commit(self, commit: str) -> str:
        return self._git(
            "show", "--no-ext-diff", "--no-textconv", "--stat", "--patch",
            "--format=%h %ad%n%B", commit, "--", ".", *_GIT_EXCLUDES,
        )  # fmt: skip

    # Server

    def _system_status(self) -> str:
        rows = [f"load average: {os.getloadavg()} on {os.cpu_count()} CPUs"]
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith(("MemTotal", "MemAvailable", "SwapTotal", "SwapFree")):
                rows.append(line)
        folders = {"/", *(str(Path(p).parent) for p in self._log_paths())}
        for folder in sorted(folders):
            usage = shutil.disk_usage(folder)
            rows.append(
                f"disk {folder}: {usage.used / usage.total:.0%} used, {usage.free} bytes free"
            )
        return "\n".join(rows)

    def _network_status(self, port: int) -> str:
        """Read from the kernel's tables. Nothing is connected to, so no service notices."""
        listening, states, tables = set(), Counter(), 0
        for name in ("tcp", "tcp6"):
            try:
                file = open(PROC_NET / name, encoding="ascii", errors="replace")
            except FileNotFoundError:  # IPv6 can be switched off
                continue
            tables += 1
            with file:
                next(file, None)  # the column names
                for line in file:
                    _, local, remote, state, queues, _, _, user, *_ = line.split()
                    address, local_port = _socket_address(local)
                    if port and port not in (local_port, _socket_address(remote)[1]):
                        continue
                    if state == _LISTEN:
                        waiting = int(queues.split(":")[1], 16)
                        listening.add((local_port, address, int(user), waiting))
                    else:
                        states[_TCP_STATES.get(state, "OTHER")] += 1
        if not tables:
            raise ToolError("this server does not show its network state")
        rows = [
            f"{address}:{number}  user id {user}"
            + (f"  {waiting} connections waiting to be accepted" if waiting else "")
            for number, address, user, waiting in sorted(listening)
        ]
        if not rows:
            rows = [f"nothing on this server listens on TCP port {port}" if port else "none"]
        counts = ", ".join(f"{count} {state}" for state, count in states.most_common())
        where = f" to or from port {port}" if port else ""
        rows = [f"other connections{where}: {counts or 'none'}", "listening:", *rows]
        return _fit(rows, len(rows), "rows", "port")

    def _container_status(self) -> str:
        rows = [f"{c.name}  {c.status}" for _, c in self._find_containers()]
        for watcher in self._containers:
            if isinstance(watcher.api, KubernetesApi):
                rows += ["", "Recent cluster events:", *watcher.api.events()]
        return "\n".join(rows)

    def _service_status(self, name: str) -> str:
        if name not in self._services:
            raise ToolError("not an allowed service")
        properties = (
            "ActiveState,SubState,Result,ExecMainStatus,NRestarts,"
            "ActiveEnterTimestamp,InactiveEnterTimestamp,MemoryCurrent"
        )
        result = subprocess.run(
            ["systemctl", "show", f"--property={properties}", "--", name],
            capture_output=True,
            timeout=10,
            check=False,
        )
        if result.returncode:
            raise ToolError("systemctl could not read that service")
        return result.stdout.decode("utf-8", "replace")
