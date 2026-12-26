"""The only things the agent can do. Every tool reads; none can write or run a shell.

Paths are checked against the configured logs and source directory after resolving
symlinks. This is a second layer: the OS user Inci runs as must also be read-only.
"""

import os
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

from .config import Settings
from .containers import Container, ContainerError, ContainerWatcher, KubernetesApi
from .redact import Redactor

MAX_OUTPUT = 12_000
MAX_SCAN = 5_000_000
MAX_SOURCE_FILE = 1_000_000
_SENSITIVE = re.compile(
    r"^\.|secret|credential|password|\.(pem|key|p12|pfx|jks|db|sqlite3?|env)$|^id_(rsa|ed25519|ecdsa)",
    re.I,
)
_SKIP_DIRS = {"node_modules", "__pycache__", "venv", "dist", "build", "target"}
_GIT_EXCLUDES = [
    f":(exclude,icase,glob)**/{p}"
    for p in (".*", "*secret*", "*credential*", "*password*", "*.pem", "*.key", "*.env")
]


class ToolError(Exception):
    """A message the model can act on."""


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    args: type[BaseModel]
    run: Callable[..., str]

    @property
    def schema(self) -> dict:
        return clean_schema(self.args)


def clean_schema(model: type[BaseModel]) -> dict:
    """JSON Schema limited to the keywords both providers accept."""
    root = model.model_json_schema()
    definitions = root.pop("$defs", {})

    def clean(node):
        if isinstance(node, list):
            return [clean(item) for item in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            return clean(definitions[node["$ref"].rsplit("/", 1)[-1]])
        out = {}
        for key, value in node.items():
            if key == "properties":
                out[key] = {name: clean(child) for name, child in value.items()}
            elif key in ("type", "description", "enum", "items", "required"):
                out[key] = clean(value)
        return out

    return {"properties": {}, **clean(root)}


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
    text: str = Field(min_length=2, description="Plain text to find, ignoring case")


class SearchSource(BaseModel):
    text: str = Field(min_length=2, description="Plain text to find, ignoring case")


class ReadSource(BaseModel):
    path: str = Field(description="Path relative to the source directory")
    start_line: int = Field(1, ge=1, description="First line to return")
    lines: int = Field(120, ge=1, le=250, description="How many lines to return, 1 to 250")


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
    ):
        self._log_paths = log_paths
        self._containers = containers
        self._redact = redact
        self._source = settings.source_dir.resolve() if settings.source_dir else None
        self._services = settings.service_names
        tools = [
            Tool(
                "list_logs",
                "List the logs you may read: files and containers.",
                NoArgs,
                self._list_logs,
            ),
            Tool("read_log", "Read part of a log.", ReadLog, self._read_log),
            Tool(
                "search_log",
                "Find the most recent log lines containing some text.",
                SearchLog,
                self._search_log,
            ),
            Tool(
                "system_status",
                "Current CPU load, memory and disk usage of the server.",
                NoArgs,
                self._system_status,
            ),
        ]
        if self._source:
            tools += [
                Tool("list_source", "List the app's source files.", NoArgs, self._list_source),
                Tool("read_source", "Read part of a source file.", ReadSource, self._read_source),
                Tool(
                    "search_source", "Find text in the source.", SearchSource, self._search_source
                ),
            ]
            if (self._source / ".git").exists():
                tools += [
                    Tool("recent_commits", "List the last 15 commits.", NoArgs, self._commits),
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
        except (ToolError, ContainerError, TypeError) as error:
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
                    return watcher.lines(container)
        with open(self._log(path), "rb") as file:
            size = file.seek(0, os.SEEK_END)
            file.seek(max(0, size - MAX_SCAN))
            lines = file.read(MAX_SCAN).decode("utf-8", "replace").splitlines()
        return lines[1:] if size > MAX_SCAN else lines

    def _list_logs(self) -> str:
        rows = []
        for path in self._log_paths():
            stat = os.stat(path)
            modified = datetime.fromtimestamp(stat.st_mtime).isoformat(" ", "seconds")
            rows.append(f"{path}  {stat.st_size} bytes  modified {modified}")
        rows += [f"{c.name}  {c.status}" for _, c in self._find_containers()]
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

    def _search_log(self, path: str, text: str) -> str:
        matches = [line for line in self._log_lines(path) if text.lower() in line.lower()]
        shown = "\n".join(line[:500] for line in matches[-40:])
        return f"{len(matches)} matching lines, newest last:\n{shown}"

    # Source

    def _source_file(self, relative: str) -> Path:
        path = (self._source / relative).resolve()
        if not path.is_relative_to(self._source):
            raise ToolError("path is outside the source directory")
        if any(_SENSITIVE.search(part) for part in path.relative_to(self._source).parts):
            raise ToolError("this file may hold secrets and is not readable")
        if not path.is_file():
            raise ToolError("no such file; use list_source")
        if path.stat().st_size > MAX_SOURCE_FILE:
            raise ToolError("file is too large")
        return path

    def _source_files(self) -> list[str]:
        files = []
        for folder, dirs, names in os.walk(self._source):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not _SENSITIVE.search(d))
            relative = Path(folder).relative_to(self._source)
            files += [str(relative / n) for n in sorted(names) if not _SENSITIVE.search(n)]
            if len(files) > 2000:
                break
        return files

    def _read_text(self, relative: str) -> list[str]:
        data = self._source_file(relative).read_bytes()
        if b"\0" in data:
            raise ToolError("binary file")
        return data.decode("utf-8", "replace").splitlines()

    def _list_source(self) -> str:
        return "\n".join(self._source_files())

    def _read_source(self, path: str, start_line: int, lines: int) -> str:
        content = self._read_text(path)[start_line - 1 : start_line - 1 + lines]
        return "\n".join(f"{n}: {line}" for n, line in enumerate(content, start_line))

    def _search_source(self, text: str) -> str:
        matches = []
        for file in self._source_files():
            try:
                content = self._read_text(file)
            except (ToolError, OSError):
                continue
            for number, line in enumerate(content, 1):
                if text.lower() in line.lower():
                    matches.append(f"{file}:{number}: {line.strip()[:300]}")
                    if len(matches) == 60:
                        return "\n".join([*matches, "[more matches not shown]"])
        return "\n".join(matches) or "no matches"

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
