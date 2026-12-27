"""The web server behind `inci ui`: a few fixed GET addresses, and nothing that writes."""

import ipaddress
import json
import logging
import re
import socket
import sqlite3
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from urllib.parse import parse_qs, urlsplit

from ..config import Settings
from .data import BadRequest, Dashboard

log = logging.getLogger(__name__)

POLL_SECONDS = 1.0  # how often the database is checked for changes
PING_SECONDS = 15.0  # a quiet connection is used this often, to notice that the page was closed

_STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/logo.svg": ("logo.svg", "image/svg+xml"),
}
_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def is_loopback(host: str) -> bool:
    """Whether only this computer can reach the address."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class UIServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, settings: Settings, host: str = "127.0.0.1", port: int = 8765):
        self.host = host
        self.data = Dashboard(settings)
        if ":" in host:
            self.address_family = socket.AF_INET6
        super().__init__((host, port), _Handler)

    @property
    def url(self) -> str:
        return f"http://{_bracketed(self.host)}:{self.server_address[1]}"

    @property
    def tunnel_target(self) -> str:
        """Where an SSH tunnel has to end on this computer."""
        everywhere = self.host in ("localhost", "0.0.0.0", "::", "")  # noqa: S104
        host = "127.0.0.1" if everywhere else _bracketed(self.host)
        return f"{host}:{self.server_address[1]}"

    def handle_error(self, request, client_address) -> None:
        if not isinstance(sys.exception(), (ConnectionError, TimeoutError)):
            log.exception("a request to the web page failed")


def _bracketed(host: str) -> str:
    return f"[{host}]" if ":" in host else host


class _Handler(BaseHTTPRequestHandler):
    server: UIServer
    server_version, sys_version = "inci", ""
    timeout = 30

    def do_GET(self) -> None:
        try:
            self._answer()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass  # the page was closed

    def _answer(self) -> None:
        if not self._host_is_ours():
            return self._json({"error": "open this page as 127.0.0.1 or localhost"}, 403)
        path, _, query = self.path.partition("?")
        if path in _STATIC:
            name, kind = _STATIC[path]
            return self._send((files(__package__) / "static" / name).read_bytes(), kind)
        if path == "/api/events":
            return self._events()
        try:
            found = self._read(path, {k: v[-1] for k, v in parse_qs(query).items()})
        except BadRequest as error:
            return self._json({"error": str(error)}, 400)
        except sqlite3.Error as error:
            log.warning("cannot read the database: %s", error)
            hint = "Cannot read the database. After an update, start inci run once."
            return self._json({"error": hint}, 503)
        except Exception:
            log.exception("a request to the web page failed")
            return self._json({"error": "internal error, see the terminal"}, 500)
        if found is None:
            return self._json({"error": "not found"}, 404)
        self._json(found)

    def _read(self, path: str, query: dict[str, str]) -> dict | None:
        if path == "/api/summary":
            return self.server.data.summary()
        if path == "/api/incidents":
            return self.server.data.incidents(query)
        if match := re.fullmatch(r"/api/incidents/([0-9]{1,18})", path):
            return self.server.data.incident(int(match[1]))
        return None

    def _host_is_ours(self) -> bool:
        """Stop other websites that point their own name at 127.0.0.1 to read this page."""
        if not is_loopback(self.server.host):
            return True
        try:
            return is_loopback(urlsplit(f"//{self.headers.get('Host', '')}").hostname or "")
        except ValueError:
            return False

    def _events(self) -> None:
        """Tell the page about each change, starting with one so that it loads."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        shown, sent = object(), 0.0
        while True:
            version = self.server.data.version()
            if version != shown:
                message = b"event: change\ndata: {}\n\n"
            elif time.monotonic() - sent >= PING_SECONDS:
                message = b": still here\n\n"
            else:
                message = b""
            if message:
                self.wfile.write(message)
                shown, sent = version, time.monotonic()
            time.sleep(POLL_SECONDS)

    def _json(self, content: dict, status: int = 200) -> None:
        self._send(json.dumps(content).encode(), "application/json", status)

    def _send(self, body: bytes, kind: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def end_headers(self) -> None:
        for name, value in _HEADERS.items():  # also on errors that the base class sends
            self.send_header(name, value)
        super().end_headers()

    def log_message(self, format: str, *args) -> None:
        log.debug(format, *args)
