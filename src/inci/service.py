"""The long-running loop: watch, investigate, notify."""

import logging
import signal
import threading
import time
from collections.abc import Callable

import httpx2

from .agent import SYSTEM, Diagnosis, Ignored, investigate, tool_specs
from .config import Settings
from .containers import container_watchers
from .detector import ErrorEvent, LineReader
from .feedback import Reactions
from .llm import LLMError, Session, start_session
from .notify import Notifier, NotifyError
from .redact import Redactor
from .rules import Rules, with_rules
from .scan import REPORT, SCAN_SYSTEM, LineBuffer, scan
from .store import Incident, Store
from .tools import Toolbox
from .watcher import Watcher

log = logging.getLogger(__name__)

MAX_ATTEMPTS = 3
HEARTBEAT_SECONDS = 60


class Service:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        notifier: Notifier | None = None,
        session_factory: Callable[..., Session] = start_session,
    ):
        self.settings = settings
        self.store = store
        self.redact = Redactor(settings.secrets)
        self.rules = Rules(settings.rules_dir, self.redact)
        self._buffer = LineBuffer() if settings.reading != "rules" else None
        self._next_scan = time.monotonic() + settings.scan_minutes * 60
        self.watcher = Watcher(settings.log_patterns, store, self._new_reader)
        self.containers = container_watchers(settings, store, self._new_reader)
        self.toolbox = Toolbox(settings, self.watcher.paths, self.redact, self.containers)
        self.notifier = notifier or Notifier(settings, self.redact)
        self.reactions = Reactions(settings, store)
        self._session_factory = session_factory
        self._stop = threading.Event()
        self._last_heartbeat = float("-inf")

    def run(self) -> None:
        for name in (signal.SIGINT, signal.SIGTERM):
            signal.signal(name, lambda *_: self._stop.set())
        log.info("watching %d log files with %s", len(self.watcher.paths()), self.settings.model)
        while not self._stop.is_set():
            self.tick()
            self._heartbeat()
            self._stop.wait(self.settings.poll_seconds)
        log.info("stopped")

    def tick(self) -> None:
        watchers = [self.watcher, *self.containers]
        for watcher in watchers:
            self._record(watcher.poll())
        if self._buffer:
            self.store.add_unread(self._buffer.drain())
        for watcher in watchers:
            watcher.commit()
        if self._buffer and time.monotonic() >= self._next_scan:
            self._next_scan = time.monotonic() + self.settings.scan_minutes * 60
            self._scan()
        if incident := self.store.next_in_state("new"):
            self._investigate(incident)
        while incident := self.store.next_in_state("ready"):
            try:
                sent = self.notifier.send(incident)
            except NotifyError as error:
                log.warning("incident %d not sent: %s", incident.id, error)
                self.store.retry_later(incident)
            else:
                self.store.set_sent(incident.id)
                if sent and (incident.result or {}).get("report"):
                    self.store.save_alert(incident.id, *sent)
        self.reactions.poll()

    def _new_reader(self, source: str, identity: str = "") -> LineReader:
        on_line = self._buffer.add if self._buffer else None
        return LineReader(source, identity, self.settings.reading != "agent", on_line)

    def _record(self, events: list[ErrorEvent]) -> None:
        for event in events:
            incident_id, is_new = self.store.record(event, self.settings.quiet_minutes * 60)
            if is_new:
                log.info("incident %d opened in %s", incident_id, event.source)

    def _scan(self) -> None:
        """Let the model read the new lines. On failure they wait for the next scan."""
        lines = self.store.unread()
        if not lines:
            return
        if not self.store.try_use_scan(self.settings.max_scans_per_day):
            log.warning("daily scan limit reached; %d kinds of line are waiting", len(lines))
            return
        try:
            system = with_rules(SCAN_SYSTEM, self.rules.text())
            session = self._session_factory(
                self.settings, system, [REPORT], self.settings.scan_model
            )
            reported = self.store.active_signatures(self.settings.quiet_minutes * 60)
            events = scan(session, self.redact, lines, reported)
        except LLMError as error:
            log.warning("scan failed: %s", error)
            return
        log.info("read %d kinds of line, found %d problems", len(lines), len(events))
        self._record(events)
        self.store.clear_unread()

    def diagnose(self, incident: Incident) -> Diagnosis | Ignored:
        rules = self.rules.text()
        system, tools = with_rules(SYSTEM, rules), tool_specs(self.toolbox, rules)
        session = self._session_factory(self.settings, system, tools)
        previous = self.store.previous(incident)
        return investigate(
            session, self.toolbox, self.redact, incident, previous, self.settings.max_steps, rules
        )

    def _investigate(self, incident: Incident) -> None:
        if not self.store.try_use_investigation(self.settings.max_investigations_per_day):
            self.store.set_ready(incident.id, {"reason": "daily investigation limit reached"})
            return
        try:
            diagnosis = self.diagnose(incident)
        except LLMError as error:
            reason = str(error)
        except Exception as error:  # one bad incident must not stop the watcher
            log.exception("incident %d failed", incident.id)
            reason = f"internal error: {type(error).__name__}"
        else:
            if isinstance(diagnosis, Ignored):
                log.info("incident %d ignored: %s", incident.id, diagnosis.rule)
                self.store.set_ignored(incident.id, diagnosis.rule)
                return
            self.store.set_ready(incident.id, result_of(diagnosis, self.settings.model))
            return
        attempts = self.store.retry_later(incident)
        log.warning("incident %d attempt %d failed: %s", incident.id, attempts, reason)
        if attempts >= MAX_ATTEMPTS:
            self.store.set_ready(incident.id, {"reason": self.redact(reason)})

    def _heartbeat(self) -> None:
        url = self.settings.heartbeat_url.get_secret_value()
        if not url or time.monotonic() - self._last_heartbeat < HEARTBEAT_SECONDS:
            return
        self._last_heartbeat = time.monotonic()
        try:
            httpx2.get(url, timeout=5)
        except httpx2.HTTPError as error:
            log.warning("heartbeat failed: %s", type(error).__name__)


def result_of(diagnosis: Diagnosis, model: str) -> dict:
    return {
        "report": diagnosis.report.model_dump(),
        "model": model,
        "steps": diagnosis.steps,
        "input_tokens": diagnosis.input_tokens,
        "output_tokens": diagnosis.output_tokens,
    }
