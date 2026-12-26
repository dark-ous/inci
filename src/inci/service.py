"""The long-running loop: watch, investigate, notify."""

import logging
import signal
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from typing import TypeVar

import httpx2

from .agent import SUBMIT, SYSTEM, Diagnosis, Ignored, investigate, tool_specs
from .config import Settings
from .containers import container_watchers
from .detector import ErrorEvent, LineReader
from .feedback import Reactions
from .fixer import (
    DECLINE,
    FIX_SYSTEM,
    PROPOSE,
    Change,
    Declined,
    propose,
    pull_text,
    worth_drafting,
)
from .github import GitHub, GitHubError
from .llm import LLMError, Session, start_session
from .notify import Notifier, NotifyError
from .redact import Redactor
from .rules import Rules, with_rules
from .scan import REPORT, SCAN_SYSTEM, LineBuffer, scan
from .store import Incident, Store
from .tools import Toolbox
from .watcher import Watcher

log = logging.getLogger(__name__)
T = TypeVar("T")

MAX_ATTEMPTS = 3
HEARTBEAT_SECONDS = 60
REST_SECONDS = 600  # how long a model that failed is left alone, if there is a backup


class _Stopped(BaseException):
    """Ends a slow model request at shutdown. Not an Exception, so nothing swallows it."""


class Service:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        notifier: Notifier | None = None,
        session_factory: Callable[..., Session] = start_session,
        connect: Callable[[Settings], GitHub] = GitHub,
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
        self._connect = connect
        self._stop = threading.Event()
        self._asking = False
        self._resting: dict[str, float] = {}
        self._last_heartbeat = float("-inf")

    def run(self) -> None:
        for name in (signal.SIGINT, signal.SIGTERM):
            signal.signal(name, self._on_signal)
        log.info("watching %d log files with %s", len(self.watcher.paths()), self.settings.model)
        while not self._stop.is_set():
            try:
                self.tick()
            except _Stopped:
                break  # the unfinished incident is picked up at the next start
            self._heartbeat()
            self._stop.wait(self.settings.poll_seconds)
        log.info("stopped")

    def _on_signal(self, *_) -> None:
        self._stop.set()
        if self._asking:
            raise _Stopped

    def _ask(self, main_model: str, use: Callable[[str], T]) -> T:
        """Run `use` with the main model, or with the backup if that fails or did recently."""
        models = list(dict.fromkeys(m for m in (main_model, self.settings.backup_model) if m))
        now = time.monotonic()
        ready = [m for m in models if self._resting.get(m, now) <= now] or models
        self._asking = True
        try:
            for model in ready:
                try:
                    return use(model)
                except LLMError as error:
                    self._resting[model] = time.monotonic() + REST_SECONDS
                    if model == ready[-1]:
                        raise
                    log.warning("%s failed (%s); trying the backup model", model, error)
        finally:
            self._asking = False
        raise AssertionError("no model")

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
                if self.settings.auto_pr and self.settings.can_draft and worth_drafting(incident):
                    self.store.queue_draft(incident.id)
                if sent and (incident.result or {}).get("report"):
                    self.store.save_alert(incident.id, *sent)
        self.reactions.poll()
        if incident := self.store.next_draft():
            self._draft(incident)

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
        system = with_rules(SCAN_SYSTEM, self.rules.text())
        reported = self.store.active_signatures(self.settings.quiet_minutes * 60)

        def use(model: str) -> list[ErrorEvent]:
            session = self._session_factory(self.settings, system, [REPORT], model)
            return scan(session, self.redact, lines, reported)

        try:
            events = self._ask(self.settings.scan_model, use)
        except LLMError as error:
            log.warning("scan failed: %s", error)
            return
        log.info("read %d kinds of line, found %d problems", len(lines), len(events))
        self._record(events)
        self.store.clear_unread()

    def diagnose(self, incident: Incident) -> Diagnosis | Ignored:
        rules = self.rules.text()
        system, tools = with_rules(SYSTEM, rules), tool_specs(self.toolbox, rules)
        previous = self.store.previous(incident)
        steps = self.settings.max_steps

        def use(model: str) -> Diagnosis | Ignored:
            session = self._session_factory(self.settings, system, tools, model)
            found = investigate(
                session, self.toolbox, self.redact, incident, previous, steps, rules
            )
            return replace(found, model=model) if isinstance(found, Diagnosis) else found

        return self._ask(self.settings.model, use)

    def propose_fix(self, incident: Incident, github: GitHub) -> Change:
        rules = self.rules.text()
        tools = [t for t in tool_specs(self.toolbox) if t.name != SUBMIT.name]
        tools += [PROPOSE, DECLINE]
        system, folder = with_rules(FIX_SYSTEM, rules), self.settings.github_folder

        def use(model: str) -> Change:
            session = self._session_factory(self.settings, system, tools, model)
            steps = self.settings.max_steps
            return propose(session, self.toolbox, self.redact, incident, github, folder, steps)

        return self._ask(self.settings.model, use)

    def _draft(self, incident: Incident) -> None:
        """Open a draft pull request without being asked. Tried once for each incident."""
        if not worth_drafting(incident):
            outcome = "the diagnosis was marked wrong"
        elif self.store.has_pull(incident.fingerprint):
            outcome = "this error already has a pull request"
        elif not self.store.try_use_pull(self.settings.max_prs_per_day):
            outcome = "daily pull request limit reached"
        else:
            outcome = self._open_draft(incident)
        self.store.finish_draft(incident.id, self.redact(outcome))
        log.info("incident %d pull request: %s", incident.id, self.redact(outcome))

    def _open_draft(self, incident: Incident) -> str:
        try:
            github = self._connect(self.settings)
            change = self.propose_fix(incident, github)
            text = pull_text(change, incident, self.redact, unseen=True, public=not github.private)
            url = github.open_draft(incident.id, change.after, *text)
        except Declined as reason:
            return f"no code change needed: {reason}"
        except (GitHubError, LLMError) as error:
            return f"failed: {error}"
        except Exception as error:  # one bad draft must not stop the watcher
            log.exception("drafting for incident %d failed", incident.id)
            return f"failed: {type(error).__name__}"
        self.store.save_pull(incident.id, url)
        try:
            self.notifier.send_pull(incident.id, url)
        except NotifyError as error:
            log.warning("pull request for incident %d not announced: %s", incident.id, error)
        return "opened"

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
            self.store.set_ready(incident.id, result_of(diagnosis))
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


def result_of(diagnosis: Diagnosis) -> dict:
    return {
        "report": diagnosis.report.model_dump(),
        "model": diagnosis.model,
        "steps": diagnosis.steps,
        "input_tokens": diagnosis.input_tokens,
        "output_tokens": diagnosis.output_tokens,
    }
