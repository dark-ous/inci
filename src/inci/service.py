"""The long-running loop: watch, investigate, notify."""

import logging
import signal
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from typing import TypeVar

import httpx2

from .agent import (
    REPORT,
    SCAN_SYSTEM,
    SUBMIT,
    SYSTEM,
    Diagnosis,
    Ignored,
    LineBuffer,
    Rules,
    Toolbox,
    tool_specs,
    with_rules,
)
from .agent.investigate import investigate
from .agent.scan import scan
from .config import Settings
from .llm import LLMError, Session, ToolResult, Turn, estimate_cost, start_session
from .notify import Notifier, NotifyError, Reactions, Sent, digest
from .pr import (
    DECLINE,
    FIX_SYSTEM,
    PROPOSE,
    Change,
    Declined,
    GitHub,
    GitHubError,
    propose,
    pull_text,
    worth_drafting,
)
from .redact import Redactor
from .sources import (
    ErrorEvent,
    JournalWatcher,
    LineReader,
    ServiceWatcher,
    Watcher,
    container_watchers,
)
from .store import Incident, Store

log = logging.getLogger(__name__)
T = TypeVar("T")

MAX_ATTEMPTS = 3
MAX_UPDATES = 5  # changes to sent alerts in one round, so that new ones never wait long
MAX_DELIVERIES = 50  # attempts to reach a channel; with the growing pauses that is about a day
DIGEST_RETRY_SECONDS = 600
HEARTBEAT_SECONDS = 60
STOP_SECONDS = 5  # how long a stop waits for an answer from a model
COST_LIMIT = "daily cost limit reached"
REST_SECONDS = 600  # how long a model that failed is left alone, if there is a backup


class _Stopped(BaseException):
    """Ends the model's work at shutdown. Not an Exception, so nothing swallows it."""


class _Stoppable:
    """A model session that ends between two turns once Inci is stopping, and counts each one."""

    def __init__(
        self, session: Session, stop: threading.Event, count: Callable[[Turn], float | None]
    ):
        self.cost: float | None = 0.0  # None once it includes a request without a known price
        self._session = session
        self._stop = stop
        self._count = count

    def _check(self) -> None:
        if self._stop.is_set():
            raise _Stopped

    def send(self, text: str = "", results: list[ToolResult] | None = None) -> Turn:
        self._check()
        turn = self._session.send(text, results)
        cost = self._count(turn)  # paid for, even if nothing comes of it
        self.cost = None if self.cost is None or cost is None else self.cost + cost
        self._check()
        return turn


class Service:
    """Two threads share the work, so that a slow model never holds up the logs.

    The main one reads logs, sends alerts and proves that Inci is alive. The other does everything
    that waits for a model. They only meet in the store.
    """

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
        units, services = settings.journal_unit_names, settings.service_names
        self.journal = JournalWatcher(units, store, self._new_reader) if units else None
        self.services = ServiceWatcher(services, store) if services else None
        self.toolbox = Toolbox(
            settings, self.watcher.paths, self.redact, self.containers, self.journal
        )
        self.notifier = notifier or Notifier(settings, self.redact, store=store)
        self.reactions = Reactions(settings, store)
        self._session_factory = session_factory
        self._connect = connect
        self._stop = threading.Event()
        self._asking = False
        self._crash: BaseException | None = None
        self._resting: dict[str, float] = {}
        self._last_heartbeat = float("-inf")
        self._next_digest = float("-inf")

    def run(self) -> None:
        for name in (signal.SIGINT, signal.SIGTERM):
            signal.signal(name, self._on_signal)
        log.info(
            "watching %d log files, %d journals and %d services with %s",
            len(self.watcher.paths()),
            len(self.settings.journal_unit_names),
            len(self.settings.service_names),
            self.settings.model,
        )
        # A daemon, so that a request which hangs cannot keep the process alive.
        worker = threading.Thread(target=self._work, name="inci-model", daemon=True)
        worker.start()
        try:
            while not self._stop.is_set():
                self._watch()
                self._deliver()
                self._heartbeat()
                self._stop.wait(self.settings.poll_seconds)
        finally:
            self._stop.set()
            self._join(worker)
        if self._crash:  # end with an error, so that systemd starts Inci again
            raise self._crash
        log.info("stopped")

    def tick(self) -> None:
        """One round of all the work, in order and on this thread."""
        self._watch()
        self._diagnose_next()
        self._deliver()
        self._draft_next()
        self._deliver()

    def _work(self) -> None:
        """The second thread."""
        try:
            while not self._stop.is_set():
                self._diagnose_next()
                self._draft_next()
                self._stop.wait(self.settings.poll_seconds)
        except _Stopped:
            pass  # whatever was unfinished is picked up at the next start
        except BaseException as error:
            self._crash = error
            self._stop.set()

    def _join(self, worker: threading.Thread) -> None:
        """Wait for the worker, but not for long if all it does is wait for a model.

        Anything else, such as opening a pull request, must not be left half done.
        """
        deadline = time.monotonic() + STOP_SECONDS
        while worker.is_alive():
            worker.join(0.05)
            if self._asking and time.monotonic() >= deadline:
                log.info("left an unfinished model request; it starts over next time")
                return

    def _on_signal(self, *_) -> None:
        self._stop.set()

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
            if self._stop.is_set():  # _join may have left already, so nothing may follow
                raise _Stopped
        raise AssertionError("no model")

    def _session(self, kind: str, system: str, tools: list, model: str) -> _Stoppable:
        session = self._session_factory(self.settings, system, tools, model)
        return _Stoppable(session, self._stop, partial(self._count, kind, model))

    def _count(self, kind: str, asked: str, turn: Turn) -> float | None:
        """Record what a request used. Returns its cost, or None if the price is not known."""
        tokens = (
            turn.input_tokens,
            turn.output_tokens,
            turn.cache_creation_tokens,
            turn.cache_read_tokens,
        )
        if not any(tokens):
            return 0.0
        model = turn.model or asked
        cost = estimate_cost(model, *tokens)
        self.store.add_usage(kind, model, cost, *tokens)
        return cost

    def _over_budget(self) -> bool:
        """Checked before each piece of work, so one that has started may end above the limit."""
        limit = self.settings.max_cost_per_day
        return limit > 0 and self.store.usage_today().cost >= limit

    def _watch(self) -> None:
        systemd = [watcher for watcher in (self.journal, self.services) if watcher]
        watchers = [self.watcher, *self.containers, *systemd]
        for watcher in watchers:
            self._record(watcher.poll())
        if self._buffer:
            self.store.add_unread(self._buffer.drain())
        for watcher in watchers:
            watcher.commit()

    def _diagnose_next(self) -> None:
        if self._buffer and time.monotonic() >= self._next_scan:
            self._next_scan = time.monotonic() + self.settings.scan_minutes * 60
            self._scan()
        if incident := self.store.next_in_state("new"):
            self._investigate(incident)

    def _draft_next(self) -> None:
        if incident := self.store.next_draft():
            self._draft(incident)

    def _deliver(self) -> None:
        # If no channel works, one attempt in each round is enough to find out.
        if self._send_alerts():
            self._announce_pulls()
            self._update_alerts()
            self._catch_up()
            self._send_digest()
        self.reactions.poll()

    def _send_alerts(self) -> bool:
        """Send what is ready. Returns False if no channel took it."""
        while incident := self.store.next_in_state("ready"):
            try:
                sent = self.notifier.send(incident)
            except NotifyError as error:
                if self._give_up(error, self.store.retry_later(incident)):
                    log.error("incident %d not sent, giving up: %s", incident.id, error)
                    self.store.set_unsent(incident.id)
                    continue
                log.warning("incident %d not sent: %s", incident.id, error)
                return False
            self.store.set_sent(incident.id)
            if self.settings.auto_pr and self.settings.can_draft and worth_drafting(incident):
                self.store.queue_draft(incident.id)
            self._remember(incident, sent)
        return True

    def _remember(self, incident: Incident, sent: Sent | None) -> None:
        """Keep the place of an alert that can be updated and judged later."""
        if sent:
            self.store.save_alert(incident.id, *sent)
            self.store.set_shown(incident)

    def _catch_up(self) -> None:
        """Try the channels again that missed something which others already have."""
        for _ in range(MAX_UPDATES):
            item = self.store.next_delivery()
            if not item:
                return
            number = item.incident.id
            try:
                sent = self.notifier.resend(item)
            except NotifyError as error:
                if not self._give_up(error, self.store.retry_delivery(item)):
                    log.warning("%s for incident %d: %s", item.kind, number, error)
                    return
                log.error("%s for incident %d, giving up: %s", item.kind, number, error)
                self.store.settle_channel(item.kind, number, item.channel, "failed")
                continue
            self.store.settle_channel(item.kind, number, item.channel, "sent")
            self._remember(item.incident, sent)

    def _send_digest(self) -> None:
        hours = self.settings.digest_hours
        if not hours or time.monotonic() < self._next_digest:
            return
        period = self.store.due_digest(hours * 3600)
        if not period:
            return
        try:
            self.notifier.send_digest(*digest(self.store, period))
        except NotifyError as error:
            log.warning("digest not sent: %s", error)
            if not error.permanent:
                self._next_digest = time.monotonic() + DIGEST_RETRY_SECONDS
                return
        self.store.finish_digest(period)

    def _announce_pulls(self) -> None:
        while item := self.store.next_announcement():
            try:
                self.notifier.send_pull(item.incident_id, item.url)
            except NotifyError as error:
                number = item.incident_id
                if not self._give_up(error, self.store.retry_announcement(item)):
                    log.warning("pull request for incident %d not announced: %s", number, error)
                    return
                log.error("pull request for incident %d never announced: %s", number, error)
            self.store.finish_announcement(item.incident_id)

    def _update_alerts(self) -> None:
        """Keep sent alerts current. They are a convenience, so a failure only costs the update."""
        for _ in range(MAX_UPDATES):
            alert = self.store.next_outdated_alert()
            if not alert:
                return
            number = alert.incident.id
            try:
                self.notifier.update(alert.incident, alert.message, alert.thread)
            except NotifyError as error:
                if not self._give_up(error, self.store.retry_update(alert)):
                    log.warning("alert for incident %d not updated: %s", number, error)
                    return
                log.warning("alert for incident %d is no longer updated: %s", number, error)
                self.store.stop_updating(number)
                continue
            self.store.set_shown(alert.incident)

    @staticmethod
    def _give_up(error: NotifyError, attempts: int) -> bool:
        return error.permanent or attempts >= MAX_DELIVERIES

    def _new_reader(self, source: str, identity: str = "") -> LineReader:
        on_line = self._buffer.add if self._buffer else None
        return LineReader(source, identity, self.settings.reading != "agent", on_line)

    def _record(self, events: list[ErrorEvent]) -> None:
        for event in events:
            incident_id, is_new = self.store.record(event, self.settings.quiet_minutes * 60)
            if not is_new:
                continue
            log.info("incident %d opened in %s", incident_id, event.source)
            if seconds := self.settings.storm_seconds:
                lead = self.store.join_storm(incident_id, seconds, self.settings.storm_threshold)
                if lead:
                    log.info("incident %d is reported with incident %d", incident_id, lead)

    def _scan(self) -> None:
        """Let the model read the new lines. On failure they wait for the next scan."""
        lines = self.store.unread()
        if not lines:
            return
        if self._over_budget():
            log.warning("%s; %d kinds of line are waiting", COST_LIMIT, len(lines))
            return
        if not self.store.try_use_scan(self.settings.max_scans_per_day):
            log.warning("daily scan limit reached; %d kinds of line are waiting", len(lines))
            return
        system = with_rules(SCAN_SYSTEM, self.rules.text())
        reported = self.store.active_signatures(self.settings.quiet_minutes * 60)

        def use(model: str) -> list[ErrorEvent]:
            session = self._session("scan", system, [REPORT], model)
            return scan(session, self.redact, lines, reported)

        try:
            events = self._ask(self.settings.scan_model, use)
        except LLMError as error:
            log.warning("scan failed: %s", error)
            return
        log.info("read %d kinds of line, found %d problems", len(lines), len(events))
        self._record(events)
        self.store.clear_unread(lines)

    def diagnose(self, incident: Incident) -> Diagnosis | Ignored:
        rules = self.rules.text()
        system, tools = with_rules(SYSTEM, rules), tool_specs(self.toolbox, rules)
        previous = self.store.previous(incident)
        others = self.store.others(incident, self.settings.quiet_minutes * 60)
        steps = self.settings.max_steps

        def use(model: str) -> Diagnosis | Ignored:
            session = self._session("investigation", system, tools, model)
            found = investigate(
                session, self.toolbox, self.redact, incident, previous, steps, rules, others
            )
            if isinstance(found, Ignored):
                return found
            return replace(found, model=model, cost=session.cost)

        return self._ask(self.settings.model, use)

    def propose_fix(self, incident: Incident, github: GitHub) -> Change:
        rules = self.rules.text()
        tools = [t for t in tool_specs(self.toolbox) if t.name != SUBMIT.name]
        tools += [PROPOSE, DECLINE]
        system, folder = with_rules(FIX_SYSTEM, rules), self.settings.github_folder

        def use(model: str) -> Change:
            session = self._session("draft", system, tools, model)
            steps = self.settings.max_steps
            return propose(session, self.toolbox, self.redact, incident, github, folder, steps)

        return self._ask(self.settings.model, use)

    def _draft(self, incident: Incident) -> None:
        """Open a draft pull request without being asked. Tried once for each incident."""
        if not worth_drafting(incident):
            outcome = "the diagnosis was marked wrong"
        elif self.store.has_pull(incident.fingerprint):
            outcome = "this error already has a pull request"
        elif self._over_budget():
            outcome = COST_LIMIT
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
        self.store.save_pull(incident.id, url, announce=True)
        return "opened"

    def _investigate(self, incident: Incident) -> None:
        if self._over_budget():
            log.warning("incident %d is not investigated: %s", incident.id, COST_LIMIT)
            self.store.set_ready(incident.id, {"reason": COST_LIMIT})
            return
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
        "cache_creation_tokens": diagnosis.cache_creation_tokens,
        "cache_read_tokens": diagnosis.cache_read_tokens,
        "cost": diagnosis.cost,
    }
