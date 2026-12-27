"""Telling people about incidents, and hearing back whether the diagnosis was right."""

import logging
from collections.abc import Callable
from dataclasses import replace

import httpx2

from ..config import Settings
from ..redact import Redactor
from ..store import Delivery, Incident, Store
from .base import TIMEOUT, Channel, NotifyError, Sent, Terminal, render_text
from .digest import digest
from .discord import Discord, discord_payload
from .email import Email
from .feedback import FeedbackError, Reactions, spend_today, stats, usage_lines, verdict_of
from .pagerduty import PagerDuty
from .slack import Slack
from .telegram import Telegram
from .webhook import Webhook

__all__ = [
    "Channel",
    "FeedbackError",
    "Notifier",
    "NotifyError",
    "Reactions",
    "Sent",
    "digest",
    "discord_payload",
    "render_text",
    "spend_today",
    "stats",
    "usage_lines",
    "verdict_of",
]

log = logging.getLogger(__name__)


def configured_channels(settings: Settings, client: httpx2.Client) -> list[Channel]:
    found: list[Channel] = []
    if settings.discord_webhook_url.get_secret_value():
        found.append(Discord(settings, client))
    if settings.slack_webhook_url.get_secret_value():
        found.append(Slack(settings, client))
    if settings.telegram_bot_token.get_secret_value():
        found.append(Telegram(settings, client))
    if settings.smtp_host:
        found.append(Email(settings))
    if settings.pagerduty_routing_key.get_secret_value():
        found.append(PagerDuty(settings, client))
    if settings.webhook_url.get_secret_value():
        found.append(Webhook(settings, client))
    return found


class Notifier:
    """Sends everything to every channel that is set up, or to the terminal if there is none.

    A message counts as sent once one channel has it. The store remembers which ones do not, so
    those are tried again on their own and nobody gets the same alert twice.
    """

    def __init__(
        self,
        settings: Settings,
        redact: Redactor,
        client: httpx2.Client | None = None,
        store: Store | None = None,
    ):
        self.channels = configured_channels(settings, client or httpx2.Client(timeout=TIMEOUT))
        self._active: list[Channel] = self.channels or [Terminal()]
        # When drafts are automatic, an announcement follows, so there is nothing to suggest.
        automatic = settings.auto_pr and settings.can_draft
        self._can_draft = bool(settings.github_repo and settings.source_dir) and not automatic
        self._redact = redact
        self._store = store

    def send(self, incident: Incident) -> Sent | None:
        """Send one alert. Returns where Discord put it, if it says so.

        Raises NotifyError only if no channel took it. It is permanent if none ever will.
        """
        clean = self._redacted(incident)
        return self._to_all(
            "alert", incident.id, lambda channel: channel.send(clean, self._hint(clean, channel))
        )

    def send_pull(self, incident_id: int, url: str) -> None:
        incident = self._store.get(incident_id) if self._store else None
        self._to_all("pull", incident_id, self._pull_sender(incident_id, incident, url))

    def resend(self, item: Delivery) -> Sent | None:
        """Try one channel again that missed something."""
        channel = next((c for c in self.channels if c.name == item.channel), None)
        if channel is None:
            raise NotifyError(f"{item.channel} is no longer set up", permanent=True)
        incident = item.incident
        if item.kind == "pull":
            self._pull_sender(incident.id, incident, incident.pull or "")(channel)
            return None
        clean = self._redacted(incident)
        return channel.send(clean, self._hint(clean, channel))

    def update(self, incident: Incident, message: str, thread: str = "") -> None:
        """Change an alert that was already sent. Only Discord can do that."""
        for channel in self.channels:
            if isinstance(channel, Discord):
                clean = self._redacted(incident)
                channel.update(clean, self._hint(clean, channel), message, thread)

    def send_digest(self, title: str, lines: list[str]) -> None:
        """Raises NotifyError only if no channel took it. One that fails misses this digest."""
        title, lines = self._clean(title), self._clean(lines)
        self._to_all("digest", 0, lambda channel: channel.send_digest(title, lines))

    def _pull_sender(
        self, incident_id: int, incident: Incident | None, url: str
    ) -> Callable[[Channel], None]:
        text = f"Draft pull request for #{incident_id}: {url}\nReview it before merging."
        clean = self._redacted(incident) if incident else None
        return lambda channel: channel.send_pull(clean, text, url)

    def _to_all(
        self, kind: str, incident_id: int, send: Callable[[Channel], Sent | None]
    ) -> Sent | None:
        store = self._store if kind != "digest" else None
        channels = [c for c in self._active if kind == "alert" or not c.alerts_only]
        if not channels:
            return None
        settled = store.settled_channels(kind, incident_id) if store else {}
        place, done = None, "sent" in settled.values()
        waiting: list[tuple[Channel, NotifyError]] = []
        refused: list[NotifyError] = []
        for channel in channels:
            if channel.name in settled:
                continue
            try:
                place = send(channel) or place
            except NotifyError as error:
                if error.permanent:
                    refused.append(error)
                    log.error("%s will not reach %s: %s", kind, channel.name, error)
                else:
                    waiting.append((channel, error))
                state = "failed" if error.permanent else ""
            else:
                done, state = True, "sent"
            if store and state:
                store.settle_channel(kind, incident_id, channel.name, state)
        if not done:
            errors = [error for _, error in waiting] or refused or ["every channel refused it"]
            raise NotifyError("; ".join(map(str, errors)), permanent=not waiting)
        for channel, error in waiting:
            log.warning("%s did not reach %s: %s", kind, channel.name, error)
            if store:
                store.queue_delivery(kind, incident_id, channel.name)
        return place

    def _hint(self, incident: Incident, channel: Channel) -> str:
        if not (incident.result or {}).get("report"):
            return ""
        if channel.reactions:
            hint = "Was this right? React with ✅ or ❌"
        else:
            hint = f"Was this right? inci feedback {incident.id} right|wrong"
        can_draft = self._can_draft and not incident.pull
        return f"{hint}\nDraft a fix: inci pr {incident.id}" if can_draft else hint

    def _redacted(self, incident: Incident) -> Incident:
        # The model's words get redacted too, in case it repeats a secret. This comes before
        # layout, because a mask can be longer than what it replaces.
        return replace(
            incident,
            signature=self._clean(incident.signature),
            text=self._clean(incident.text),
            result=self._clean(incident.result),
            grouped=tuple(self._clean(item) for item in incident.grouped),
        )

    def _clean(self, value):
        if isinstance(value, str):
            # A model can write half of a character, which cannot be sent.
            return self._redact(value).encode("utf-8", "replace").decode()
        if isinstance(value, list):
            return [self._clean(item) for item in value]
        if isinstance(value, dict):
            return {key: self._clean(item) for key, item in value.items()}
        return value
