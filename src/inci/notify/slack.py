"""Slack, through an incoming webhook."""

import httpx2

from ..config import Settings
from ..store import Incident
from .base import alert_of, clip, clip_escaped, request

MAX_SECTION = 3000  # characters of one block, after escaping
MAX_FIELD = 2000
MAX_FIELDS = 10
_ICONS = {"high": "🔴", "medium": "🟠", "low": "⚪"}


def escape(text: str) -> str:
    """The three characters that can start a link or a mention such as <!channel>."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _fit(text: str, limit: int) -> str:
    return clip_escaped(text, limit, escape)


def _text(mrkdwn: str) -> dict:
    # Verbatim: Slack must not look for names, channels and links in text from a log.
    return {"type": "mrkdwn", "text": mrkdwn, "verbatim": True}


def _section(mrkdwn: str) -> dict:
    return {"type": "section", "text": _text(mrkdwn)}


def slack_payload(incident: Incident, hint: str = "") -> dict:
    alert = alert_of(incident)
    title = _fit(clip(alert.title, 256), 600)
    description = _fit(clip(alert.description, 1500), MAX_SECTION)
    blocks = [_section(f"{_ICONS[alert.level]} *{title}*"), _section(description)]
    facts = []
    for item in alert.items:
        name, text = escape(item.name), clip(item.text, item.limit)
        if item.inline:
            facts.append(_text(f"*{name}*\n{_fit(text, MAX_FIELD - 200)}"))
            continue
        room = MAX_SECTION - len(name) - 20
        body = f"```{_fit(text.replace('```', chr(39) * 3), room)}```"
        blocks.append(_section(f"*{name}*\n{body if item.code else _fit(text, room)}"))
    if facts:
        blocks.append({"type": "section", "fields": facts[:MAX_FIELDS]})
    footer = "\n".join([_fit(clip(alert.source, 200), 1000), *([escape(hint)] if hint else [])])
    blocks.append({"type": "context", "elements": [_text(footer)]})
    return _message(title, blocks)


def _message(text: str, blocks: list[dict]) -> dict:
    """`text` is what a notification shows."""
    return {"text": text, "blocks": blocks, "unfurl_links": False, "unfurl_media": False}


class Slack:
    name = "Slack"
    reactions = False
    alerts_only = False

    def __init__(self, settings: Settings, client: httpx2.Client):
        self._url = settings.slack_webhook_url.get_secret_value()
        self._client = client

    def send(self, incident: Incident, hint: str) -> None:
        self._post(slack_payload(incident, hint))

    def send_pull(self, incident: Incident | None, text: str, url: str) -> None:
        address = escape(url)
        shown = _fit(text, MAX_SECTION - 100)
        if "|" not in url:  # text is verbatim, so links have to be marked
            shown = shown.replace(address, f"<{address}>")
        self._post(_message(_fit(text, MAX_SECTION - 100), [_section(shown)]))

    def send_digest(self, title: str, lines: list[str]) -> None:
        body = _fit("\n".join(lines), MAX_SECTION)
        self._post(_message(escape(title), [_section(f"*{escape(title)}*"), _section(body)]))

    def send_test(self) -> None:
        self._post(_message("Inci is connected.", [_section("Inci is connected.")]))

    def _post(self, payload: dict) -> None:
        request(self._client, self.name, "POST", self._url, json=payload)
