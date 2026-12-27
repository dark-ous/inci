"""Telegram, as a bot that only ever sends messages."""

import html

import httpx2

from ..config import Settings
from ..store import Incident
from .base import alert_of, clip, clip_escaped, request

API = "https://api.telegram.org"
MAX_MESSAGE = 4096
_ICONS = {"high": "🔴", "medium": "🟠", "low": "⚪"}


def _join(head: str, parts: list[tuple[str, str, str]], tail: str = "") -> str:
    """Add as many (before, text, after) as fit. Only text is cut, so that every tag is closed."""
    out, room = head, MAX_MESSAGE - len(head) - len(tail)
    for before, text, after in parts:
        left = room - len(before) - len(after)
        if left < 20:
            break
        piece = before + clip_escaped(text, left, html.escape) + after
        out += piece
        room -= len(piece)
    return out + tail


def telegram_text(incident: Incident, hint: str = "") -> str:
    alert = alert_of(incident)
    title = clip_escaped(clip(alert.title, 256), 600, html.escape)
    parts, facts = [("\n\n", clip(alert.description, 1500), "")], []
    for item in alert.items:
        name, text = html.escape(item.name), clip(item.text, item.limit)
        if item.inline:
            facts.append((f"\n<b>{name}:</b> ", text, ""))
        elif item.code:
            parts.append((f"\n\n<b>{name}</b>\n<pre>", text, "</pre>"))
        else:
            parts.append((f"\n\n<b>{name}</b>\n", text, ""))
    source = clip_escaped(clip(alert.source, 200), 600, html.escape)
    tail = f"\n\n<i>{source}</i>" + (f"\n{html.escape(hint)}" if hint else "")
    # The short facts come before the long texts, because those may use up all the room.
    return _join(f"{_ICONS[alert.level]} <b>{title}</b>\n", [*facts, *parts], tail)


class Telegram:
    name = "Telegram"
    reactions = False
    alerts_only = False

    def __init__(self, settings: Settings, client: httpx2.Client):
        self._url = f"{API}/bot{settings.telegram_bot_token.get_secret_value()}/sendMessage"
        self._chat = settings.telegram_chat_id
        self._client = client

    def send(self, incident: Incident, hint: str) -> None:
        self._post(telegram_text(incident, hint))

    def send_pull(self, incident: Incident | None, text: str, url: str) -> None:
        self._post(_join("", [("", text, "")]))

    def send_digest(self, title: str, lines: list[str]) -> None:
        self._post(_join(f"<b>{html.escape(title)}</b>\n", [("", "\n".join(lines), "")]))

    def send_test(self) -> None:
        self._post("Inci is connected.")

    def _post(self, text: str) -> None:
        payload = {
            "chat_id": self._chat,
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
        }
        request(self._client, self.name, "POST", self._url, json=payload)
