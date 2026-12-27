"""Discord, through a webhook. Its messages can be updated later, and people can react to them."""

import httpx2

from ..config import Settings
from ..store import Incident
from .base import Sent, alert_of, clip, iso, request

_COLORS = {"high": 0xD83A34, "medium": 0xE08A1E, "low": 0x7A7F87}
_NO_MENTIONS = {"parse": []}
_NO_PREVIEWS = 4  # the flag SUPPRESS_EMBEDS


def _plain(text: str) -> str:
    """Stop text that came from logs from rendering as a disguised link."""
    return text.replace("](", "]\u200b(")


def _code(text: str, limit: int) -> str:
    return "```\n" + clip(text.replace("```", "'''"), limit - 8) + "\n```"


def discord_payload(incident: Incident, hint: str = "") -> dict:
    alert = alert_of(incident)
    fields = [
        {
            "name": item.name,
            "value": _code(item.text, item.limit)
            if item.code
            else clip(_plain(item.text), item.limit),
            "inline": item.inline,
        }
        for item in alert.items
    ]
    return {
        "username": "Inci",
        "allowed_mentions": _NO_MENTIONS,
        "embeds": [
            {
                "title": clip(_plain(alert.title), 256),
                "description": clip(_plain(alert.description), 1500),
                "color": _COLORS[alert.level],
                "fields": fields,
                "footer": {"text": clip(alert.source, 200) + (f"\n{hint}" if hint else "")},
                "timestamp": iso(incident.first_seen),
            }
        ],
    }


class Discord:
    name = "Discord"
    alerts_only = False

    def __init__(self, settings: Settings, client: httpx2.Client):
        try:
            self._url = httpx2.URL(settings.discord_webhook_url.get_secret_value())
        except httpx2.InvalidURL:  # its message would repeat a part of the URL
            raise ValueError("DISCORD_WEBHOOK_URL is not a valid URL") from None
        self._client = client
        self.reactions = bool(settings.discord_bot_token.get_secret_value())

    def send(self, incident: Incident, hint: str) -> Sent | None:
        """Returns where Discord put the alert, if it says so."""
        return self._post(discord_payload(incident, hint))

    def update(self, incident: Incident, hint: str, message: str, thread: str = "") -> None:
        """Change an alert that was already sent. The webhook may do that without a bot."""
        payload = discord_payload(incident, hint)
        del payload["username"]  # it cannot change after sending
        url = self._url.copy_with(path=f"{self._url.path.rstrip('/')}/messages/{message}")
        # Discord only finds a message in a thread if it is told which one.
        url = url.copy_merge_params({"thread_id": thread} if thread else {})
        request(self._client, self.name, "PATCH", url, json=payload)

    def send_pull(self, incident: Incident | None, text: str, url: str) -> None:
        self._say(text)

    def send_digest(self, title: str, lines: list[str]) -> None:
        text = "\n".join([f"**{title}**", *lines])
        self._say(clip(_plain(text), 2000), flags=_NO_PREVIEWS)

    def send_test(self) -> Sent | None:
        return self._say("Inci is connected.")

    def _say(self, text: str, **more: int) -> Sent | None:
        message = {"username": "Inci", "content": text, "allowed_mentions": _NO_MENTIONS}
        return self._post(message | more)

    def _post(self, payload: dict) -> Sent | None:
        url = self._url.copy_merge_params({"wait": "true"})
        response = request(self._client, self.name, "POST", url, json=payload)
        try:
            message = response.json()
            thread = self._url.params.get("thread_id", "")
            return Sent(str(message["channel_id"]), str(message["id"]), thread)
        except (ValueError, KeyError, TypeError):
            return None  # it was delivered, so do not send it again
