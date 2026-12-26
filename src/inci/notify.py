"""Send finished incidents to Discord, or to the terminal when no webhook is set."""

from dataclasses import replace
from datetime import UTC, datetime

import httpx2

from .config import Settings
from .redact import Redactor
from .store import Incident

_COLORS = {"high": 0xD83A34, "medium": 0xE08A1E, "low": 0x7A7F87}


class NotifyError(Exception):
    pass


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _plain(text: str) -> str:
    """Stop text that came from logs from rendering as a disguised link."""
    return text.replace("](", "]\u200b(")


def _code(text: str, limit: int) -> str:
    return "```\n" + _clip(text.replace("```", "'''"), limit - 8) + "\n```"


def discord_payload(incident: Incident) -> dict:
    result = incident.result or {}
    report = result.get("report")
    fields = []

    def field(name: str, value: str, inline: bool = False) -> None:
        if value:
            fields.append({"name": name, "value": value, "inline": inline})

    if report:
        title = report["title"]
        description = report["root_cause"]
        color = _COLORS[report["confidence"]]
        field("Suggested fix", _clip(_plain(report["suggested_fix"]), 1024))
        quotes = "\n".join(f"{e['source']}: {e['quote']}" for e in report["evidence"])
        field("Evidence", _code(quotes, 1024) if quotes else "None could be verified.")
        field("Still uncertain", _clip(_plain(report.get("open_questions", "")), 600))
        field("Confidence", report["confidence"], True)
        field("Category", report["category"].replace("_", " "), True)
    else:
        title = incident.signature
        description = f"Not diagnosed: {result.get('reason', 'unknown reason')}"
        color = _COLORS["low"]
        field("Error", _code(incident.text[-900:], 1024))
    field("Seen", f"{incident.count}×", True)
    return {
        "username": "Inci",
        "allowed_mentions": {"parse": []},
        "embeds": [
            {
                "title": _clip(f"#{incident.id} {_plain(title)}", 256),
                "description": _clip(_plain(description), 1500),
                "color": color,
                "fields": fields,
                "footer": {"text": _clip(incident.source, 200)},
                "timestamp": datetime.fromtimestamp(incident.first_seen, UTC).isoformat(),
            }
        ],
    }


def render_text(incident: Incident) -> str:
    embed = discord_payload(incident)["embeds"][0]
    lines = [embed["title"], "", embed["description"]]
    for item in embed["fields"]:
        separator = " " if item["inline"] else "\n"
        lines += ["", f"{item['name']}:{separator}{item['value'].replace('```', '').strip()}"]
    return "\n".join([*lines, "", embed["footer"]["text"]])


class Notifier:
    def __init__(self, settings: Settings, redact: Redactor, client: httpx2.Client | None = None):
        self._url = settings.discord_webhook_url.get_secret_value()
        self._redact = redact
        self._client = client or httpx2.Client(timeout=15)

    def send(self, incident: Incident) -> None:
        # The model's words get redacted too, in case it repeats a secret. This comes before
        # layout, because a mask can be longer than what it replaces.
        incident = replace(
            incident,
            signature=self._redact(incident.signature),
            text=self._redact(incident.text),
            result=self._clean(incident.result),
        )
        if self._url:
            self._post(discord_payload(incident))
        else:
            print(render_text(incident), flush=True)

    def send_test(self) -> None:
        self._post({"username": "Inci", "content": "Inci is connected."})

    def _clean(self, value):
        """The model's words get redacted too, in case it repeats a secret."""
        if isinstance(value, str):
            return self._redact(value)
        if isinstance(value, list):
            return [self._clean(item) for item in value]
        if isinstance(value, dict):
            return {key: self._clean(item) for key, item in value.items()}
        return value

    def _post(self, payload: dict) -> None:
        # The URL is a credential, so errors must never include it.
        try:
            response = self._client.post(self._url, json=payload)
        except httpx2.HTTPError as error:
            raise NotifyError(f"Discord unreachable: {type(error).__name__}") from None
        if response.status_code >= 300:
            raise NotifyError(f"Discord returned HTTP {response.status_code}")
