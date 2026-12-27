"""Send finished incidents to Discord, or to the terminal when no webhook is set."""

from dataclasses import replace
from datetime import UTC, datetime
from typing import NamedTuple

import httpx2

from ..config import Settings
from ..redact import Redactor
from ..store import Incident

MAX_GROUPED = 6
_COLORS = {"high": 0xD83A34, "medium": 0xE08A1E, "low": 0x7A7F87}


class NotifyError(Exception):
    """`permanent` means that sending the same thing again cannot work."""

    def __init__(self, message: str, permanent: bool = False):
        super().__init__(message)
        self.permanent = permanent


class Sent(NamedTuple):
    """Where a message is. `thread` is empty unless the webhook posts into a thread."""

    channel: str
    message: str
    thread: str = ""


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _plain(text: str) -> str:
    """Stop text that came from logs from rendering as a disguised link."""
    return text.replace("](", "]\u200b(")


def _code(text: str, limit: int) -> str:
    return "```\n" + _clip(text.replace("```", "'''"), limit - 8) + "\n```"


def _status(incident: Incident) -> str:
    if not incident.is_regression:
        return "FIRST SEEN"
    before = datetime.fromtimestamp(incident.last_before, UTC).strftime("%Y-%m-%d %H:%M UTC")
    times = "once" if incident.earlier == 1 else f"{incident.earlier} times"
    return f"REGRESSION: happened {times} before, last on {before}"


def discord_payload(incident: Incident, hint: str = "") -> dict:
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
    if incident.grouped:
        shown = [_clip(item, 100) for item in incident.grouped[:MAX_GROUPED]]
        if more := len(incident.grouped) - len(shown):
            shown.append(f"and {more} more; see inci incidents")
        name = f"Started at the same time ({len(incident.grouped)})"
        field(name, _code("\n".join(shown), 700))
    if incident.lead:
        field("Reported with", f"#{incident.lead}", True)
    field("Status", _status(incident), True)
    field("Seen", f"{incident.count}×", True)
    if incident.verdict:
        field("Review", f"Marked {incident.verdict} by a person", True)
    if incident.pull:
        field("Draft pull request", _clip(incident.pull, 300))
    return {
        "username": "Inci",
        "allowed_mentions": {"parse": []},
        "embeds": [
            {
                "title": _clip(f"#{incident.id} {_plain(title)}", 256),
                "description": _clip(_plain(description), 1500),
                "color": color,
                "fields": fields,
                "footer": {"text": _clip(incident.source, 200) + (f"\n{hint}" if hint else "")},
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
    if incident.note:
        lines += ["", f"The reviewer wrote: {incident.note}"]
    if incident.draft and not incident.pull:
        lines += ["", f"No draft pull request: {incident.draft}"]
    return "\n".join([*lines, "", embed["footer"]["text"]])


class Notifier:
    def __init__(self, settings: Settings, redact: Redactor, client: httpx2.Client | None = None):
        self._url = settings.discord_webhook_url.get_secret_value()
        self._reactions = bool(settings.discord_bot_token.get_secret_value())
        # When drafts are automatic, an announcement follows, so there is nothing to suggest.
        automatic = settings.auto_pr and settings.can_draft
        self._can_draft = bool(settings.github_repo and settings.source_dir) and not automatic
        self._redact = redact
        self._client = client or httpx2.Client(timeout=15)

    def _hint(self, incident: Incident) -> str:
        if not (incident.result or {}).get("report"):
            return ""
        if self._reactions:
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
            signature=self._redact(incident.signature),
            text=self._redact(incident.text),
            result=self._clean(incident.result),
            grouped=tuple(self._redact(item) for item in incident.grouped),
        )

    def send(self, incident: Incident) -> Sent | None:
        """Send one alert. Returns where Discord put it, if it says so."""
        incident = self._redacted(incident)
        if self._url:
            return self._post(discord_payload(incident, self._hint(incident)))
        print(render_text(incident), flush=True)
        return None

    def update(self, incident: Incident, message: str, thread: str = "") -> None:
        """Change an alert that was already sent. The webhook may do that without a bot."""
        if not self._url:
            return
        incident = self._redacted(incident)
        payload = discord_payload(incident, self._hint(incident))
        del payload["username"]  # it cannot change after sending
        url = httpx2.URL(self._url)
        url = url.copy_with(path=f"{url.path.rstrip('/')}/messages/{message}")
        # Discord only finds a message in a thread if it is told which one.
        self._request(
            "PATCH", url.copy_merge_params({"thread_id": thread} if thread else {}), payload
        )

    def send_pull(self, incident_id: int, url: str) -> None:
        text = f"Draft pull request for #{incident_id}: {url}\nReview it before merging."
        if self._url:
            self._post(
                {"username": "Inci", "content": text, "allowed_mentions": {"parse": []}},
            )
        else:
            print(text, flush=True)

    def send_test(self) -> Sent | None:
        return self._post({"username": "Inci", "content": "Inci is connected."})

    def _clean(self, value):
        """The model's words get redacted too, in case it repeats a secret."""
        if isinstance(value, str):
            return self._redact(value)
        if isinstance(value, list):
            return [self._clean(item) for item in value]
        if isinstance(value, dict):
            return {key: self._clean(item) for key, item in value.items()}
        return value

    def _post(self, payload: dict) -> Sent | None:
        url = httpx2.URL(self._url)
        response = self._request("POST", url.copy_merge_params({"wait": "true"}), payload)
        try:
            message = response.json()
            thread = url.params.get("thread_id", "")
            return Sent(str(message["channel_id"]), str(message["id"]), thread)
        except (ValueError, KeyError, TypeError):
            return None  # it was delivered, so do not send it again

    def _request(self, method: str, url: httpx2.URL, payload: dict) -> httpx2.Response:
        # The URL is a credential, so errors must never include it.
        try:
            response = self._client.request(method, url, json=payload)
        except httpx2.HTTPError as error:
            raise NotifyError(f"Discord unreachable: {type(error).__name__}") from None
        status = response.status_code
        if status >= 300:
            # A deleted webhook or a refused message stays that way; a rate limit (429) does not.
            permanent = 400 <= status < 500 and status != 429
            raise NotifyError(f"Discord returned HTTP {status}", permanent)
        return response
