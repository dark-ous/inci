"""What every channel shares: the content of an alert, its limits, and how sending can fail."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import NamedTuple, Protocol

import httpx2

from ..store import Incident

MAX_GROUPED = 6
TIMEOUT = 15


class NotifyError(Exception):
    """`permanent` means that sending the same thing again cannot work."""

    def __init__(self, message: str, permanent: bool = False):
        super().__init__(message)
        self.permanent = permanent


class Sent(NamedTuple):
    """Where a Discord message is. `thread` is empty unless the webhook posts into a thread."""

    channel: str
    message: str
    thread: str = ""


class Channel(Protocol):
    """One place that alerts go to. Every method raises NotifyError if it did not work."""

    name: str
    reactions: bool  # people can judge a diagnosis by reacting to the alert
    alerts_only: bool  # not for pull requests and digests

    def send(self, incident: Incident, hint: str) -> Sent | None:
        """Send one alert. Returns where it is, if it can be updated later."""

    def send_pull(self, incident: Incident | None, text: str, url: str) -> None:
        """Tell people about a draft pull request."""

    def send_digest(self, title: str, lines: list[str]) -> None: ...

    def send_test(self) -> Sent | None: ...


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def clip_escaped(text: str, limit: int, escape: Callable[[str], str]) -> str:
    """Escape the text, and shorten it so that the result fits without cutting an escape."""
    if len(whole := escape(text)) <= limit:
        return whole
    out, size = [], 1
    for char in text[:limit]:
        piece = escape(char)
        if size + len(piece) > limit:
            break
        out.append(piece)
        size += len(piece)
    return "".join(out) + "…"


def one_line(text: str) -> str:
    """Safe for a header or a title."""
    return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", text).split())


def iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat()


class Item(NamedTuple):
    name: str
    text: str
    limit: int = 1024
    inline: bool = False
    code: bool = False  # copied from a log, so keep its layout and format nothing in it


@dataclass(frozen=True)
class Alert:
    """An incident as people should read it. Each channel only decides how that looks."""

    title: str
    description: str
    level: str  # high, medium or low: how sure the diagnosis is
    items: list[Item]
    source: str


def _status(incident: Incident) -> str:
    if not incident.is_regression:
        return "FIRST SEEN"
    before = datetime.fromtimestamp(incident.last_before, UTC).strftime("%Y-%m-%d %H:%M UTC")
    times = "once" if incident.earlier == 1 else f"{incident.earlier} times"
    return f"REGRESSION: happened {times} before, last on {before}"


def alert_of(incident: Incident) -> Alert:
    result = incident.result or {}
    report = result.get("report")
    items = []

    def add(name: str, text: str, limit: int = 1024, **options: bool) -> None:
        if text:
            items.append(Item(name, text, limit, **options))

    if report:
        title, description, level = report["title"], report["root_cause"], report["confidence"]
        add("Suggested fix", report["suggested_fix"])
        quotes = "\n".join(f"{e['source']}: {e['quote']}" for e in report["evidence"])
        add("Evidence", quotes or "None could be verified.", code=bool(quotes))
        add("Still uncertain", report.get("open_questions", ""), 600)
        add("Confidence", report["confidence"], inline=True)
        add("Category", report["category"].replace("_", " "), inline=True)
    else:
        title, level = incident.signature, "low"
        description = f"Not diagnosed: {result.get('reason', 'unknown reason')}"
        add("Error", incident.text[-900:], code=True)
    if incident.grouped:
        shown = [clip(item, 100) for item in incident.grouped[:MAX_GROUPED]]
        if more := len(incident.grouped) - len(shown):
            shown.append(f"and {more} more; see inci incidents")
        name = f"Started at the same time ({len(incident.grouped)})"
        add(name, "\n".join(shown), 700, code=True)
    if incident.lead:
        add("Reported with", f"#{incident.lead}", inline=True)
    add("Status", _status(incident), inline=True)
    add("Seen", f"{incident.count}×", inline=True)
    if incident.verdict:
        add("Review", f"Marked {incident.verdict} by a person", inline=True)
    if incident.pull:
        add("Draft pull request", incident.pull, 300)
    return Alert(f"#{incident.id} {title}", description, level, items, incident.source)


def render_text(incident: Incident, hint: str = "") -> str:
    alert = alert_of(incident)
    lines = [clip(alert.title, 256), "", clip(alert.description, 1500)]
    for item in alert.items:
        separator = " " if item.inline else "\n"
        lines += ["", f"{item.name}:{separator}{clip(item.text, item.limit).strip()}"]
    if incident.note:
        lines += ["", f"The reviewer wrote: {incident.note}"]
    if incident.draft and not incident.pull:
        lines += ["", f"No draft pull request: {incident.draft}"]
    return "\n".join([*lines, "", clip(alert.source, 200), *([hint] if hint else [])])


def request(
    client: httpx2.Client, label: str, method: str, url: httpx2.URL | str, **content
) -> httpx2.Response:
    """Send one request. The URL is often a credential, so errors must never include it."""
    try:
        response = client.request(method, url, **content)
    except httpx2.InvalidURL:
        raise NotifyError(f"the URL for {label} is not valid", permanent=True) from None
    except httpx2.HTTPError as error:
        raise NotifyError(f"{label} unreachable: {type(error).__name__}") from None
    status = response.status_code
    if status >= 300:
        # A deleted webhook or a refused message stays that way; a rate limit (429) does not.
        permanent = 400 <= status < 500 and status not in (408, 429)
        raise NotifyError(f"{label} returned HTTP {status}", permanent)
    return response


class Terminal:
    """Prints everything. Used when no channel is set up."""

    name = "terminal"
    reactions = False
    alerts_only = False

    def send(self, incident: Incident, hint: str) -> None:
        print(render_text(incident), flush=True)

    def send_pull(self, incident: Incident | None, text: str, url: str) -> None:
        print(text, flush=True)

    def send_digest(self, title: str, lines: list[str]) -> None:
        print("\n".join([title, *lines]), flush=True)

    def send_test(self) -> None:
        print("Inci is connected.", flush=True)
