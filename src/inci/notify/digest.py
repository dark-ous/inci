"""A regular summary, so that silence means "all is well" and not "Inci has stopped"."""

from datetime import UTC, datetime

from ..store import Incident, Period, Store
from .base import clip, one_line

MAX_LISTED = 10


def _incidents(number: int) -> str:
    return f"{number:,} incident" + ("" if number == 1 else "s")


def _time(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%d %H:%M UTC")


def _row(incident: Incident) -> str:
    report = (incident.result or {}).get("report") or {}
    title = clip(one_line(report.get("title") or incident.signature), 120)
    notes = []
    if incident.is_regression:
        notes.append("came back")
    if incident.state == "unsent":
        notes.append("alert could not be sent")
    return f"#{incident.id} {incident.count}× {title}" + (f" ({', '.join(notes)})" if notes else "")


def _spend(period: Period) -> str:
    cost = max(period.cost, 0)
    text = f"Estimated model cost: ${cost:.{2 if cost >= 1 else 4}f}"
    if period.unpriced:
        text += f" (requests without a known price: {period.unpriced})"
    return text


def digest(store: Store, period: Period) -> tuple[str, list[str]]:
    """The title and the lines below it."""
    rows = store.started_between(period.since, period.until)
    ignored = sum(row.state == "ignored" for row in rows)
    rows = [row for row in rows if row.state != "ignored"]
    listed = [row for row in rows if row.state != "grouped"]
    title = _incidents(len(rows)) if rows else "All quiet"
    lines = [f"{_time(period.since)} to {_time(period.until)}"]
    lines += [_row(row) for row in listed[:MAX_LISTED]]
    if len(listed) > MAX_LISTED:
        lines.append(f"and {len(listed) - MAX_LISTED} more; see inci incidents")
    if grouped := len(rows) - len(listed):
        lines.append(f"{_incidents(grouped)} reported together with another one")
    lines.append(f"Ignored because of your rules: {ignored}")
    lines.append(_spend(period))
    return f"Inci digest: {title}", lines
