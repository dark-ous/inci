"""What the web page shows, as plain data.

The database is opened read-only for each request, and every text passes the redactor on its way
out. Searches and filters only look at redacted text too, so that they cannot be used to guess a
secret letter by letter.
"""

import time
from collections.abc import Callable
from dataclasses import asdict, fields
from functools import lru_cache
from math import ceil

from ..config import Settings
from ..redact import Redactor
from ..store import Incident, Store, Usage

DAY = 86400
BUCKETS = {"24h": (3600, 24), "7d": (6 * 3600, 28), "30d": (DAY, 30)}  # (seconds, how many)
MAX_LISTED = 500
MAX_SEARCHED = 2000  # incidents that contain the text and still have to be redacted
MAX_QUERY = 200


class BadRequest(ValueError):
    pass


def _report(incident: Incident) -> dict:
    return (incident.result or {}).get("report") or {}


def _choice(query: dict[str, str], name: str, default: str, allowed: dict) -> str:
    value = query.get(name) or default
    if value not in allowed:
        raise BadRequest(f"{name} must be one of: {', '.join(allowed)}")
    return value


class Dashboard:
    def __init__(self, settings: Settings, clock: Callable[[], float] = time.time):
        self.path = settings.db_path
        self._limit = settings.max_cost_per_day
        self._clock = clock
        # The page asks for the same texts again after every change.
        self._redact = lru_cache(maxsize=8192)(Redactor(settings.secrets))

    def _store(self) -> Store:
        if not self.path.exists():
            return Store(":memory:", self._clock)  # nothing has happened yet
        return Store(self.path, self._clock, read_only=True)

    def _clean(self, value):
        if isinstance(value, str):
            return self._redact(value)
        if isinstance(value, dict):
            return {key: self._clean(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._clean(item) for item in value]
        return value

    def version(self) -> tuple | None:
        """Changes with every write to the database. None if there is no database."""
        found = []
        for path in (self.path, self.path.with_name(f"{self.path.name}-wal")):
            try:
                stat = path.stat()
                found.append((stat.st_ino, stat.st_size, stat.st_mtime_ns))
            except OSError:
                found.append(None)
        return tuple(found) if found[0] else None

    # Summary

    def summary(self) -> dict:
        store = self._store()
        try:
            models = store.model_usage()
            today = store.usage_today()
            states = store.states()
            verdicts = store.verdicts()
            sources = store.sources()
            rules = store.ignored_rules()
            errors = store.noisiest_errors()
        finally:
            store.close()
        names = [field.name for field in fields(Usage)]
        total = Usage(**{name: sum(getattr(row, name) for row in models) for name in names})
        return self._clean(
            {
                "database": self.path.exists(),
                "incidents": {
                    "total": sum(number for _, number, _ in states),
                    "seen": sum(seen for _, _, seen in states),
                    "states": [{"name": name, "count": number} for name, number, _ in states],
                },
                "sources": sorted({self._redact(source) for source in sources}),
                "accuracy": _accuracy(verdicts),
                "usage": {
                    "today": asdict(today),
                    "all_time": asdict(total),
                    "models": [asdict(row) for row in models],
                },
                "cap": self._cap(today.cost),
                "ignored_rules": [{"rule": rule, "count": count} for rule, count in rules],
                "noisiest_errors": [
                    {"signature": signature, "seen": seen, "incidents": incidents}
                    for signature, seen, incidents in errors
                ],
            }
        )

    def _cap(self, spent: float) -> dict:
        return {
            "limit": self._limit or None,
            "spent": spent,
            "reached": 0 < self._limit <= spent,
            "resets_at": (self._clock() // DAY + 1) * DAY,  # midnight UTC
        }

    # Incidents

    def incidents(self, query: dict[str, str]) -> dict:
        period = _choice(query, "range", "all", {**BUCKETS, "all": None})
        try:
            limit = min(max(int(query.get("limit") or 100), 1), MAX_LISTED)
        except ValueError:
            raise BadRequest("limit must be a number") from None
        text = query.get("q", "").strip()[:MAX_QUERY]
        store = self._store()
        try:
            sources = None
            if wanted := query.get("source"):
                sources = [name for name in store.sources() if self._redact(name) == wanted]
            found = store.find(query.get("state", ""), query.get("confidence", ""), sources, text)
            size, number = BUCKETS.get(period) or self._all_time(found)
            end = (self._clock() // size + 1) * size
            start = end - size * number
            found = [(key, opened) for key, opened in found if period == "all" or opened >= start]
            complete = not text or len(found) <= MAX_SEARCHED
            if text:
                found = [
                    (key, opened)
                    for key, opened in found[:MAX_SEARCHED]
                    if text.casefold() in self.searched(store.get(key)).casefold()
                ]
            counts = [0] * number
            for _, opened in found:
                if start <= opened < end:
                    counts[int((opened - start) // size)] += 1
            rows = [self._row(store.get(key)) for key, _ in found[:limit]]
        finally:
            store.close()
        return self._clean(
            {
                "matched": len(found),
                "complete": complete,
                "incidents": rows,
                "timeline": {
                    "bucket_seconds": size,
                    "buckets": [
                        {"start": start + size * index, "count": count}
                        for index, count in enumerate(counts)
                    ],
                },
            }
        )

    def _all_time(self, found: list[tuple[int, float]]) -> tuple[int, int]:
        oldest = min((opened for _, opened in found), default=self._clock())
        # One bucket is kept free, because the newest one is usually only partly over.
        return DAY * max(1, ceil((self._clock() - oldest) / (29 * DAY))), 30

    def searched(self, incident: Incident) -> str:
        """The redacted text that a search looks at. The same fields as in Store.find."""
        report = _report(incident)
        parts = [
            incident.source,
            incident.signature,
            incident.text,
            incident.note,
            (incident.result or {}).get("reason"),
            report.get("title"),
            report.get("root_cause"),
            report.get("suggested_fix"),
        ]
        return "\n".join(self._redact(part) for part in parts if part)

    def _row(self, incident: Incident) -> dict:
        report = _report(incident)
        # Redacted before it is cut, because half a secret would not be recognized.
        title = self._redact(report.get("title") or incident.signature)
        return {
            "id": incident.id,
            "title": " ".join(title.split())[:200],
            "source": incident.source,
            "state": incident.state,
            "confidence": report.get("confidence"),
            "category": report.get("category"),
            "count": incident.count,
            "first_seen": incident.first_seen,
            "last_seen": incident.last_seen,
            "verdict": incident.verdict,
            "regression": incident.is_regression,
            "pull": _https(incident.pull),
        }

    def incident(self, incident_id: int) -> dict | None:
        store = self._store()
        try:
            incident = store.get(incident_id)
        finally:
            store.close()
        if not incident:
            return None
        result, report = incident.result or {}, _report(incident)
        tokens = ("input_tokens", "output_tokens", "cache_creation_tokens", "cache_read_tokens")
        return self._clean(
            {
                **self._row(incident),
                "signature": incident.signature,
                "text": incident.text,
                "reason": result.get("reason"),
                "root_cause": report.get("root_cause"),
                "evidence": [
                    {"source": item.get("source"), "quote": item.get("quote")}
                    for item in report.get("evidence") or []
                ],
                "open_questions": report.get("open_questions"),
                "suggested_fix": report.get("suggested_fix"),
                "draft": incident.draft,
                "note": incident.note,
                "lead": incident.lead,
                "grouped": incident.grouped,
                "earlier": incident.earlier,
                "last_before": incident.last_before,
                "model": result.get("model"),
                "steps": result.get("steps"),
                "tokens": {name: result[name] for name in tokens if name in result},
                "cost": result.get("cost"),
            }
        )


def _https(url: str | None) -> str | None:
    """The page makes a link of it, so nothing like javascript: may get through."""
    return url if url and url.startswith("https://") else None


def _accuracy(verdicts: list[tuple[str, str, str | None, int]]) -> dict:
    def score(rows: list[tuple]) -> dict:
        return {
            "diagnoses": sum(row[3] for row in rows),
            "reviewed": sum(row[3] for row in rows if row[2]),
            "right": sum(row[3] for row in rows if row[2] == "right"),
        }

    def by(column: int) -> list[dict]:
        names = dict.fromkeys(row[column] for row in verdicts)
        return [{"name": n, **score([r for r in verdicts if r[column] == n])} for n in names]

    return {**score(verdicts), "by_confidence": by(0), "by_model": by(1)}
