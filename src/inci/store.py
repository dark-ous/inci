"""SQLite state: file positions, incidents, daily limits and what the models cost."""

import json
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # sources imports this module, so a real import would be circular
    from .sources import ErrorEvent

_SELECT = (
    "SELECT incidents.*, feedback.verdict, feedback.note, "
    "pulls.url AS pull, drafts.outcome AS draft, storms.lead, "
    "(SELECT COUNT(*) FROM incidents AS old "
    "WHERE old.fingerprint = incidents.fingerprint AND old.id < incidents.id) AS earlier, "
    "(SELECT MAX(last_seen) FROM incidents AS old "
    "WHERE old.fingerprint = incidents.fingerprint AND old.id < incidents.id) AS last_before "
    "FROM incidents LEFT JOIN feedback ON feedback.incident_id = incidents.id "
    "LEFT JOIN pulls ON pulls.incident_id = incidents.id "
    "LEFT JOIN drafts ON drafts.incident_id = incidents.id "
    "LEFT JOIN storms ON storms.incident_id = incidents.id "
)
# What a search looks at. The same fields as `searched` in web/data.py.
_SEARCHED = " || char(10) || ".join(
    [
        "source",
        "signature",
        "text",
        "COALESCE(note, '')",
        *(
            f"COALESCE(json_extract(result, '$.{field}'), '')"
            for field in ("reason", "report.title", "report.root_cause", "report.suggested_fix")
        ),
    ]
)
_IGNORED = "ignored because of your rule: "
# An alert is updated when its error was seen this often. After that, each time it doubles.
MILESTONES = (5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000)
MAX_UNREAD = 3000  # kinds of line kept while the AI reader is unavailable

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    incident_id INTEGER PRIMARY KEY,
    channel TEXT NOT NULL,
    message TEXT NOT NULL,
    sent_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS live_alerts (    -- what a Discord message shows, to keep it current
    incident_id INTEGER PRIMARY KEY,
    thread TEXT NOT NULL DEFAULT '',
    next_count INTEGER NOT NULL DEFAULT 0,  -- repeats at which it is worth an update
    verdict TEXT NOT NULL DEFAULT '',
    pull TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    retry_at REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS drafts (
    incident_id INTEGER PRIMARY KEY,
    outcome TEXT NOT NULL DEFAULT ''        -- empty while an automatic draft is waiting
);
CREATE TABLE IF NOT EXISTS pulls (incident_id INTEGER PRIMARY KEY, url TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS announcements (  -- pull requests Discord has not heard about yet
    incident_id INTEGER PRIMARY KEY,
    attempts INTEGER NOT NULL DEFAULT 0,
    retry_at REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS storms (         -- incidents reported together with another one
    incident_id INTEGER PRIMARY KEY,
    lead INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS storms_lead ON storms (lead);
CREATE TABLE IF NOT EXISTS feedback (
    incident_id INTEGER PRIMARY KEY,
    verdict TEXT NOT NULL,                  -- right or wrong
    note TEXT NOT NULL DEFAULT '',
    origin TEXT NOT NULL                    -- cli or discord; discord never replaces cli
);
CREATE TABLE IF NOT EXISTS positions (
    -- For a container: how many lines were read at the newest time, and that time.
    path TEXT PRIMARY KEY, inode INTEGER NOT NULL, offset INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cursors (        -- where the journal was left, or a service's last state
    name TEXT PRIMARY KEY, cursor TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deliveries (     -- what each channel has, when there are several
    kind TEXT NOT NULL,                     -- alert or pull
    incident_id INTEGER NOT NULL,
    channel TEXT NOT NULL,
    state TEXT NOT NULL,                    -- sent, waiting (to be tried again) or failed
    attempts INTEGER NOT NULL DEFAULT 0,
    retry_at REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (kind, incident_id, channel)
);
CREATE TABLE IF NOT EXISTS digest (         -- the last one: when, and the totals at that time
    id INTEGER PRIMARY KEY CHECK (id = 1),
    sent_at REAL NOT NULL, cost REAL NOT NULL, unpriced INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    source TEXT NOT NULL,
    signature TEXT NOT NULL,
    text TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    -- new -> ready -> sent or unsent, or new -> ignored, or new -> grouped (see storms)
    state TEXT NOT NULL DEFAULT 'new',
    attempts INTEGER NOT NULL DEFAULT 0,    -- failures in the current state
    retry_at REAL NOT NULL DEFAULT 0,
    result TEXT                             -- JSON: report, or the reason there is none
);
CREATE INDEX IF NOT EXISTS incidents_fingerprint ON incidents (fingerprint, last_seen);
CREATE TABLE IF NOT EXISTS unread (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    identity TEXT NOT NULL,
    shape TEXT NOT NULL,
    first TEXT NOT NULL,
    last TEXT NOT NULL,
    count INTEGER NOT NULL,
    UNIQUE (source, shape)
);
CREATE TABLE IF NOT EXISTS usage (day TEXT PRIMARY KEY, investigations INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS model_usage (
    kind TEXT NOT NULL,                     -- investigation, scan or draft
    model TEXT NOT NULL,
    requests INTEGER NOT NULL,
    unpriced INTEGER NOT NULL,              -- requests that are missing from the cost
    input_tokens INTEGER NOT NULL,          -- without the cached ones
    output_tokens INTEGER NOT NULL,
    cache_creation_tokens INTEGER NOT NULL,
    cache_read_tokens INTEGER NOT NULL,
    cost REAL NOT NULL,                     -- US dollars, at the price of the day
    PRIMARY KEY (kind, model)
);
CREATE TABLE IF NOT EXISTS daily_usage (    -- the same, but for each UTC day
    day TEXT PRIMARY KEY,
    requests INTEGER NOT NULL,
    unpriced INTEGER NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cache_creation_tokens INTEGER NOT NULL,
    cache_read_tokens INTEGER NOT NULL,
    cost REAL NOT NULL
);
"""


@dataclass(frozen=True)
class Incident:
    id: int
    fingerprint: str
    source: str
    signature: str
    text: str
    count: int
    first_seen: float
    last_seen: float
    state: str
    attempts: int
    retry_at: float
    result: dict | None
    verdict: str | None = None
    note: str | None = None
    pull: str | None = None  # URL of the drafted pull request
    draft: str | None = None  # why an automatic draft was not opened
    earlier: int = 0  # incidents with the same error before this one
    last_before: float | None = None  # when the newest of those was last seen
    lead: int | None = None  # the incident this one is reported with, during an outage
    grouped: tuple[str, ...] = ()  # the errors that are reported with this one

    @property
    def is_regression(self) -> bool:
        """The error was quiet for long enough to be over, and came back."""
        return self.earlier > 0


@dataclass(frozen=True)
class SeenLine:
    """Lines of one shape, waiting for the AI reader."""

    id: int
    source: str
    identity: str
    first: str
    last: str
    count: int


@dataclass(frozen=True)
class Announcement:
    """A pull request that people still have to be told about."""

    incident_id: int
    url: str
    attempts: int


@dataclass(frozen=True)
class Delivery:
    """Something that one channel did not get, although another one did."""

    kind: str  # alert or pull
    incident: Incident
    channel: str
    attempts: int


@dataclass(frozen=True)
class Period:
    """The time that one digest covers, and what the models cost in it."""

    since: float
    until: float
    cost: float
    unpriced: int  # requests that are missing from the cost
    total_cost: float
    total_unpriced: int


@dataclass(frozen=True)
class OutdatedAlert:
    """A Discord message that no longer shows the current state of its incident."""

    incident: Incident
    message: str
    thread: str
    attempts: int


@dataclass(frozen=True, kw_only=True)
class Usage:
    """Requests to models, and their estimated cost in US dollars."""

    requests: int = 0
    unpriced: int = 0  # requests that are missing from the cost
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_tokens: int = 0
    cache_read_tokens: int = 0
    cost: float = 0.0


@dataclass(frozen=True, kw_only=True)
class ModelUsage(Usage):
    """Everything one model did for one kind of work."""

    kind: str
    model: str


def next_milestone(count: int) -> int:
    return next((m for m in MILESTONES if m > count), 2 * count)


def _locked(method):
    """Run a method to its end before another thread may use the database."""

    @wraps(method)
    def run(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return run


def _delay(attempts: int) -> float:
    """Back off exponentially, up to 30 minutes."""
    return min(30 * 2 ** (attempts - 1), 1800)


def _connect(path: Path | str, uri: bool = False) -> sqlite3.Connection:
    return sqlite3.connect(path, isolation_level=None, timeout=10, check_same_thread=False, uri=uri)


def _connect_read_only(path: Path | str) -> sqlite3.Connection:
    """Open a database that exists, without being able to change it."""
    path = Path(path).resolve()
    uri = f"{path.as_uri()}?mode=ro"
    db = _connect(uri, uri=True)
    try:
        try:
            db.execute("SELECT 1 FROM sqlite_master").fetchone()
        except sqlite3.OperationalError:
            # Even reading needs a -wal file next to the database. If there is none and it cannot be
            # created, as in a read-only folder, then nobody is writing and it is not needed.
            if Path(f"{path}-wal").exists():
                raise
            db.close()
            db = _connect(f"{uri}&immutable=1", uri=True)
        db.execute("PRAGMA query_only = ON")
    except BaseException:
        db.close()
        raise
    return db


class Store:
    """Safe to share between threads: every public method holds the lock until it is done."""

    def __init__(
        self, path: Path | str, clock: Callable[[], float] = time.time, read_only: bool = False
    ):
        self._lock = threading.RLock()
        self._db = _connect_read_only(path) if read_only else _connect(path)
        self._db.row_factory = sqlite3.Row
        if not read_only:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)
        self._clock = clock

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        self._db.execute("BEGIN")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    @_locked
    def close(self) -> None:
        self._db.close()

    # File positions

    @_locked
    def position(self, path: str) -> tuple[int, int] | None:
        row = self._db.execute("SELECT inode, offset FROM positions WHERE path=?", (path,))
        found = row.fetchone()
        return (found["inode"], found["offset"]) if found else None

    @_locked
    def save_position(self, path: str, inode: int, offset: int) -> None:
        self._db.execute(
            "INSERT INTO positions VALUES (?,?,?) ON CONFLICT(path) "
            "DO UPDATE SET inode=excluded.inode, offset=excluded.offset",
            (path, inode, offset),
        )

    @_locked
    def forget_position(self, path: str) -> None:
        self._db.execute("DELETE FROM positions WHERE path=?", (path,))

    @_locked
    def cursor(self, name: str) -> str:
        row = self._db.execute("SELECT cursor FROM cursors WHERE name=?", (name,)).fetchone()
        return row["cursor"] if row else ""

    @_locked
    def save_cursor(self, name: str, cursor: str) -> None:
        self._db.execute("INSERT OR REPLACE INTO cursors VALUES (?,?)", (name, cursor))

    # Incidents

    @_locked
    def record(self, event: "ErrorEvent", quiet_seconds: float) -> tuple[int, bool]:
        """Count a repeat, or open a new incident. Returns (id, is_new)."""
        now = self._clock()
        row = self._db.execute(
            "SELECT id FROM incidents WHERE fingerprint=? AND last_seen>=? ORDER BY id DESC",
            (event.fingerprint, now - quiet_seconds),
        ).fetchone()
        if row:
            self._db.execute(
                "UPDATE incidents SET count=count+1, last_seen=? WHERE id=?", (now, row["id"])
            )
            return row["id"], False
        cursor = self._db.execute(
            "INSERT INTO incidents (fingerprint, source, signature, text, first_seen, last_seen) "
            "VALUES (?,?,?,?,?,?)",
            (event.fingerprint, event.source, event.signature, event.text, now, now),
        )
        return cursor.lastrowid, True

    @_locked
    def join_storm(self, incident_id: int, seconds: float, threshold: int) -> int | None:
        """During an outage, let one incident speak for all the new errors.

        If more than `threshold` incidents opened in the last `seconds`, those that still wait
        for an investigation are put behind the oldest one, and its id is returned. If that alert
        is already out, this incident becomes the next one: it is not investigated, but sent after
        `seconds` with everything that joined it by then. So no error goes unreported.
        """
        now = self._clock()
        rows = self._db.execute(
            "SELECT id, state, lead FROM incidents LEFT JOIN storms ON incident_id=id "
            "WHERE first_seen>=? ORDER BY id",
            (now - seconds,),
        ).fetchall()
        if len(rows) <= threshold:
            return None
        leads = {row["lead"] for row in rows if row["lead"]}
        leads |= {row["id"] for row in rows if not row["lead"] and row["id"] != incident_id}
        lead = next((n for n in sorted(leads) if self._state(n) in ("new", "ready")), None)
        with self._transaction():
            if lead is None:
                reason = f"many new errors at once, and incident #{min(leads)} was reported first"
                self._db.execute(
                    "UPDATE incidents SET state='ready', result=?, retry_at=? WHERE id=?",
                    (json.dumps({"reason": reason}), now + seconds, incident_id),
                )
                return None
            waiting = [row["id"] for row in rows if row["state"] == "new" and row["id"] != lead]
            self._group(waiting, lead)
        return lead

    def _state(self, incident_id: int) -> str:
        row = self._db.execute("SELECT state FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return row["state"] if row else ""

    def _group(self, incident_ids: list[int], lead: int) -> None:
        result = json.dumps({"reason": f"many new errors at once; see incident #{lead}"})
        for number in incident_ids:
            self._db.execute("UPDATE storms SET lead=? WHERE lead=?", (lead, number))
            self._db.execute("INSERT OR REPLACE INTO storms VALUES (?,?)", (number, lead))
            self._db.execute(
                "UPDATE incidents SET state='grouped', result=? WHERE id=?", (result, number)
            )

    @_locked
    def next_in_state(self, state: str) -> Incident | None:
        row = self._db.execute(
            _SELECT + "WHERE state=? AND retry_at<=? ORDER BY id LIMIT 1",
            (state, self._clock()),
        ).fetchone()
        return self._incident(row) if row else None

    @_locked
    def get(self, incident_id: int) -> Incident | None:
        row = self._db.execute(_SELECT + "WHERE id=?", (incident_id,)).fetchone()
        return self._incident(row) if row else None

    @_locked
    def recent(self, limit: int = 20) -> list[Incident]:
        rows = self._db.execute(_SELECT + "ORDER BY id DESC LIMIT ?", (limit,))
        return [self._incident(row) for row in rows]

    @_locked
    def previous(self, incident: Incident, limit: int = 3) -> list[Incident]:
        rows = self._db.execute(
            _SELECT + "WHERE fingerprint=? AND id<? AND result IS NOT NULL "
            "ORDER BY id DESC LIMIT ?",
            (incident.fingerprint, incident.id, limit),
        )
        return [self._incident(row) for row in rows]

    @_locked
    def others(self, incident: Incident, seconds: float, limit: int = 10) -> list[Incident]:
        """Different errors from around the same time, newest first."""
        rows = self._db.execute(
            _SELECT + "WHERE fingerprint<>? AND last_seen>=? AND first_seen<=? "
            "ORDER BY id DESC LIMIT ?",
            (
                incident.fingerprint,
                incident.first_seen - seconds,
                incident.last_seen + seconds,
                limit,
            ),
        )
        return [self._incident(row) for row in rows]

    @_locked
    def set_ready(self, incident_id: int, result: dict) -> None:
        self._db.execute(
            "UPDATE incidents SET state='ready', result=?, attempts=0, retry_at=0 WHERE id=?",
            (json.dumps(result), incident_id),
        )

    @_locked
    def set_ignored(self, incident_id: int, rule: str) -> None:
        with self._transaction():
            self._db.execute(
                "UPDATE incidents SET state='ignored', result=? WHERE id=?",
                (json.dumps({"reason": _IGNORED + rule}), incident_id),
            )
            # The rule is about this error only, so the next one speaks for the rest.
            rows = self._db.execute(
                "SELECT id FROM storms JOIN incidents ON id=incident_id "
                "WHERE lead=? AND state='grouped' ORDER BY id",
                (incident_id,),
            )
            if members := [row["id"] for row in rows]:
                self._db.execute("DELETE FROM storms WHERE incident_id=?", (members[0],))
                self._db.execute(
                    "UPDATE incidents SET state='new', result=NULL WHERE id=?", (members[0],)
                )
                self._group(members[1:], members[0])

    @_locked
    def set_sent(self, incident_id: int) -> None:
        self._db.execute("UPDATE incidents SET state='sent' WHERE id=?", (incident_id,))

    @_locked
    def set_unsent(self, incident_id: int) -> None:
        """Give up on an alert. It is still listed by `inci incidents`."""
        self._db.execute("UPDATE incidents SET state='unsent' WHERE id=?", (incident_id,))

    @_locked
    def retry_later(self, incident: Incident) -> int:
        """Try again after a while. Returns the number of failures so far."""
        attempts = incident.attempts + 1
        self._db.execute(
            "UPDATE incidents SET attempts=?, retry_at=? WHERE id=?",
            (attempts, self._clock() + _delay(attempts), incident.id),
        )
        return attempts

    @_locked
    def active_signatures(self, quiet_seconds: float) -> list[str]:
        rows = self._db.execute(
            "SELECT signature FROM incidents WHERE last_seen>=? ORDER BY id DESC LIMIT 30",
            (self._clock() - quiet_seconds,),
        )
        return [row["signature"] for row in rows]

    # Channels

    @_locked
    def settled_channels(self, kind: str, incident_id: int) -> dict[str, str]:
        """Channels that must not be tried again, as {name: sent or failed}."""
        rows = self._db.execute(
            "SELECT channel, state FROM deliveries "
            "WHERE kind=? AND incident_id=? AND state<>'waiting'",
            (kind, incident_id),
        )
        return {row["channel"]: row["state"] for row in rows}

    @_locked
    def settle_channel(self, kind: str, incident_id: int, channel: str, state: str) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO deliveries (kind, incident_id, channel, state) "
            "VALUES (?,?,?,?)",
            (kind, incident_id, channel, state),
        )

    @_locked
    def queue_delivery(self, kind: str, incident_id: int, channel: str) -> None:
        """Try this channel again later, because the others already have it."""
        self._db.execute(
            "INSERT OR REPLACE INTO deliveries VALUES (?,?,?,'waiting',1,?)",
            (kind, incident_id, channel, self._clock() + _delay(1)),
        )

    @_locked
    def next_delivery(self) -> Delivery | None:
        row = self._db.execute(
            "SELECT kind, incident_id, channel, attempts FROM deliveries "
            "WHERE state='waiting' AND retry_at<=? ORDER BY retry_at LIMIT 1",
            (self._clock(),),
        ).fetchone()
        if not row:
            return None
        incident = self.get(row["incident_id"])
        return Delivery(row["kind"], incident, row["channel"], row["attempts"])

    @_locked
    def retry_delivery(self, item: Delivery) -> int:
        """Try again after a while. Returns the number of failures so far."""
        attempts = item.attempts + 1
        self._db.execute(
            "UPDATE deliveries SET attempts=?, retry_at=? "
            "WHERE kind=? AND incident_id=? AND channel=?",
            (
                attempts,
                self._clock() + _delay(attempts),
                item.kind,
                item.incident.id,
                item.channel,
            ),
        )
        return attempts

    # Digest

    @_locked
    def due_digest(self, seconds: float) -> Period | None:
        """What the next digest covers, or None if it is too early. The first call starts it."""
        now = self._clock()
        cost, unpriced = self._db.execute(
            "SELECT COALESCE(SUM(cost), 0), COALESCE(SUM(unpriced), 0) FROM model_usage"
        ).fetchone()
        last = self._db.execute("SELECT * FROM digest").fetchone()
        if last is None:
            self.finish_digest(Period(now, now, 0, 0, cost, unpriced))
            return None
        if now - last["sent_at"] < seconds:
            return None
        spent = (cost - last["cost"], unpriced - last["unpriced"])
        return Period(last["sent_at"], now, *spent, cost, unpriced)

    @_locked
    def finish_digest(self, period: Period) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO digest VALUES (1,?,?,?)",
            (period.until, period.total_cost, period.total_unpriced),
        )

    @_locked
    def started_between(self, since: float, until: float) -> list[Incident]:
        """Incidents that opened in this time, the most frequent first."""
        rows = self._db.execute(
            _SELECT + "WHERE first_seen>=? AND first_seen<? ORDER BY count DESC, id",
            (since, until),
        )
        return [self._incident(row) for row in rows]

    # Feedback

    @_locked
    def save_alert(self, incident_id: int, channel: str, message: str, thread: str = "") -> None:
        with self._transaction():
            self._db.execute(
                "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?)",
                (incident_id, channel, message, self._clock()),
            )
            self._db.execute(
                "INSERT OR REPLACE INTO live_alerts (incident_id, thread) VALUES (?,?)",
                (incident_id, thread),
            )

    @_locked
    def set_shown(self, incident: Incident) -> None:
        """Remember what the message shows now: the incident as it was when that was sent."""
        self._db.execute(
            "UPDATE live_alerts SET next_count=?, verdict=?, pull=?, attempts=0, retry_at=0 "
            "WHERE incident_id=?",
            (
                next_milestone(incident.count),
                incident.verdict or "",
                incident.pull or "",
                incident.id,
            ),
        )

    @_locked
    def next_outdated_alert(self) -> OutdatedAlert | None:
        """A message to update: more repeats, a pull request, or a new verdict from anywhere."""
        row = self._db.execute(
            "SELECT id, alerts.message, live.thread, live.attempts FROM live_alerts AS live "
            "JOIN alerts USING (incident_id) JOIN incidents ON id=incident_id "
            "LEFT JOIN feedback USING (incident_id) LEFT JOIN pulls USING (incident_id) "
            "WHERE live.retry_at<=? AND (count>=live.next_count "
            "OR COALESCE(feedback.verdict, '')<>live.verdict "
            "OR COALESCE(pulls.url, '')<>live.pull) ORDER BY id LIMIT 1",
            (self._clock(),),
        ).fetchone()
        if not row:
            return None
        return OutdatedAlert(self.get(row["id"]), row["message"], row["thread"], row["attempts"])

    @_locked
    def retry_update(self, alert: OutdatedAlert) -> int:
        """Try again after a while. Returns the number of failures so far."""
        attempts = alert.attempts + 1
        self._db.execute(
            "UPDATE live_alerts SET attempts=?, retry_at=? WHERE incident_id=?",
            (attempts, self._clock() + _delay(attempts), alert.incident.id),
        )
        return attempts

    @_locked
    def stop_updating(self, incident_id: int) -> None:
        """The message is gone, or can no longer be changed."""
        self._db.execute("DELETE FROM live_alerts WHERE incident_id=?", (incident_id,))

    @_locked
    def recent_alerts(self, max_age: float, limit: int) -> list[tuple[int, str, str]]:
        """Alerts with a diagnosis that people can judge."""
        rows = self._db.execute(
            "SELECT incident_id, channel, message FROM alerts JOIN incidents ON id=incident_id "
            "WHERE sent_at>=? AND json_extract(result, '$.report') IS NOT NULL "
            "ORDER BY incident_id DESC LIMIT ?",
            (self._clock() - max_age, limit),
        )
        return [tuple(row) for row in rows]

    @_locked
    def set_feedback(self, incident_id: int, verdict: str, note: str = "") -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO feedback VALUES (?,?,?,'cli')", (incident_id, verdict, note)
        )

    @_locked
    def set_reaction(self, incident_id: int, verdict: str | None) -> None:
        """Follow the reactions, unless someone already answered with `inci feedback`."""
        if verdict is None:
            self._db.execute(
                "DELETE FROM feedback WHERE incident_id=? AND origin='discord'", (incident_id,)
            )
            return
        self._db.execute(
            "INSERT INTO feedback VALUES (?,?,'','discord') ON CONFLICT(incident_id) "
            "DO UPDATE SET verdict=excluded.verdict WHERE origin='discord'",
            (incident_id, verdict),
        )

    @_locked
    def queue_draft(self, incident_id: int) -> None:
        self._db.execute("INSERT OR IGNORE INTO drafts (incident_id) VALUES (?)", (incident_id,))

    @_locked
    def next_draft(self) -> Incident | None:
        row = self._db.execute(_SELECT + "WHERE drafts.outcome='' ORDER BY id LIMIT 1").fetchone()
        return self._incident(row) if row else None

    @_locked
    def finish_draft(self, incident_id: int, outcome: str) -> None:
        self._db.execute("UPDATE drafts SET outcome=? WHERE incident_id=?", (outcome, incident_id))

    @_locked
    def has_pull(self, fingerprint: str) -> bool:
        """Whether this error already has a pull request, from any of its incidents."""
        return bool(
            self._db.execute(
                "SELECT 1 FROM pulls JOIN incidents ON id=incident_id WHERE fingerprint=? LIMIT 1",
                (fingerprint,),
            ).fetchone()
        )

    @_locked
    def save_pull(self, incident_id: int, url: str, announce: bool = False) -> None:
        with self._transaction():
            self._db.execute("INSERT OR REPLACE INTO pulls VALUES (?,?)", (incident_id, url))
            if announce:
                self._db.execute(
                    "INSERT OR REPLACE INTO announcements (incident_id) VALUES (?)", (incident_id,)
                )

    @_locked
    def next_announcement(self) -> Announcement | None:
        row = self._db.execute(
            "SELECT incident_id, url, attempts FROM announcements JOIN pulls USING (incident_id) "
            "WHERE retry_at<=? ORDER BY incident_id LIMIT 1",
            (self._clock(),),
        ).fetchone()
        return Announcement(**dict(row)) if row else None

    @_locked
    def retry_announcement(self, item: Announcement) -> int:
        """Try again after a while. Returns the number of failures so far."""
        attempts = item.attempts + 1
        self._db.execute(
            "UPDATE announcements SET attempts=?, retry_at=? WHERE incident_id=?",
            (attempts, self._clock() + _delay(attempts), item.incident_id),
        )
        return attempts

    @_locked
    def finish_announcement(self, incident_id: int) -> None:
        self._db.execute("DELETE FROM announcements WHERE incident_id=?", (incident_id,))

    @_locked
    def diagnoses(self) -> list[Incident]:
        rows = self._db.execute(_SELECT + "WHERE result IS NOT NULL ORDER BY id")
        found = [self._incident(row) for row in rows]
        return [incident for incident in found if incident.result.get("report")]

    # Statistics

    @_locked
    def add_usage(
        self,
        kind: str,
        model: str,
        cost: float | None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cache_creation_tokens: int = 0,
        cache_read_tokens: int = 0,
    ) -> None:
        """Count one request to a model. A cost of None means that its price is not known."""
        usage = Usage(
            requests=1,
            unpriced=int(cost is None),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_creation_tokens=cache_creation_tokens,
            cache_read_tokens=cache_read_tokens,
            cost=cost or 0.0,
        )
        with self._transaction():
            self._add_usage("model_usage", {"kind": kind, "model": model}, usage)
            self._add_usage("daily_usage", {"day": self._today()}, usage)

    def _add_usage(self, table: str, key: dict[str, str], usage: Usage) -> None:
        added = asdict(usage)
        columns = ", ".join([*key, *added])
        marks = ",".join("?" * (len(key) + len(added)))
        sums = ", ".join(f"{name}={name}+excluded.{name}" for name in added)
        self._db.execute(
            f"INSERT INTO {table} ({columns}) VALUES ({marks}) "  # noqa: S608
            f"ON CONFLICT({', '.join(key)}) DO UPDATE SET {sums}",
            (*key.values(), *added.values()),
        )

    @_locked
    def usage_today(self) -> Usage:
        """Everything since midnight UTC, also from before a restart."""
        columns = ", ".join(field.name for field in fields(Usage))
        row = self._db.execute(
            f"SELECT {columns} FROM daily_usage WHERE day=?",  # noqa: S608
            (self._today(),),
        ).fetchone()
        return Usage(**dict(row)) if row else Usage()

    @_locked
    def model_usage(self) -> list[ModelUsage]:
        rows = self._db.execute("SELECT * FROM model_usage ORDER BY kind, cost DESC, model")
        return [ModelUsage(**dict(row)) for row in rows]

    @_locked
    def ignored_rules(self) -> list[tuple[str, int]]:
        """How many incidents each of the owner's rules silenced, most first."""
        rows = self._db.execute(
            "SELECT json_extract(result, '$.reason') AS reason, COUNT(*) AS total FROM incidents "
            "WHERE state='ignored' GROUP BY reason ORDER BY total DESC, reason"
        )
        return [((row["reason"] or "").removeprefix(_IGNORED), row["total"]) for row in rows]

    @_locked
    def noisiest_errors(self, limit: int = 5) -> list[tuple[str, int, int]]:
        """(newest signature, times seen, incidents) of the most frequent errors."""
        rows = self._db.execute(  # with MAX(id), SQLite takes the signature from that row
            "SELECT signature, SUM(count) AS seen, COUNT(*) AS incidents, MAX(id) FROM incidents "
            "GROUP BY fingerprint ORDER BY seen DESC, MAX(id) DESC LIMIT ?",
            (limit,),
        )
        return [(row["signature"], row["seen"], row["incidents"]) for row in rows]

    @_locked
    def noisiest_sources(self, limit: int = 5) -> list[tuple[str, int, int]]:
        """(log, times an error was seen in it, incidents)."""
        rows = self._db.execute(
            "SELECT source, SUM(count) AS seen, COUNT(*) AS incidents FROM incidents "
            "GROUP BY source ORDER BY seen DESC, source LIMIT ?",
            (limit,),
        )
        return [tuple(row) for row in rows]

    @_locked
    def states(self) -> list[tuple[str, int, int]]:
        """(state, incidents, times an error was seen in them), most first."""
        rows = self._db.execute(
            "SELECT state, COUNT(*) AS total, SUM(count) FROM incidents "
            "GROUP BY state ORDER BY total DESC, state"
        )
        return [tuple(row) for row in rows]

    @_locked
    def sources(self) -> list[str]:
        rows = self._db.execute("SELECT DISTINCT source FROM incidents ORDER BY source")
        return [row["source"] for row in rows]

    @_locked
    def verdicts(self) -> list[tuple[str, str, str | None, int]]:
        """(confidence, model, verdict or None, how many) of all diagnoses."""
        rows = self._db.execute(
            "SELECT json_extract(result, '$.report.confidence') AS confidence, "
            "COALESCE(json_extract(result, '$.model'), 'unknown') AS model, verdict, COUNT(*) "
            "FROM incidents LEFT JOIN feedback ON incident_id=id "
            "WHERE json_extract(result, '$.report') IS NOT NULL "
            "GROUP BY 1, 2, 3 ORDER BY COUNT(*) DESC, 1, 2"
        )
        return [tuple(row) for row in rows]

    @_locked
    def find(
        self,
        state: str = "",
        confidence: str = "",
        sources: list[str] | None = None,
        text: str = "",
    ) -> list[tuple[int, float]]:
        """(id, time it opened) of the matching incidents, newest first.

        The confidence "none" stands for incidents without a diagnosis.
        """
        where, values = ["1"], []
        if state:
            where.append("state=?")
            values.append(state)
        if confidence:
            where.append("COALESCE(json_extract(result, '$.report.confidence'), 'none')=?")
            values.append(confidence)
        if sources is not None:
            where.append(f"source IN ({','.join('?' * len(sources))})")
            values += sources
        if text:
            escaped = re.sub(r"([\\%_])", r"\\\1", text)
            where.append(f"({_SEARCHED}) LIKE ? ESCAPE '\\'")
            values.append(f"%{escaped}%")
        rows = self._db.execute(
            "SELECT id, first_seen FROM incidents LEFT JOIN feedback ON incident_id=id "  # noqa: S608
            f"WHERE {' AND '.join(where)} ORDER BY id DESC",
            values,
        )
        return [tuple(row) for row in rows]

    # Lines waiting for the AI reader

    @_locked
    def add_unread(self, rows: list[tuple]) -> None:
        if not rows:
            return
        with self._transaction():
            self._db.executemany(
                "INSERT INTO unread (source, identity, shape, first, last, count) "
                "VALUES (?,?,?,?,?,?) ON CONFLICT(source, shape) "
                "DO UPDATE SET last=excluded.last, count=count+excluded.count",
                rows,
            )
            self._db.execute(
                "DELETE FROM unread WHERE id <= (SELECT MAX(id) FROM unread) - ?", (MAX_UNREAD,)
            )

    @_locked
    def unread(self) -> list[SeenLine]:
        rows = self._db.execute(
            "SELECT id, source, identity, first, last, count FROM unread ORDER BY source, id"
        )
        return [SeenLine(**dict(row)) for row in rows]

    @_locked
    def clear_unread(self, read: list[SeenLine] | None = None) -> None:
        """Forget the lines that were read, but not those that arrived in the meantime."""
        if read is None:
            read = self.unread()
        with self._transaction():
            self._db.executemany(
                "UPDATE unread SET count=count-?, first=last WHERE id=?",
                [(line.count, line.id) for line in read],
            )
            self._db.execute("DELETE FROM unread WHERE count<=0")

    # Daily limits

    @_locked
    def try_use_investigation(self, limit: int) -> bool:
        return self._try_use("", limit)

    @_locked
    def try_use_pull(self, limit: int) -> bool:
        return self._try_use("pr ", limit)

    @_locked
    def try_use_scan(self, limit: int) -> bool:
        return self._try_use("scan ", limit)

    def _today(self) -> str:
        return datetime.fromtimestamp(self._clock(), UTC).date().isoformat()

    def _try_use(self, kind: str, limit: int) -> bool:
        day = kind + self._today()
        self._db.execute("INSERT OR IGNORE INTO usage VALUES (?, 0)", (day,))
        cursor = self._db.execute(
            "UPDATE usage SET investigations=investigations+1 WHERE day=? AND investigations<?",
            (day, limit),
        )
        return cursor.rowcount == 1

    def _incident(self, row: sqlite3.Row) -> Incident:
        values = dict(row)
        values["result"] = json.loads(values["result"]) if values["result"] else None
        rows = self._db.execute(
            "SELECT id, signature FROM storms JOIN incidents ON id=incident_id "
            "WHERE lead=? ORDER BY id",
            (values["id"],),
        )
        values["grouped"] = tuple(f"#{member['id']} {member['signature']}" for member in rows)
        return Incident(**values)
