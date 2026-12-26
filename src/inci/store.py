"""SQLite state: file positions, incidents and the daily investigation count."""

import json
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .detector import ErrorEvent

_SCHEMA = """
CREATE TABLE IF NOT EXISTS positions (
    path TEXT PRIMARY KEY, inode INTEGER NOT NULL, offset INTEGER NOT NULL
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
    state TEXT NOT NULL DEFAULT 'new',      -- new -> ready -> sent
    attempts INTEGER NOT NULL DEFAULT 0,    -- failures in the current state
    retry_at REAL NOT NULL DEFAULT 0,
    result TEXT                             -- JSON: report, or the reason there is none
);
CREATE INDEX IF NOT EXISTS incidents_fingerprint ON incidents (fingerprint, last_seen);
CREATE TABLE IF NOT EXISTS usage (day TEXT PRIMARY KEY, investigations INTEGER NOT NULL);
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


class Store:
    def __init__(self, path: Path | str, clock: Callable[[], float] = time.time):
        self._db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)
        self._clock = clock

    def close(self) -> None:
        self._db.close()

    # File positions

    def position(self, path: str) -> tuple[int, int] | None:
        row = self._db.execute("SELECT inode, offset FROM positions WHERE path=?", (path,))
        found = row.fetchone()
        return (found["inode"], found["offset"]) if found else None

    def save_position(self, path: str, inode: int, offset: int) -> None:
        self._db.execute(
            "INSERT INTO positions VALUES (?,?,?) ON CONFLICT(path) "
            "DO UPDATE SET inode=excluded.inode, offset=excluded.offset",
            (path, inode, offset),
        )

    # Incidents

    def record(self, event: ErrorEvent, quiet_seconds: float) -> tuple[int, bool]:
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

    def next_in_state(self, state: str) -> Incident | None:
        row = self._db.execute(
            "SELECT * FROM incidents WHERE state=? AND retry_at<=? ORDER BY id LIMIT 1",
            (state, self._clock()),
        ).fetchone()
        return self._incident(row) if row else None

    def get(self, incident_id: int) -> Incident | None:
        row = self._db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return self._incident(row) if row else None

    def recent(self, limit: int = 20) -> list[Incident]:
        rows = self._db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,))
        return [self._incident(row) for row in rows]

    def previous(self, incident: Incident, limit: int = 3) -> list[Incident]:
        rows = self._db.execute(
            "SELECT * FROM incidents WHERE fingerprint=? AND id<? AND result IS NOT NULL "
            "ORDER BY id DESC LIMIT ?",
            (incident.fingerprint, incident.id, limit),
        )
        return [self._incident(row) for row in rows]

    def set_ready(self, incident_id: int, result: dict) -> None:
        self._db.execute(
            "UPDATE incidents SET state='ready', result=?, attempts=0, retry_at=0 WHERE id=?",
            (json.dumps(result), incident_id),
        )

    def set_sent(self, incident_id: int) -> None:
        self._db.execute("UPDATE incidents SET state='sent' WHERE id=?", (incident_id,))

    def retry_later(self, incident: Incident) -> int:
        """Back off exponentially, up to 30 minutes. Returns the number of failures so far."""
        attempts = incident.attempts + 1
        delay = min(30 * 2 ** (attempts - 1), 1800)
        self._db.execute(
            "UPDATE incidents SET attempts=?, retry_at=? WHERE id=?",
            (attempts, self._clock() + delay, incident.id),
        )
        return attempts

    # Daily limit

    def try_use_investigation(self, limit: int) -> bool:
        day = datetime.fromtimestamp(self._clock(), UTC).date().isoformat()
        self._db.execute("INSERT OR IGNORE INTO usage VALUES (?, 0)", (day,))
        cursor = self._db.execute(
            "UPDATE usage SET investigations=investigations+1 WHERE day=? AND investigations<?",
            (day, limit),
        )
        return cursor.rowcount == 1

    @staticmethod
    def _incident(row: sqlite3.Row) -> Incident:
        values = dict(row)
        values["result"] = json.loads(values["result"]) if values["result"] else None
        return Incident(**values)
