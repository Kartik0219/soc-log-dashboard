"""SQLite storage layer: schema, ingestion, and shared query helpers.

Detectors operate on the in-memory `LogEvent` list returned by
`load_events`, but persisting to SQLite is the part of the brief this
project is built to demonstrate — it gives you a queryable record you
can revisit, join across runs, and explore with any SQL client.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime

from .models import LogEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       TEXT    NOT NULL,
    event_id        INTEGER NOT NULL,
    account         TEXT    NOT NULL,
    source_ip       TEXT,
    logon_type      INTEGER,
    workstation     TEXT,
    target_account  TEXT,
    group_name      TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp  ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_event_id   ON events (event_id);
CREATE INDEX IF NOT EXISTS idx_events_account    ON events (account);
CREATE INDEX IF NOT EXISTS idx_events_source_ip  ON events (source_ip);
"""


def connect(db_path: str = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def insert_events(conn: sqlite3.Connection, events: list[LogEvent]) -> int:
    """Bulk-insert events and return the number of rows written."""
    conn.executemany(
        "INSERT INTO events (timestamp, event_id, account, source_ip, logon_type, "
        "workstation, target_account, group_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (e.to_row() for e in events),
    )
    conn.commit()
    return len(events)


def fetch_events(conn: sqlite3.Connection, event_ids: list[int] | None = None) -> list[LogEvent]:
    """Read events back out of the database as LogEvent objects, time-ordered.

    Detectors call this rather than holding onto the original in-memory
    list — that keeps SQLite as the single source of truth for the run
    and means the same detection logic works whether events came from a
    fresh ingest or an existing database file passed on the CLI.
    """
    sql = "SELECT * FROM events"
    params: tuple = ()
    if event_ids:
        placeholders = ", ".join("?" for _ in event_ids)
        sql += f" WHERE event_id IN ({placeholders})"
        params = tuple(event_ids)
    sql += " ORDER BY timestamp"

    rows = conn.execute(sql, params).fetchall()
    return [
        LogEvent(
            timestamp=datetime.fromisoformat(r["timestamp"]),
            event_id=r["event_id"],
            account=r["account"],
            source_ip=r["source_ip"],
            logon_type=r["logon_type"],
            workstation=r["workstation"],
            target_account=r["target_account"],
            group_name=r["group_name"],
        )
        for r in rows
    ]


def event_count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
