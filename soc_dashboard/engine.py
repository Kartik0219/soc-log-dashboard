"""Orchestrates ingesting a log CSV into SQLite and running every
detector against the stored events."""

from __future__ import annotations

import sqlite3

from . import attack, db
from .detectors import DETECTORS
from .ingest import load_events
from .models import Alert


def analyze(csv_path: str, db_path: str = ":memory:",
            enabled: list[str] | None = None) -> tuple[list[Alert], sqlite3.Connection]:
    """Ingest `csv_path` into SQLite and run the requested detectors.

    Returns the alerts plus the live connection so callers (e.g. the
    CLI's --keep-db option, or the report layer's chart queries) can
    keep exploring the data with their own SQL.
    """
    names = enabled or list(DETECTORS.keys())
    unknown = set(names) - set(DETECTORS.keys())
    if unknown:
        raise ValueError(f"Unknown detector(s): {', '.join(sorted(unknown))}")

    events = load_events(csv_path)
    conn = db.connect(db_path)
    db.insert_events(conn, events)

    stored_events = db.fetch_events(conn)

    alerts: list[Alert] = []
    for name in names:
        alerts.extend(DETECTORS[name].detect(stored_events))

    # Tag each alert with the ATT&CK technique(s) its detector represents.
    for alert in alerts:
        alert.techniques = attack.techniques_for(alert.detector)

    alerts.sort(key=lambda a: a.first_seen)
    return alerts, conn
