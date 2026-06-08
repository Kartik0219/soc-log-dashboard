"""Tests for the CSV ingestion and SQLite storage layers in isolation
from the detection logic above them."""

from __future__ import annotations

from pathlib import Path

import pytest

from soc_dashboard import db
from soc_dashboard.ingest import load_events
from soc_dashboard.models import EVT_LOGON_FAILURE, EVT_LOGON_SUCCESS

FIXTURES = Path(__file__).parent / "fixtures"


def _csv(name: str) -> str:
    path = FIXTURES / name
    if not path.exists():
        pytest.skip(f"fixture {name} missing - run tests/fixtures/generate.py")
    return str(path)


def test_load_events_parses_and_sorts_by_timestamp():
    events = load_events(_csv("priv_escalation.csv"))
    assert len(events) == 8
    timestamps = [e.timestamp for e in events]
    assert timestamps == sorted(timestamps)


def test_load_events_rejects_missing_required_columns(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("timestamp,event_id\n2024-01-15T08:00:00,4624\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing required column"):
        load_events(str(bad))


def test_load_events_rejects_malformed_rows(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text(
        "timestamp,event_id,account\nnot-a-timestamp,4624,jsmith\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="malformed row"):
        load_events(str(bad))


def test_insert_and_fetch_round_trip():
    events = load_events(_csv("brute_force.csv"))
    conn = db.connect()  # in-memory
    inserted = db.insert_events(conn, events)
    assert inserted == len(events) == 8
    assert db.event_count(conn) == 8

    fetched = db.fetch_events(conn)
    assert len(fetched) == 8
    assert all(e.account == "jsmith" for e in fetched)
    assert [e.timestamp for e in fetched] == sorted(e.timestamp for e in fetched)
    conn.close()


def test_fetch_events_filters_by_event_id():
    events = load_events(_csv("impossible_travel.csv"))
    conn = db.connect()
    db.insert_events(conn, events)

    successes = db.fetch_events(conn, event_ids=[EVT_LOGON_SUCCESS])
    failures = db.fetch_events(conn, event_ids=[EVT_LOGON_FAILURE])
    assert len(successes) == 2
    assert len(failures) == 0
    conn.close()
