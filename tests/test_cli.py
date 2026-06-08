"""CLI smoke tests covering exit codes, report generation, and --db persistence."""

from __future__ import annotations

from pathlib import Path

import pytest

from soc_dashboard import db
from soc_dashboard.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def _csv(name: str) -> str:
    path = FIXTURES / name
    if not path.exists():
        pytest.skip(f"fixture {name} missing - run tests/fixtures/generate.py")
    return str(path)


def test_main_returns_zero_when_clean(capsys):
    rc = main([_csv("normal.csv")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "No suspicious activity detected." in out
    assert "events ingested" in out


def test_main_returns_nonzero_when_alerts_present(capsys):
    rc = main([_csv("brute_force.csv"), "--checks", "brute_force"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "jsmith" in out


def test_main_writes_csv_and_html_reports(tmp_path, capsys):
    csv_path = tmp_path / "alerts.csv"
    html_path = tmp_path / "dashboard.html"
    rc = main([
        _csv("brute_force.csv"), "--checks", "brute_force", "-q",
        "--csv", str(csv_path), "--html", str(html_path),
    ])
    out = capsys.readouterr().out
    assert rc == 1
    assert out == ""  # -q suppresses the console table
    assert csv_path.exists() and "jsmith" in csv_path.read_text(encoding="utf-8")
    assert html_path.exists() and "jsmith" in html_path.read_text(encoding="utf-8")


def test_main_persists_events_to_sqlite_file(tmp_path, capsys):
    db_path = tmp_path / "events.sqlite3"
    rc = main([_csv("normal.csv"), "--db", str(db_path), "-q"])
    capsys.readouterr()
    assert rc == 0
    assert db_path.exists()

    conn = db.connect(str(db_path))
    assert db.event_count(conn) == 11  # normal.csv has 11 rows
    conn.close()


def test_main_errors_on_missing_file(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["does-not-exist.csv"])
    assert exc_info.value.code == 2
    assert "log file not found" in capsys.readouterr().err


def test_main_errors_on_malformed_csv(tmp_path, capsys):
    bad = tmp_path / "bad.csv"
    bad.write_text("timestamp,event_id\n2024-01-15T08:00:00,4624\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        main([str(bad)])
    assert exc_info.value.code == 2
    assert "missing required column" in capsys.readouterr().err
