"""Tests for the report rendering layer (console / CSV / HTML+charts)."""

from __future__ import annotations

from datetime import datetime

from soc_dashboard import report
from soc_dashboard.models import Alert

SAMPLE = [
    Alert(detector="brute_force", category="Brute Force", severity="high",
          account="jsmith", source_ip="198.51.100.99", summary="8 failed logons",
          first_seen=datetime(2024, 1, 15, 8, 0), last_seen=datetime(2024, 1, 15, 8, 4),
          evidence={"failed_logon_count": 8}),
    Alert(detector="impossible_travel", category="Impossible Travel", severity="medium",
          account="mwong", source_ip="198.51.100.40", summary="Melbourne then New York",
          first_seen=datetime(2024, 1, 15, 9, 0), last_seen=datetime(2024, 1, 15, 9, 25),
          evidence={"distance_km": 16671.7}),
]


def test_console_report_lists_all_alerts_and_counts():
    text = report.to_console(SAMPLE)
    assert "jsmith" in text
    assert "mwong" in text
    assert "2 alert(s)" in text
    assert "1 high" in text and "1 medium" in text


def test_console_report_handles_empty_alerts():
    assert report.to_console([]) == "No suspicious activity detected."


def test_csv_report_round_trips_core_fields():
    text = report.to_csv(SAMPLE)
    lines = text.strip().splitlines()
    assert lines[0].startswith("severity,category,detector")
    assert any("jsmith" in line for line in lines)
    assert any("brute_force" in line for line in lines)


def test_html_report_includes_charts_and_alerts():
    text = report.to_html(SAMPLE, csv_path="events.csv", event_count=42)
    assert "<html" in text
    assert "jsmith" in text
    assert "events.csv" in text
    assert "42 events ingested" in text
    assert 'class="badge high"' in text
    assert 'class="badge medium"' in text
    # Charts are embedded as base64 PNG data URIs
    assert "data:image/png;base64," in text


def test_html_report_handles_empty_alerts():
    text = report.to_html([], csv_path="events.csv", event_count=10)
    assert "No suspicious activity detected." in text
    assert "No alerts to chart." in text
