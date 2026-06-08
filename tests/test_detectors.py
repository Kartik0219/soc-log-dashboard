"""End-to-end detector tests against small synthetic log fixtures.

Each fixture isolates exactly one suspicious pattern (or none, for
normal.csv) so we can assert both that real signals are caught and
that benign activity stays quiet — mirroring the approach used for the
PCAP analyzer's synthetic captures.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from soc_dashboard.engine import analyze

FIXTURES = Path(__file__).parent / "fixtures"


def _csv(name: str) -> str:
    path = FIXTURES / name
    if not path.exists():
        pytest.skip(f"fixture {name} missing - run tests/fixtures/generate.py")
    return str(path)


def _run(name: str, **kwargs):
    alerts, conn = analyze(_csv(name), **kwargs)
    conn.close()
    return alerts


def test_normal_traffic_produces_no_alerts():
    assert _run("normal.csv") == []


def test_brute_force_is_detected():
    alerts = _run("brute_force.csv", enabled=["brute_force"])
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detector == "brute_force"
    assert alert.account == "jsmith"
    assert alert.source_ip == "198.51.100.99"
    assert alert.evidence["failed_logon_count"] >= 6


def test_password_spray_is_detected():
    alerts = _run("password_spray.csv", enabled=["brute_force"])
    spray = [a for a in alerts if a.detector == "password_spray"]
    assert len(spray) == 1
    alert = spray[0]
    assert alert.source_ip == "203.0.113.250"
    assert len(alert.evidence["targeted_accounts"]) >= 5


def test_impossible_travel_is_detected():
    alerts = _run("impossible_travel.csv", enabled=["impossible_travel"])
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.account == "mwong"
    assert alert.evidence["from_location"] == "Melbourne, AU"
    assert alert.evidence["to_location"] == "New York, US"
    assert alert.evidence["implied_speed_kmh"] > 1100


def test_priv_escalation_chains_are_detected():
    alerts = _run("priv_escalation.csv", enabled=["priv_escalation"])
    detectors = {a.detector for a in alerts}
    assert "priv_escalation_fast_track" in detectors
    assert "priv_escalation_post_compromise" in detectors

    fast_track = next(a for a in alerts if a.detector == "priv_escalation_fast_track")
    assert fast_track.account == "svc_backup"
    assert fast_track.evidence["group"] == "Domain Admins"

    post_compromise = next(a for a in alerts if a.detector == "priv_escalation_post_compromise")
    assert post_compromise.account == "tjones"
    assert post_compromise.evidence["group"] == "Administrators"
    assert post_compromise.evidence["failed_logon_count"] >= 4


def test_normal_account_creation_flow_does_not_trigger_fast_track():
    # normal.csv contains an account creation followed by a group addition,
    # but with a multi-day gap and a non-sensitive group - should stay quiet.
    alerts = _run("normal.csv", enabled=["priv_escalation"])
    assert alerts == []


def test_alerts_are_sorted_chronologically():
    alerts = _run("priv_escalation.csv")
    timestamps = [a.first_seen for a in alerts]
    assert timestamps == sorted(timestamps)


def test_unknown_detector_name_raises():
    with pytest.raises(ValueError, match="Unknown detector"):
        _run("normal.csv", enabled=["not_a_real_detector"])


def test_running_a_subset_only_invokes_those_detectors():
    alerts = _run("brute_force.csv", enabled=["impossible_travel", "priv_escalation"])
    assert alerts == []
