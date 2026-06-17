"""Tests for MITRE ATT&CK technique tagging (soc_dashboard.attack + engine wiring)."""

from __future__ import annotations

import os
import re

from soc_dashboard import attack
from soc_dashboard.engine import analyze

_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def test_catalog_ids_are_wellformed():
    for key, tech in attack.TECHNIQUES.items():
        assert _ID_RE.match(key), f"bad technique id: {key}"
        assert tech.id == key
        assert tech.name and tech.tactic


def test_url_format():
    assert attack.url("T1110") == "https://attack.mitre.org/techniques/T1110/"
    assert attack.url("T1110.001") == "https://attack.mitre.org/techniques/T1110/001/"


def test_mapping_ids_all_in_catalog():
    for detector, ids in attack.DETECTOR_TECHNIQUES.items():
        assert ids, f"{detector} maps to no techniques"
        for tid in ids:
            assert tid in attack.TECHNIQUES, f"{tid} ({detector}) missing from catalog"


def test_techniques_for():
    assert attack.techniques_for("brute_force") == ["T1110.001"]
    assert attack.techniques_for("password_spray") == ["T1110.003"]
    assert attack.techniques_for("priv_escalation_fast_track") == ["T1136", "T1098"]
    assert attack.techniques_for("nonexistent") == []


def test_engine_tags_brute_force_alert():
    alerts, conn = analyze(os.path.join(_FIXTURES, "brute_force.csv"))
    conn.close()
    bf = [a for a in alerts if a.detector == "brute_force"]
    assert bf, "brute_force fixture should raise a brute_force alert"
    assert "T1110.001" in bf[0].techniques
    assert "techniques" in bf[0].as_row()


def test_every_fixture_alert_is_tagged():
    # Whatever each fixture triggers, the engine must tag it with >=1 technique.
    for fixture in ("brute_force.csv", "password_spray.csv",
                    "impossible_travel.csv", "priv_escalation.csv"):
        alerts, conn = analyze(os.path.join(_FIXTURES, fixture))
        conn.close()
        assert alerts, f"{fixture} should trigger at least one alert"
        for a in alerts:
            assert a.techniques, f"{a.detector} produced an untagged alert"
