"""A small, curated slice of the MITRE ATT&CK catalog for the SOC dashboard.

Every detector maps to the ATT&CK technique(s) it represents, so alerts speak the
same language as enterprise SIEM/EDR content (this is exactly how Sigma rules and
SIEM detections reference ATT&CK). ``TECHNIQUES`` is the lookup table;
``DETECTOR_TECHNIQUES`` maps each detector's ``Alert.detector`` name to its IDs.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str


#: ID -> Technique. Only the techniques this tool's detectors map to.
TECHNIQUES: dict[str, "Technique"] = {
    "T1110":     Technique("T1110", "Brute Force", "Credential Access"),
    "T1110.001": Technique("T1110.001", "Password Guessing", "Credential Access"),
    "T1110.003": Technique("T1110.003", "Password Spraying", "Credential Access"),
    "T1078":     Technique("T1078", "Valid Accounts", "Defense Evasion"),
    "T1136":     Technique("T1136", "Create Account", "Persistence"),
    "T1098":     Technique("T1098", "Account Manipulation", "Privilege Escalation"),
}

#: Detector name (``Alert.detector``) -> the ATT&CK technique IDs it represents.
DETECTOR_TECHNIQUES: dict[str, list[str]] = {
    "brute_force": ["T1110.001"],
    "password_spray": ["T1110.003"],
    "impossible_travel": ["T1078"],
    "priv_escalation_fast_track": ["T1136", "T1098"],
    "priv_escalation_post_compromise": ["T1110", "T1098"],
}


def techniques_for(detector: str) -> list[str]:
    """ATT&CK technique IDs for a detector name (empty list if unmapped)."""
    return list(DETECTOR_TECHNIQUES.get(detector, []))


def url(technique_id: str) -> str:
    """Canonical attack.mitre.org URL for a technique or sub-technique ID."""
    base, _, sub = technique_id.partition(".")
    tail = f"{sub}/" if sub else ""
    return f"https://attack.mitre.org/techniques/{base}/{tail}"


def name(technique_id: str) -> str:
    """Human-readable technique name, falling back to the bare ID if unknown."""
    tech = TECHNIQUES.get(technique_id)
    return tech.name if tech else technique_id


def label(technique_id: str) -> str:
    """Compact ``"T1110.001 Password Guessing"`` label for output / badges."""
    tech = TECHNIQUES.get(technique_id)
    return f"{technique_id} {tech.name}" if tech else technique_id


def enrich(ids: list[str]) -> list[dict[str, str]]:
    """Expand technique IDs into ``{id, name, tactic, url}`` dicts."""
    out: list[dict[str, str]] = []
    for tid in ids:
        tech = TECHNIQUES.get(tid)
        out.append(
            {
                "id": tid,
                "name": tech.name if tech else tid,
                "tactic": tech.tactic if tech else "",
                "url": url(tid),
            }
        )
    return out
