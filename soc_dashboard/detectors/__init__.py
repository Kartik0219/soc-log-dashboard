"""Detection modules. Each exposes a `detect(events) -> list[Alert]` function."""

from . import brute_force, impossible_travel, priv_escalation

DETECTORS = {
    "brute_force": brute_force,
    "impossible_travel": impossible_travel,
    "priv_escalation": priv_escalation,
}
