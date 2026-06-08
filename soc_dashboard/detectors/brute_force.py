"""Brute-force and password-spray detection from failed-logon events
(Windows Security Event ID 4625).

Two distinct attacker shapes are covered, since they look very
different in the logs but share the same "many failures, short window"
DNA:

* **Brute force** — many failed attempts against *one account* from
  one (or a small number of) source IPs. The attacker is guessing
  passwords for a specific target.
* **Password spray** — a handful of failed attempts against *many
  accounts* from one source IP, spread out to dodge per-account
  lockout thresholds. The attacker is guessing one or two common
  passwords across a whole user list.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..models import EVT_LOGON_FAILURE, Alert, LogEvent

BRUTE_FORCE_WINDOW = timedelta(minutes=5)
BRUTE_FORCE_THRESHOLD = 6

SPRAY_WINDOW = timedelta(minutes=15)
SPRAY_ACCOUNT_THRESHOLD = 5


def _failed_logons(events: list[LogEvent]) -> list[LogEvent]:
    return [e for e in events if e.event_id == EVT_LOGON_FAILURE]


def _max_in_window(timestamps: list, window: timedelta) -> tuple[int, int, int]:
    """Largest count of events inside any rolling `window`.

    Returns (count, start_index, end_index) describing the densest
    slice — the indices let callers report the actual first/last
    timestamps of the triggering burst.
    """
    best = (0, 0, 0)
    left = 0
    for right in range(len(timestamps)):
        while timestamps[right] - timestamps[left] > window:
            left += 1
        count = right - left + 1
        if count > best[0]:
            best = (count, left, right)
    return best


def detect_brute_force(events: list[LogEvent]) -> list[Alert]:
    """Flag (account, source_ip) pairs with a dense burst of failed logons."""
    failures = _failed_logons(events)
    grouped: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for e in failures:
        grouped[(e.account, e.source_ip or "unknown")].append(e)

    alerts = []
    for (account, source_ip), evts in grouped.items():
        evts.sort(key=lambda e: e.timestamp)
        timestamps = [e.timestamp for e in evts]
        count, start, end = _max_in_window(timestamps, BRUTE_FORCE_WINDOW)
        if count < BRUTE_FORCE_THRESHOLD:
            continue

        severity = "high" if count >= BRUTE_FORCE_THRESHOLD * 2 else "medium"
        alerts.append(Alert(
            detector="brute_force",
            category="Brute Force",
            severity=severity,
            account=account,
            source_ip=source_ip,
            summary=(
                f"{count} failed logons for '{account}' from {source_ip} "
                f"within {int(BRUTE_FORCE_WINDOW.total_seconds() // 60)} minutes"
            ),
            first_seen=timestamps[start],
            last_seen=timestamps[end],
            evidence={
                "failed_logon_count": count,
                "window_minutes": BRUTE_FORCE_WINDOW.total_seconds() / 60,
                "logon_types": sorted({e.logon_type for e in evts if e.logon_type is not None}),
            },
        ))
    return alerts


def detect_password_spray(events: list[LogEvent]) -> list[Alert]:
    """Flag source IPs that fail logons against many distinct accounts."""
    failures = _failed_logons(events)
    by_source: dict[str, list[LogEvent]] = defaultdict(list)
    for e in failures:
        if e.source_ip:
            by_source[e.source_ip].append(e)

    alerts = []
    for source_ip, evts in by_source.items():
        evts.sort(key=lambda e: e.timestamp)
        timestamps = [e.timestamp for e in evts]

        # Slide the spray window and track the widest set of distinct
        # accounts targeted within it.
        left = 0
        best_accounts: set[str] = set()
        best_first = best_last = None
        for right in range(len(evts)):
            while timestamps[right] - timestamps[left] > SPRAY_WINDOW:
                left += 1
            window_accounts = {evts[i].account for i in range(left, right + 1)}
            if len(window_accounts) > len(best_accounts):
                best_accounts = window_accounts
                best_first, best_last = timestamps[left], timestamps[right]

        if len(best_accounts) < SPRAY_ACCOUNT_THRESHOLD:
            continue

        severity = "high" if len(best_accounts) >= SPRAY_ACCOUNT_THRESHOLD * 2 else "medium"
        alerts.append(Alert(
            detector="password_spray",
            category="Password Spray",
            severity=severity,
            account=f"{len(best_accounts)} accounts",
            source_ip=source_ip,
            summary=(
                f"{source_ip} attempted logons against {len(best_accounts)} distinct "
                f"accounts within {int(SPRAY_WINDOW.total_seconds() // 60)} minutes "
                f"- consistent with a password-spray attack"
            ),
            first_seen=best_first,
            last_seen=best_last,
            evidence={
                "targeted_accounts": sorted(best_accounts)[:25],
                "window_minutes": SPRAY_WINDOW.total_seconds() / 60,
            },
        ))
    return alerts


def detect(events: list[LogEvent]) -> list[Alert]:
    return detect_brute_force(events) + detect_password_spray(events)
