"""Privilege-escalation pattern detection from account-management events.

Two chains are flagged, both representing "this account became
privileged unusually fast for an unusual reason":

* **Fast-tracked new account** — an account is created (4720) and then
  added to a sensitive group (4728/4732, e.g. Domain Admins) within
  minutes. Legitimate provisioning workflows almost always involve an
  approval delay; attacker-created backdoor accounts do not.
* **Escalation after suspected compromise** — an account that just
  absorbed a burst of failed logons (4625) is shortly afterwards added
  to a sensitive group, suggesting the attacker succeeded and moved
  immediately to consolidate access.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..models import (
    EVT_ACCOUNT_CREATED,
    EVT_ADDED_TO_GLOBAL_GROUP,
    EVT_ADDED_TO_LOCAL_GROUP,
    EVT_LOGON_FAILURE,
    SENSITIVE_GROUPS,
    Alert,
    LogEvent,
)

FAST_TRACK_WINDOW = timedelta(minutes=30)
COMPROMISE_WINDOW = timedelta(minutes=15)
COMPROMISE_FAILURE_THRESHOLD = 4

GROUP_ADD_EVENTS = {EVT_ADDED_TO_GLOBAL_GROUP, EVT_ADDED_TO_LOCAL_GROUP}


def _sensitive_group_additions(events: list[LogEvent]) -> list[LogEvent]:
    return [
        e for e in events
        if e.event_id in GROUP_ADD_EVENTS
        and e.target_account
        and e.group_name in SENSITIVE_GROUPS
    ]


def detect_fast_tracked_accounts(events: list[LogEvent]) -> list[Alert]:
    creations = {
        e.target_account: e
        for e in events
        if e.event_id == EVT_ACCOUNT_CREATED and e.target_account
    }
    alerts = []
    for add in _sensitive_group_additions(events):
        created = creations.get(add.target_account)
        if not created:
            continue
        gap = add.timestamp - created.timestamp
        if not (timedelta(0) <= gap <= FAST_TRACK_WINDOW):
            continue

        alerts.append(Alert(
            detector="priv_escalation_fast_track",
            category="Privilege Escalation",
            severity="high",
            account=add.target_account,
            source_ip=add.source_ip,
            summary=(
                f"Account '{add.target_account}' was created and added to "
                f"'{add.group_name}' only {gap} later - unusually fast provisioning"
            ),
            first_seen=created.timestamp,
            last_seen=add.timestamp,
            evidence={
                "group": add.group_name,
                "created_at": created.timestamp.isoformat(),
                "added_to_group_at": add.timestamp.isoformat(),
                "gap_minutes": round(gap.total_seconds() / 60, 1),
                "granted_by": add.account,
            },
        ))
    return alerts


def detect_post_compromise_escalation(events: list[LogEvent]) -> list[Alert]:
    failures_by_account: dict[str, list[LogEvent]] = defaultdict(list)
    for e in events:
        if e.event_id == EVT_LOGON_FAILURE:
            failures_by_account[e.account].append(e)

    alerts = []
    for add in _sensitive_group_additions(events):
        bursts = failures_by_account.get(add.target_account)
        if not bursts:
            continue
        bursts = sorted(bursts, key=lambda e: e.timestamp)

        recent = [
            e for e in bursts
            if timedelta(0) <= add.timestamp - e.timestamp <= COMPROMISE_WINDOW
        ]
        if len(recent) < COMPROMISE_FAILURE_THRESHOLD:
            continue

        alerts.append(Alert(
            detector="priv_escalation_post_compromise",
            category="Privilege Escalation",
            severity="high",
            account=add.target_account,
            source_ip=add.source_ip,
            summary=(
                f"Account '{add.target_account}' absorbed {len(recent)} failed logons "
                f"and was then added to '{add.group_name}' within "
                f"{int(COMPROMISE_WINDOW.total_seconds() // 60)} minutes - possible "
                f"compromise followed by privilege escalation"
            ),
            first_seen=recent[0].timestamp,
            last_seen=add.timestamp,
            evidence={
                "group": add.group_name,
                "failed_logon_count": len(recent),
                "escalation_granted_by": add.account,
                "window_minutes": COMPROMISE_WINDOW.total_seconds() / 60,
            },
        ))
    return alerts


def detect(events: list[LogEvent]) -> list[Alert]:
    return detect_fast_tracked_accounts(events) + detect_post_compromise_escalation(events)
