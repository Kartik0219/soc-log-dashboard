"""Generates small synthetic security-log CSV fixtures used by the test
suite. Each fixture isolates exactly one pattern (or none, for the
baseline) so tests can assert both "real signals get caught" and
"benign activity stays quiet" — the same approach used for the PCAP
analyzer's pcap fixtures.

Run directly to (re)write the fixtures:
    venv/Scripts/python.exe tests/fixtures/generate.py
"""

from __future__ import annotations

import csv
import sys
from datetime import datetime, timedelta
from pathlib import Path

# Allow running this script directly (e.g. `python tests/fixtures/generate.py`)
# without having installed the package first.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from soc_dashboard.models import (
    EVT_ACCOUNT_CREATED,
    EVT_ADDED_TO_GLOBAL_GROUP,
    EVT_ADDED_TO_LOCAL_GROUP,
    EVT_LOGON_FAILURE,
    EVT_LOGON_SUCCESS,
)

FIXTURES_DIR = Path(__file__).parent
COLUMNS = ["timestamp", "event_id", "account", "source_ip", "logon_type",
           "workstation", "target_account", "group_name"]

BASE = datetime(2024, 1, 15, 8, 0, 0)


def row(ts, event_id, account, source_ip=None, logon_type=None,
        workstation=None, target_account=None, group_name=None):
    return {
        "timestamp": ts.isoformat(),
        "event_id": event_id,
        "account": account,
        "source_ip": source_ip or "",
        "logon_type": logon_type if logon_type is not None else "",
        "workstation": workstation or "",
        "target_account": target_account or "",
        "group_name": group_name or "",
    }


def normal_traffic():
    """Ordinary logons from recognized office/VPN IPs — zero findings expected."""
    rows = []
    accounts = ["asingh", "bclarke", "djones"]
    office_ips = ["10.0.0.10", "10.0.0.11", "203.0.113.10"]
    t = BASE
    for i, account in enumerate(accounts):
        for day in range(3):
            rows.append(row(t, EVT_LOGON_SUCCESS, account, office_ips[i % len(office_ips)],
                            logon_type=2, workstation=f"WKS-{i:02d}"))
            t += timedelta(hours=8, minutes=day)
    # A normal account-creation -> group-membership flow with a realistic delay
    creation_time = BASE + timedelta(days=1)
    rows.append(row(creation_time, EVT_ACCOUNT_CREATED, "admin1", target_account="ksmith"))
    rows.append(row(creation_time + timedelta(days=2), EVT_ADDED_TO_LOCAL_GROUP, "admin1",
                    target_account="ksmith", group_name="Remote Desktop Users"))
    return sorted(rows, key=lambda r: r["timestamp"])


def brute_force_traffic():
    """8 failed logons for one account from one source within ~4 minutes."""
    rows = []
    t = BASE
    for _ in range(8):
        rows.append(row(t, EVT_LOGON_FAILURE, "jsmith", "198.51.100.99", logon_type=3))
        t += timedelta(seconds=30)
    return rows


def password_spray_traffic():
    """One source IP failing logons against 6 distinct accounts within ~12 minutes."""
    rows = []
    t = BASE
    accounts = ["user01", "user02", "user03", "user04", "user05", "user06"]
    for account in accounts:
        rows.append(row(t, EVT_LOGON_FAILURE, account, "203.0.113.250", logon_type=3))
        t += timedelta(minutes=2)
    return rows


def impossible_travel_traffic():
    """One account logging in from Melbourne and then New York 25 minutes later."""
    t = BASE
    return [
        row(t, EVT_LOGON_SUCCESS, "mwong", "203.0.113.10", logon_type=2, workstation="WKS-AU"),
        row(t + timedelta(minutes=25), EVT_LOGON_SUCCESS, "mwong", "198.51.100.40",
            logon_type=10, workstation="WKS-US"),
    ]


def priv_escalation_traffic():
    """Two escalation chains: a fast-tracked new account, and a
    compromised-then-escalated existing account."""
    rows = []

    # Chain 1: account created and immediately added to Domain Admins.
    t = BASE
    rows.append(row(t, EVT_ACCOUNT_CREATED, "admin2", target_account="svc_backup"))
    rows.append(row(t + timedelta(minutes=6), EVT_ADDED_TO_GLOBAL_GROUP, "admin2",
                    target_account="svc_backup", group_name="Domain Admins"))

    # Chain 2: existing account absorbs failed logons, then gets escalated.
    t2 = BASE + timedelta(hours=2)
    for _ in range(5):
        rows.append(row(t2, EVT_LOGON_FAILURE, "tjones", "198.51.100.77", logon_type=3))
        t2 += timedelta(minutes=2)
    rows.append(row(t2 + timedelta(minutes=1), EVT_ADDED_TO_LOCAL_GROUP, "attacker_admin",
                    target_account="tjones", group_name="Administrators"))
    return rows


FIXTURES = {
    "normal.csv": normal_traffic,
    "brute_force.csv": brute_force_traffic,
    "password_spray.csv": password_spray_traffic,
    "impossible_travel.csv": impossible_travel_traffic,
    "priv_escalation.csv": priv_escalation_traffic,
}


def write_all():
    for filename, builder in FIXTURES.items():
        path = FIXTURES_DIR / filename
        rows = builder()
        with path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        print(f"wrote {path} ({len(rows)} rows)")


if __name__ == "__main__":
    write_all()
