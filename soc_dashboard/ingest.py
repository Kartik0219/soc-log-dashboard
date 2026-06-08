"""Parses normalized security-log CSVs into LogEvent records.

Real Windows Security event logs are exported as EVTX or, more
portably, as CSV via `wevtutil` / Get-WinEvent. To keep this project
focused on detection logic rather than EVTX-XML parsing minutiae, it
consumes a flat CSV schema that captures the handful of fields the
detectors actually need:

    timestamp,event_id,account,source_ip,logon_type,workstation,target_account,group_name

`samples/README.md` explains how to export real logs from a Windows
host into this shape with a short PowerShell snippet.
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path

from .models import LogEvent

REQUIRED_COLUMNS = {"timestamp", "event_id", "account"}
OPTIONAL_COLUMNS = ("source_ip", "logon_type", "workstation", "target_account", "group_name")


def _parse_int(value: str | None) -> int | None:
    if value is None or value == "":
        return None
    return int(value)


def _parse_str(value: str | None) -> str | None:
    return value if value not in (None, "") else None


def load_events(csv_path: str) -> list[LogEvent]:
    """Read a normalized log CSV into a list of LogEvent records.

    Raises ValueError if required columns are missing — fail fast and
    loudly rather than silently producing an empty/garbage dataset.
    """
    path = Path(csv_path)
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            raise ValueError(f"{csv_path}: file is empty")
        missing = REQUIRED_COLUMNS - set(reader.fieldnames)
        if missing:
            raise ValueError(
                f"{csv_path}: missing required column(s): {', '.join(sorted(missing))}"
            )

        events = []
        for line_no, row in enumerate(reader, start=2):  # header is line 1
            try:
                events.append(LogEvent(
                    timestamp=datetime.fromisoformat(row["timestamp"]),
                    event_id=int(row["event_id"]),
                    account=row["account"],
                    source_ip=_parse_str(row.get("source_ip")),
                    logon_type=_parse_int(row.get("logon_type")),
                    workstation=_parse_str(row.get("workstation")),
                    target_account=_parse_str(row.get("target_account")),
                    group_name=_parse_str(row.get("group_name")),
                ))
            except (ValueError, KeyError) as exc:
                raise ValueError(f"{csv_path}:{line_no}: malformed row ({exc})") from exc

    events.sort(key=lambda e: e.timestamp)
    return events
