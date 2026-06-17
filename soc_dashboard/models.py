"""Shared data structures: parsed log events and detector alerts."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


# Windows Security Event IDs this project understands.
EVT_LOGON_SUCCESS = 4624
EVT_LOGON_FAILURE = 4625
EVT_SPECIAL_PRIVILEGES = 4672
EVT_ACCOUNT_CREATED = 4720
EVT_ADDED_TO_GLOBAL_GROUP = 4728
EVT_ADDED_TO_LOCAL_GROUP = 4732

SENSITIVE_GROUPS = {"Administrators", "Domain Admins", "Enterprise Admins", "Backup Operators"}


@dataclass
class LogEvent:
    """A single normalized security-log record."""

    timestamp: datetime
    event_id: int
    account: str
    source_ip: str | None = None
    logon_type: int | None = None
    workstation: str | None = None
    target_account: str | None = None
    group_name: str | None = None

    def to_row(self) -> tuple:
        return (
            self.timestamp.isoformat(),
            self.event_id,
            self.account,
            self.source_ip,
            self.logon_type,
            self.workstation,
            self.target_account,
            self.group_name,
        )


@dataclass
class Alert:
    """A single suspicious-pattern alert produced by a detector."""

    detector: str
    category: str
    severity: str  # "low" | "medium" | "high"
    account: str
    source_ip: str | None
    summary: str
    first_seen: datetime
    last_seen: datetime
    evidence: dict = field(default_factory=dict)
    techniques: list[str] = field(default_factory=list)  # MITRE ATT&CK IDs, e.g. ["T1110.001"]

    def as_row(self) -> dict:
        return {
            "detector": self.detector,
            "category": self.category,
            "severity": self.severity,
            "account": self.account,
            "source_ip": self.source_ip,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "summary": self.summary,
            "evidence": self.evidence,
            "techniques": self.techniques,
        }
