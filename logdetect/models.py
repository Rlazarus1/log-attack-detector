"""Data classes shared by every part of the tool.

Parsers turn raw log lines into Event objects.
Detectors turn lists of Events into Alert objects.
Reporters turn Alerts into a table, JSON or CSV.
Keeping these three steps separate means each one can be tested on its own.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


# Event kinds produced by the parsers.
SSH_FAILED = "ssh_failed"
SSH_ACCEPTED = "ssh_accepted"
FIREWALL = "firewall"
HTTP = "http"

# Severity levels, lowest to highest. The number is used for sorting and filtering.
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Event:
    """One parsed log line.

    Only the fields that matter for a given kind are filled in; the rest stay None.
    """

    kind: str
    timestamp: datetime
    source_ip: str
    raw: str
    file: str = ""
    line_no: int = 0

    # SSH fields
    user: Optional[str] = None

    # Firewall fields
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    proto: Optional[str] = None

    # HTTP fields
    method: Optional[str] = None
    path: Optional[str] = None
    status: Optional[int] = None
    user_agent: Optional[str] = None


@dataclass
class Alert:
    """Something suspicious that a detector found."""

    rule: str
    severity: str
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    summary: str
    details: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)  # a few raw lines that triggered it

    def to_dict(self) -> dict:
        """Plain dict version, used for JSON and CSV output."""
        return {
            "rule": self.rule,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "summary": self.summary,
            "details": self.details,
            "evidence": self.evidence,
        }
