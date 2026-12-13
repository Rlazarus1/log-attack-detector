"""Turn raw log lines into Event objects.

Three formats are understood:

1. SSH lines from a Linux auth log (/var/log/auth.log or /var/log/secure)
       Dec 13 08:14:02 web01 sshd[1234]: Failed password for root from 203.0.113.45 port 52344 ssh2
2. Firewall lines from iptables / UFW logging (kernel messages with SRC= and DPT=)
       Dec 13 09:02:11 web01 kernel: [UFW BLOCK] IN=eth0 ... SRC=198.51.100.23 DST=10.0.0.10 ... PROTO=TCP SPT=40123 DPT=22
3. Web server access logs in the Apache / Nginx "combined" format
       203.0.113.77 - - [13/Dec/2026:10:15:32 +0000] "GET /index.php?id=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"

Syslog lines come in two timestamp styles, and both are handled:
    classic:  "Dec 13 08:14:02"                    (no year, so we have to supply one)
    RFC 3339: "2026-12-13T08:14:02.123456+00:00"   (newer Ubuntu and Debian defaults)

Every line is offered to each parser in turn, so one file can mix formats
(for example /var/log/syslog holds both sshd and kernel lines).
Lines that match nothing are skipped.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable, Iterator, List, Optional
from urllib.parse import unquote_plus

from .models import FIREWALL, HTTP, SSH_ACCEPTED, SSH_FAILED, Event

# ---------------------------------------------------------------------------
# Syslog prefix: "<timestamp> <host> <program>[pid]: <message>"
# ---------------------------------------------------------------------------

SYSLOG_CLASSIC = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<prog>[^:\[\s]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
SYSLOG_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<prog>[^:\[\s]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

# ---------------------------------------------------------------------------
# SSH messages
# We only count "Failed ..." lines as failed attempts. sshd also writes an
# "Invalid user X" line for the same attempt, so counting both would double it.
# ---------------------------------------------------------------------------

SSH_FAILED_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam|none) for (?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)

# Firewall messages are lists of KEY=value pairs.
KV_RE = re.compile(r"\b([A-Z]+)=(\S*)")

# ---------------------------------------------------------------------------
# Web access log ("combined" format)
# ---------------------------------------------------------------------------

ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) \S+(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)
ACCESS_TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_syslog_timestamp(ts: str, year: Optional[int] = None) -> datetime:
    """Read either syslog timestamp style.

    Classic syslog has no year. We use the year given, or the current year,
    and step back one year if that would put the line in the future
    (that happens when you read December logs in January).
    """
    if ts[0].isdigit():
        # RFC 3339. Python before 3.11 doesn't accept a trailing "Z".
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))

    now = datetime.now()
    chosen_year = year if year is not None else now.year
    parsed = datetime.strptime(f"{chosen_year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")
    if year is None and (parsed - now).days > 1:
        parsed = parsed.replace(year=chosen_year - 1)
    return parsed


def parse_ssh(line: str, year: Optional[int] = None) -> Optional[Event]:
    """Parse an sshd failed or accepted login line."""
    m = SYSLOG_CLASSIC.match(line) or SYSLOG_ISO.match(line)
    if not m or not m.group("prog").startswith("sshd"):
        return None

    msg = m.group("msg")
    for regex, kind in ((SSH_FAILED_RE, SSH_FAILED), (SSH_ACCEPTED_RE, SSH_ACCEPTED)):
        hit = regex.search(msg)
        if hit:
            return Event(
                kind=kind,
                timestamp=parse_syslog_timestamp(m.group("ts"), year),
                source_ip=hit.group("ip"),
                user=hit.group("user") or "(empty)",
                raw=line,
            )
    return None


def parse_firewall(line: str, year: Optional[int] = None) -> Optional[Event]:
    """Parse an iptables / UFW kernel log line that has SRC= and DPT=."""
    m = SYSLOG_CLASSIC.match(line) or SYSLOG_ISO.match(line)
    if not m or m.group("prog") != "kernel":
        return None

    fields = dict(KV_RE.findall(m.group("msg")))
    if "SRC" not in fields or "DPT" not in fields:
        return None  # e.g. ICMP has no ports, and other kernel noise

    try:
        dst_port = int(fields["DPT"])
    except ValueError:
        return None

    return Event(
        kind=FIREWALL,
        timestamp=parse_syslog_timestamp(m.group("ts"), year),
        source_ip=fields["SRC"],
        dst_ip=fields.get("DST"),
        dst_port=dst_port,
        proto=fields.get("PROTO"),
        raw=line,
    )


def parse_access(line: str, year: Optional[int] = None) -> Optional[Event]:
    """Parse an Apache / Nginx combined access log line.

    The path is URL-decoded twice, because attackers often encode their
    payloads twice (%2527 -> %27 -> ') to slip past simple filters.
    """
    m = ACCESS_RE.match(line)
    if not m:
        return None
    try:
        timestamp = datetime.strptime(m.group("ts"), ACCESS_TS_FORMAT)
    except ValueError:
        return None

    path = unquote_plus(unquote_plus(m.group("path")))
    return Event(
        kind=HTTP,
        timestamp=timestamp,
        source_ip=m.group("ip"),
        method=m.group("method"),
        path=path,
        status=int(m.group("status")),
        user_agent=m.group("ua") or "",
        raw=line,
    )


PARSERS = (parse_ssh, parse_firewall, parse_access)


def parse_line(line: str, year: Optional[int] = None) -> Optional[Event]:
    """Try every parser on one line and return the first Event that comes back."""
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    for parser in PARSERS:
        event = parser(line, year)
        if event is not None:
            return event
    return None


def parse_lines(lines: Iterable[str], filename: str = "", year: Optional[int] = None) -> Iterator[Event]:
    """Parse many lines, remembering which file and line number each Event came from."""
    for line_no, line in enumerate(lines, start=1):
        event = parse_line(line, year)
        if event is not None:
            event.file = filename
            event.line_no = line_no
            yield event


def parse_file(path: str, year: Optional[int] = None) -> List[Event]:
    """Read and parse a whole log file. Undecodable bytes are replaced, not fatal."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        return list(parse_lines(handle, filename=path, year=year))
