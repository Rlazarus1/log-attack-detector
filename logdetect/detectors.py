"""The detection rules.

Each detector takes the full list of Events and returns a list of Alerts.

Most rules share one idea, a *sliding time window*: "did one IP do X at
least N times within T seconds?". That logic lives in find_bursts() so every
rule uses the same, tested code. The web attack rule is different: it looks
for known attack patterns (signatures) inside each request.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta
from typing import Callable, Dict, List, Optional

from .config import Allowlist
from .models import FIREWALL, HTTP, SEVERITY_ORDER, SSH_ACCEPTED, SSH_FAILED, Alert, Event

MAX_EVIDENCE = 3  # raw lines kept per alert as proof


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def group_by_ip(events: List[Event], kind: str, allowlist: Allowlist) -> Dict[str, List[Event]]:
    """Pick events of one kind, drop allowlisted IPs, group by source IP, sort by time."""
    groups: Dict[str, List[Event]] = defaultdict(list)
    for event in events:
        if event.kind == kind and event.source_ip not in allowlist:
            groups[event.source_ip].append(event)
    for ip_events in groups.values():
        ip_events.sort(key=lambda e: e.timestamp)
    return groups


def find_bursts(
    events: List[Event],
    window_seconds: int,
    threshold: int,
    distinct: Optional[Callable[[Event], object]] = None,
) -> List[List[Event]]:
    """Find stretches of time where activity reached the threshold.

    `events` must be sorted by time and come from one source IP.

    Without `distinct`, we count events: "5 failed logins in 60 seconds".
    With `distinct`, we count different values: "15 different ports in 60 seconds",
    so hitting port 22 fifty times is not a port scan.

    How it works: we walk through the events keeping a window that only holds
    the last `window_seconds` of activity. Whenever the window reaches the
    threshold, we mark that stretch as part of a burst. Overlapping stretches
    are merged, so one long attack gives one alert, not hundreds.
    """
    window = timedelta(seconds=window_seconds)
    bursts: List[List[int]] = []  # each burst is [first_index, last_index]
    start = 0  # index of the oldest event still inside the window

    for i, event in enumerate(events):
        # Slide the left edge forward until everything is within the window.
        while event.timestamp - events[start].timestamp > window:
            start += 1

        in_window = events[start : i + 1]
        measure = len({distinct(e) for e in in_window}) if distinct else len(in_window)

        if measure >= threshold:
            if bursts and start <= bursts[-1][1]:
                bursts[-1][1] = i  # window overlaps the last burst: same attack, extend it
            else:
                bursts.append([start, i])  # a new attack

    return [events[first : last + 1] for first, last in bursts]


def _evidence(events: List[Event]) -> List[str]:
    return [e.raw for e in events[:MAX_EVIDENCE]]


# ---------------------------------------------------------------------------
# Rule 1: SSH brute force (and "brute force that worked")
# ---------------------------------------------------------------------------


def detect_ssh_bruteforce(events: List[Event], config: dict) -> List[Alert]:
    settings = config["ssh_bruteforce"]
    allowlist = Allowlist(config["allowlist"])
    failures = group_by_ip(events, SSH_FAILED, allowlist)
    successes = group_by_ip(events, SSH_ACCEPTED, allowlist)
    lookahead = timedelta(seconds=settings["success_lookahead_seconds"])

    alerts = []
    for ip, ip_failures in failures.items():
        for burst in find_bursts(ip_failures, settings["window_seconds"], settings["threshold"]):
            first, last = burst[0].timestamp, burst[-1].timestamp
            users = sorted({e.user for e in burst})

            # Did this IP log in successfully during or soon after the attack?
            got_in = [s for s in successes.get(ip, []) if first <= s.timestamp <= last + lookahead]

            if got_in:
                login = got_in[0]
                alerts.append(
                    Alert(
                        rule="ssh_bruteforce_success",
                        severity="critical",
                        source_ip=ip,
                        first_seen=first,
                        last_seen=login.timestamp,
                        count=len(burst),
                        summary=f"{len(burst)} failed SSH logins, then a successful login as '{login.user}'",
                        details={"users_tried": users, "logged_in_as": login.user},
                        evidence=_evidence(burst)[:2] + [login.raw],
                    )
                )
            else:
                alerts.append(
                    Alert(
                        rule="ssh_bruteforce",
                        severity="high",
                        source_ip=ip,
                        first_seen=first,
                        last_seen=last,
                        count=len(burst),
                        summary=f"{len(burst)} failed SSH logins for {len(users)} user(s)",
                        details={"users_tried": users},
                        evidence=_evidence(burst),
                    )
                )
    return alerts


# ---------------------------------------------------------------------------
# Rule 2: port scans and network sweeps (firewall logs)
# ---------------------------------------------------------------------------


def detect_port_scan(events: List[Event], config: dict) -> List[Alert]:
    """Vertical scan: one IP probing many ports.
    Horizontal sweep: one IP probing many hosts (usually on one port, like 445 or 22).
    """
    allowlist = Allowlist(config["allowlist"])
    by_ip = group_by_ip(events, FIREWALL, allowlist)

    alerts = []
    for ip, ip_events in by_ip.items():
        settings = config["port_scan"]
        for burst in find_bursts(ip_events, settings["window_seconds"], settings["threshold"], distinct=lambda e: e.dst_port):
            ports = sorted({e.dst_port for e in burst})
            targets = sorted({e.dst_ip for e in burst if e.dst_ip})
            alerts.append(
                Alert(
                    rule="port_scan",
                    severity="high" if len(ports) >= 100 else "medium",
                    source_ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(burst),
                    summary=f"Probed {len(ports)} different ports on {len(targets)} host(s)",
                    details={"ports": _short_list(ports), "targets": _short_list(targets)},
                    evidence=_evidence(burst),
                )
            )

        settings = config["host_sweep"]
        for burst in find_bursts(ip_events, settings["window_seconds"], settings["threshold"], distinct=lambda e: e.dst_ip):
            ports = sorted({e.dst_port for e in burst})
            targets = sorted({e.dst_ip for e in burst if e.dst_ip})
            alerts.append(
                Alert(
                    rule="host_sweep",
                    severity="medium",
                    source_ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(burst),
                    summary=f"Probed {len(targets)} different hosts on port(s) {_short_list(ports)}",
                    details={"ports": _short_list(ports), "targets": _short_list(targets)},
                    evidence=_evidence(burst),
                )
            )
    return alerts


def _short_list(values: list, limit: int = 10) -> str:
    """'22, 80, 443, ... (+97 more)' so huge port lists stay readable."""
    shown = ", ".join(str(v) for v in values[:limit])
    return shown if len(values) <= limit else f"{shown}, ... (+{len(values) - limit} more)"


# ---------------------------------------------------------------------------
# Rule 3: web attacks (access logs)
# ---------------------------------------------------------------------------

# Each signature: (name, severity, pattern checked against the decoded path or user agent).
# These are deliberately simple, readable patterns. Real WAFs (like the OWASP
# Core Rule Set) use hundreds of rules; this covers the classic cases.
WEB_SIGNATURES = [
    (
        "sql_injection",
        "high",
        re.compile(
            r"union(\s|/\*.*?\*/)+(all\s+)?select"  # UNION SELECT data theft
            r"|'\s*(or|and)\s+'?\d*'?\s*=\s*'?\d*"  # ' OR '1'='1
            r"|\bor\s+1\s*=\s*1\b"
            r"|;\s*drop\s+table"
            r"|\bsleep\s*\(\s*\d+\s*\)"  # time-based blind injection
            r"|information_schema",
            re.IGNORECASE,
        ),
    ),
    (
        "xss",
        "medium",
        re.compile(r"<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*svg[^>]*on\w+\s*=", re.IGNORECASE),
    ),
    (
        "path_traversal",
        "high",
        re.compile(r"\.\./|\.\.\\|/etc/(passwd|shadow)|win\.ini", re.IGNORECASE),
    ),
    (
        "command_injection",
        "high",
        # A shell separator followed by a common command, e.g. ";cat /etc/passwd" or "$(whoami)".
        re.compile(r"(;|\||&&|\$\(|`)\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|ping)(?=[\s;|&`)]|$)", re.IGNORECASE),
    ),
    (
        "sensitive_file_probe",
        "low",
        re.compile(r"/\.env\b|/\.git/|wp-config\.php|/phpmyadmin|/\.aws/|/server-status", re.IGNORECASE),
    ),
]

SCANNER_AGENTS = re.compile(r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|zgrab|nuclei|feroxbuster", re.IGNORECASE)


def detect_web_attacks(events: List[Event], config: dict) -> List[Alert]:
    allowlist = Allowlist(config["allowlist"])
    by_ip = group_by_ip(events, HTTP, allowlist)
    alerts: List[Alert] = []

    for ip, requests in by_ip.items():
        # Signature matches, grouped so each (IP, attack type) gives one alert.
        hits: Dict[str, List[Event]] = defaultdict(list)
        severities: Dict[str, str] = {}
        for req in requests:
            for name, severity, pattern in WEB_SIGNATURES:
                if pattern.search(req.path):
                    hits[name].append(req)
                    severities[name] = severity
            if SCANNER_AGENTS.search(req.user_agent or ""):
                hits["scanner_tool"].append(req)
                severities["scanner_tool"] = "medium"

        for name, matched in hits.items():
            examples = sorted({r.path for r in matched})[:3]
            summary = f"{len(matched)} request(s) matching {name.replace('_', ' ')}"
            if name == "scanner_tool":
                summary = f"{len(matched)} request(s) from an attack tool ({_tool_name(matched[0].user_agent)})"
            alerts.append(
                Alert(
                    rule=f"web_{name}",
                    severity=severities[name],
                    source_ip=ip,
                    first_seen=matched[0].timestamp,
                    last_seen=matched[-1].timestamp,
                    count=len(matched),
                    summary=summary,
                    details={"example_paths": examples},
                    evidence=_evidence(matched),
                )
            )

        # Directory brute force: lots of 404s in a short time.
        settings = config["web_dir_bruteforce"]
        not_found = [r for r in requests if r.status == 404]
        for burst in find_bursts(not_found, settings["window_seconds"], settings["threshold"]):
            alerts.append(
                Alert(
                    rule="web_dir_bruteforce",
                    severity="medium",
                    source_ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(burst),
                    summary=f"{len(burst)} '404 Not Found' responses (guessing hidden pages)",
                    details={"example_paths": [r.path for r in burst[:3]]},
                    evidence=_evidence(burst),
                )
            )
    return alerts


def _tool_name(user_agent: Optional[str]) -> str:
    match = SCANNER_AGENTS.search(user_agent or "")
    return match.group(0).lower() if match else "unknown"


# ---------------------------------------------------------------------------
# Run everything
# ---------------------------------------------------------------------------

DETECTORS = (detect_ssh_bruteforce, detect_port_scan, detect_web_attacks)


def run_all(events: List[Event], config: dict) -> List[Alert]:
    """Run every detector and return alerts, most severe first, then oldest first."""
    alerts: List[Alert] = []
    for detector in DETECTORS:
        alerts.extend(detector(events, config))
    alerts.sort(key=lambda a: (-SEVERITY_ORDER[a.severity], a.first_seen.replace(tzinfo=None)))
    return alerts
