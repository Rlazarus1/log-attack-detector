"""Output: a readable table for the terminal, plus JSON and CSV files."""

from __future__ import annotations

import csv
import json
from collections import Counter
from typing import List, TextIO

from .models import SEVERITY_ORDER, Alert


def _fmt_time(alert_time) -> str:
    return alert_time.strftime("%Y-%m-%d %H:%M:%S")


def _truncate(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def print_table(alerts: List[Alert], files: List[str], event_count: int, out: TextIO) -> None:
    """Print a summary line and one row per alert."""
    print(f"Scanned {len(files)} file(s), {event_count} relevant event(s).", file=out)

    if not alerts:
        print("No attacks detected.", file=out)
        return

    by_severity = Counter(a.severity for a in alerts)
    parts = [f"{by_severity[s]} {s}" for s in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get, reverse=True) if by_severity[s]]
    print(f"{len(alerts)} alert(s): {', '.join(parts)}\n", file=out)

    headers = ["SEVERITY", "RULE", "SOURCE IP", "FIRST SEEN", "DURATION", "COUNT", "SUMMARY"]
    rows = []
    for a in alerts:
        seconds = int((a.last_seen - a.first_seen).total_seconds())
        rows.append(
            [
                a.severity.upper(),
                a.rule,
                a.source_ip,
                _fmt_time(a.first_seen),
                f"{seconds}s",
                str(a.count),
                _truncate(a.summary, 70),
            ]
        )

    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    line = "  ".join("{:<%d}" % w for w in widths)
    print(line.format(*headers).rstrip(), file=out)
    print(line.format(*("-" * w for w in widths)).rstrip(), file=out)
    for row in rows:
        print(line.format(*row).rstrip(), file=out)


def print_details(alerts: List[Alert], out: TextIO) -> None:
    """Longer view: details and the log lines that triggered each alert."""
    for number, a in enumerate(alerts, start=1):
        print(f"\n[{number}] {a.severity.upper()} {a.rule} from {a.source_ip}", file=out)
        print(f"    {a.summary}", file=out)
        print(f"    {_fmt_time(a.first_seen)} -> {_fmt_time(a.last_seen)}", file=out)
        for key, value in a.details.items():
            print(f"    {key}: {value}", file=out)
        print("    evidence:", file=out)
        for raw in a.evidence:
            print(f"      {_truncate(raw, 150)}", file=out)


def write_json(alerts: List[Alert], path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump([a.to_dict() for a in alerts], handle, indent=2)


def write_csv(alerts: List[Alert], path: str) -> None:
    fields = ["severity", "rule", "source_ip", "first_seen", "last_seen", "count", "summary", "details"]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for a in alerts:
            row = a.to_dict()
            row["details"] = json.dumps(row["details"])
            writer.writerow(row)
