"""Command-line entry point: python -m logdetect <log files> [options]"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .config import load_config
from .detectors import run_all
from .models import SEVERITY_ORDER
from .parsers import parse_file
from .report import print_details, print_table, write_csv, write_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logdetect",
        description="Find SSH brute force, port scans and web attacks in server logs.",
    )
    parser.add_argument("logs", nargs="+", help="log files to scan (auth.log, firewall/syslog, access.log; formats are detected per line)")
    parser.add_argument("-c", "--config", help="JSON file with thresholds and allowlist (see config.example.json)")
    parser.add_argument("--json", metavar="FILE", help="also write alerts to FILE as JSON")
    parser.add_argument("--csv", metavar="FILE", help="also write alerts to FILE as CSV")
    parser.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="low", help="hide alerts below this level (default: low)")
    parser.add_argument("-v", "--verbose", action="store_true", help="show details and the log lines behind each alert")
    parser.add_argument("--year", type=int, help="year for classic syslog lines, which have no year (default: current year)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        config = load_config(args.config)
        events = []
        for path in args.logs:
            events.extend(parse_file(path, year=args.year))
    except (OSError, ValueError) as error:
        print(f"logdetect: error: {error}", file=sys.stderr)
        return 2

    alerts = run_all(events, config)
    minimum = SEVERITY_ORDER[args.min_severity]
    alerts = [a for a in alerts if SEVERITY_ORDER[a.severity] >= minimum]

    print_table(alerts, args.logs, len(events), sys.stdout)
    if args.verbose:
        print_details(alerts, sys.stdout)
    if args.json:
        write_json(alerts, args.json)
        print(f"\nJSON report written to {args.json}")
    if args.csv:
        write_csv(alerts, args.csv)
        print(f"CSV report written to {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
