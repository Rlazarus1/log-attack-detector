"""Small builders so tests can create log lines without long string literals."""

from datetime import datetime, timedelta

from logdetect.config import load_config
from logdetect.parsers import parse_lines

BASE = datetime(2026, 12, 10, 12, 0, 0)


def classic(ts):
    return ts.strftime("%b ") + f"{ts.day:>2}" + ts.strftime(" %H:%M:%S")


def ssh_failed(seconds, ip="203.0.113.5", user="root"):
    ts = BASE + timedelta(seconds=seconds)
    return f"{classic(ts)} web01 sshd[100]: Failed password for {user} from {ip} port 4000 ssh2"


def ssh_accepted(seconds, ip="203.0.113.5", user="root"):
    ts = BASE + timedelta(seconds=seconds)
    return f"{classic(ts)} web01 sshd[100]: Accepted password for {user} from {ip} port 4000 ssh2"


def fw(seconds, dpt, ip="198.51.100.9", dst="10.0.0.10"):
    ts = BASE + timedelta(seconds=seconds)
    return (
        f"{classic(ts)} web01 kernel: [123.456] [UFW BLOCK] IN=eth0 OUT= SRC={ip} DST={dst} "
        f"LEN=44 TTL=50 PROTO=TCP SPT=40000 DPT={dpt} WINDOW=1024 SYN URGP=0"
    )


def http(seconds, path, ip="192.0.2.50", status=200, ua="Mozilla/5.0"):
    ts = BASE + timedelta(seconds=seconds)
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 100 "-" "{ua}"'


def events(lines):
    return list(parse_lines(lines, year=2026))


def config(**overrides):
    cfg = load_config()
    for section, values in overrides.items():
        if isinstance(values, dict):
            cfg[section].update(values)
        else:
            cfg[section] = values
    return cfg
