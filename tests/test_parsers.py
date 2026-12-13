from datetime import datetime, timezone

from logdetect.models import FIREWALL, HTTP, SSH_ACCEPTED, SSH_FAILED
from logdetect.parsers import parse_line, parse_syslog_timestamp


def test_ssh_failed_password():
    e = parse_line("Dec 10 08:14:02 web01 sshd[1234]: Failed password for root from 203.0.113.45 port 52344 ssh2", year=2026)
    assert e.kind == SSH_FAILED
    assert e.source_ip == "203.0.113.45"
    assert e.user == "root"
    assert e.timestamp == datetime(2026, 12, 10, 8, 14, 2)


def test_ssh_failed_invalid_user():
    e = parse_line("Dec 10 08:14:02 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.45 port 1 ssh2", year=2026)
    assert e.kind == SSH_FAILED
    assert e.user == "admin"


def test_invalid_user_line_is_not_double_counted():
    # sshd writes this AND a "Failed password" line for the same attempt.
    assert parse_line("Dec 10 08:14:02 web01 sshd[1234]: Invalid user admin from 203.0.113.45 port 1", year=2026) is None


def test_ssh_accepted():
    e = parse_line("Dec  1 09:00:00 web01 sshd[9]: Accepted publickey for ryan from 10.0.0.12 port 5000 ssh2: ED25519 SHA256:abc", year=2026)
    assert e.kind == SSH_ACCEPTED
    assert e.user == "ryan"
    assert e.timestamp.day == 1


def test_ssh_ipv6():
    e = parse_line("Dec 10 08:14:02 web01 sshd[1]: Failed password for root from 2001:db8::5 port 22 ssh2", year=2026)
    assert e.source_ip == "2001:db8::5"


def test_iso_timestamp_syslog():
    e = parse_line("2026-12-10T08:14:02.123456+00:00 web01 sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2")
    assert e.timestamp == datetime(2026, 12, 10, 8, 14, 2, 123456, tzinfo=timezone.utc)


def test_iso_timestamp_with_z():
    assert parse_syslog_timestamp("2026-12-10T08:14:02Z").tzinfo is not None


def test_classic_timestamp_never_in_the_future():
    # Without --year, a December line read in January belongs to last year.
    ts = parse_syslog_timestamp("Dec 31 23:59:59")
    assert ts <= datetime.now().replace(year=datetime.now().year + 1)
    assert (ts - datetime.now()).days <= 1


def test_firewall_line():
    line = (
        "Dec 10 09:02:11 web01 kernel: [12345.678901] [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=198.51.100.23 "
        "DST=10.0.0.10 LEN=44 TTL=52 PROTO=TCP SPT=40123 DPT=22 WINDOW=1024 SYN URGP=0"
    )
    e = parse_line(line, year=2026)
    assert e.kind == FIREWALL
    assert (e.source_ip, e.dst_ip, e.dst_port, e.proto) == ("198.51.100.23", "10.0.0.10", 22, "TCP")


def test_firewall_icmp_without_port_is_skipped():
    line = "Dec 10 09:02:11 web01 kernel: [1.0] [UFW BLOCK] IN=eth0 SRC=198.51.100.23 DST=10.0.0.10 PROTO=ICMP TYPE=8"
    assert parse_line(line, year=2026) is None


def test_access_log_decodes_twice():
    line = '203.0.113.77 - - [10/Dec/2026:10:15:32 +0000] "GET /p?id=1%2527%20OR%201=1 HTTP/1.1" 200 512 "-" "sqlmap/1.8"'
    e = parse_line(line)
    assert e.kind == HTTP
    assert e.path == "/p?id=1' OR 1=1"
    assert e.status == 200
    assert e.user_agent == "sqlmap/1.8"


def test_access_log_common_format_without_user_agent():
    e = parse_line('192.0.2.1 - - [10/Dec/2026:10:15:32 +0000] "GET / HTTP/1.1" 304 -')
    assert e.kind == HTTP
    assert e.user_agent == ""


def test_garbage_and_other_programs_are_ignored():
    assert parse_line("") is None
    assert parse_line("hello world") is None
    assert parse_line("Dec 10 00:17:01 web01 CRON[3000]: pam_unix(cron:session): session opened for user root", year=2026) is None
