"""Generate the sample logs in sample_logs/.

Everything here is made up. Attacker and visitor addresses come from the
ranges reserved for documentation (192.0.2.0/24, 198.51.100.0/24 and
203.0.113.0/24, see RFC 5737), and the servers use private 10.0.0.x
addresses, so no real person's IP appears anywhere.

The random seed is fixed, so running this again gives the same files.

Run from the project root:  python scripts/generate_samples.py
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)
OUT = Path(__file__).resolve().parent.parent / "sample_logs"
DAY = datetime(2026, 12, 10)
HOST = "web01"


def classic(ts):
    """Classic syslog timestamp, e.g. 'Dec 10 08:14:02' (day padded with a space)."""
    return ts.strftime("%b ") + f"{ts.day:>2}" + ts.strftime(" %H:%M:%S")


def iso(ts):
    """RFC 3339 syslog timestamp, the default on newer Ubuntu/Debian."""
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{random.randint(0, 999999):06d}+00:00"


def at(hour, minute, second=0):
    return DAY + timedelta(hours=hour, minutes=minute, seconds=second)


# ---------------------------------------------------------------------------
# auth.log
# ---------------------------------------------------------------------------


def auth_log():
    lines = []
    pid = 2000

    def sshd(ts, msg):
        nonlocal pid
        pid += random.randint(1, 7)
        lines.append((ts, f"{classic(ts)} {HOST} sshd[{pid}]: {msg}"))

    def port():
        return random.randint(32768, 60999)

    # Normal day: staff logging in with keys from the office network.
    for hour in range(7, 20):
        ts = at(hour, random.randint(0, 59), random.randint(0, 59))
        user, ip = random.choice([("ryan", "10.0.0.12"), ("deploy", "10.0.0.20"), ("backup", "10.0.0.30")])
        sshd(ts, f"Accepted publickey for {user} from {ip} port {port()} ssh2: ED25519 SHA256:{random.getrandbits(64):016x}")
        lines.append((ts, f"{classic(ts)} {HOST} systemd-logind[512]: New session {hour * 3} of user {user}."))

    # Cron noise.
    for hour in range(0, 24):
        ts = at(hour, 17)
        lines.append((ts, f"{classic(ts)} {HOST} CRON[{3000 + hour}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))

    # A human typo: two wrong passwords then success. Must NOT be flagged.
    ts = at(9, 3, 10)
    for i in range(2):
        sshd(ts + timedelta(seconds=i * 6), f"Failed password for ryan from 10.0.0.12 port {port()} ssh2")
    sshd(ts + timedelta(seconds=15), f"Accepted password for ryan from 10.0.0.12 port {port()} ssh2")

    # Attack 1: fast dictionary attack on common usernames (should be HIGH).
    ip = "203.0.113.45"
    ts = at(2, 14, 5)
    for i in range(48):
        user = random.choice(["root", "admin", "test", "ubuntu", "oracle", "postgres", "user"])
        t = ts + timedelta(seconds=i * 2.5)
        if user != "root" and random.random() < 0.6:
            sshd(t, f"Invalid user {user} from {ip} port {port()}")
            sshd(t, f"Failed password for invalid user {user} from {ip} port {port()} ssh2")
        else:
            sshd(t, f"Failed password for {user} from {ip} port {port()} ssh2")
    sshd(ts + timedelta(seconds=121), f"Disconnecting authenticating user root {ip} port {port()}: Too many authentication failures [preauth]")

    # Attack 2: brute force that WORKED (should be CRITICAL).
    ip = "192.0.2.66"
    ts = at(14, 40, 0)
    for i in range(9):
        sshd(ts + timedelta(seconds=i * 4), f"Failed password for deploy from {ip} port {port()} ssh2")
    sshd(ts + timedelta(seconds=41), f"Accepted password for deploy from {ip} port {port()} ssh2")

    # Attack 3: "low and slow", one guess every 5 minutes. Stays under the
    # default threshold on purpose, to show what a fixed window misses.
    ip = "198.51.100.7"
    for i in range(12):
        sshd(at(4, 0) + timedelta(minutes=i * 5), f"Failed password for root from {ip} port {port()} ssh2")

    lines.sort(key=lambda item: item[0])
    return [text for _, text in lines]


# ---------------------------------------------------------------------------
# firewall.log (UFW, RFC 3339 timestamps)
# ---------------------------------------------------------------------------


def firewall_log():
    lines = []

    def block(ts, src, dst, dpt, proto="TCP"):
        mac = "00:16:3e:5a:01:02:00:16:3e:aa:bb:cc:08:00"
        lines.append(
            (
                ts,
                f"{iso(ts)} {HOST} kernel: [{random.randint(10000, 99999)}.{random.randint(0, 999999):06d}] [UFW BLOCK] "
                f"IN=eth0 OUT= MAC={mac} SRC={src} DST={dst} LEN=44 TOS=0x00 PREC=0x00 TTL={random.randint(40, 64)} "
                f"ID={random.randint(1, 65535)} PROTO={proto} SPT={random.randint(1024, 65535)} DPT={dpt} WINDOW=1024 RES=0x00 SYN URGP=0",
            )
        )

    # Background internet noise: single probes from many addresses.
    for _ in range(60):
        ts = at(random.randint(0, 23), random.randint(0, 59), random.randint(0, 59))
        src = f"{random.choice(['192.0.2', '198.51.100', '203.0.113'])}.{random.randint(150, 250)}"
        block(ts, src, "10.0.0.10", random.choice([23, 3389, 5900, 8080, 1433, 6379]))

    # Attack 1: fast vertical scan of 1-1024 style ports (should be HIGH, 100+ ports).
    src = "198.51.100.23"
    ports = random.sample(range(1, 1025), 140)
    for i, dpt in enumerate(ports):
        block(at(3, 30) + timedelta(seconds=i * 0.2), src, "10.0.0.10", dpt)

    # Attack 2: horizontal sweep for SMB (port 445) across the subnet (should be MEDIUM).
    src = "203.0.113.99"
    for host in range(1, 26):
        block(at(11, 5) + timedelta(seconds=host), src, f"10.0.0.{host}", 445)

    # Attack 3: a smaller scan of common service ports (should be MEDIUM).
    src = "192.0.2.201"
    for i, dpt in enumerate([21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080]):
        block(at(16, 45) + timedelta(seconds=i * 1.5), src, "10.0.0.10", dpt)

    lines.sort(key=lambda item: item[0])
    return [text for _, text in lines]


# ---------------------------------------------------------------------------
# access.log (Nginx/Apache combined format)
# ---------------------------------------------------------------------------

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
PAGES = ["/", "/index.html", "/about", "/products", "/products?id=12", "/contact", "/blog/selecting-a-union-for-pipes", "/search?q=red+shoes", "/static/app.css", "/static/app.js"]


def access_log():
    lines = []

    def req(ts, ip, method, path, status, ua=BROWSER, size=None):
        size = size if size is not None else random.randint(200, 9000)
        stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
        lines.append((ts, f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'))

    # Normal visitors.
    for _ in range(250):
        ts = at(random.randint(6, 22), random.randint(0, 59), random.randint(0, 59))
        ip = f"192.0.2.{random.randint(10, 60)}"
        path = random.choice(PAGES)
        req(ts, ip, "GET", path, 200)
    for _ in range(6):  # a few honest broken links
        req(at(random.randint(6, 22), random.randint(0, 59)), f"192.0.2.{random.randint(10, 60)}", "GET", "/old-page", 404)

    # SQL injection with sqlmap.
    ip, ua = "203.0.113.77", "sqlmap/1.8.2#stable (https://sqlmap.org)"
    payloads = [
        "/products?id=12%27%20OR%20%271%27%3D%271",
        "/products?id=12%20UNION%20ALL%20SELECT%20NULL%2Cusername%2Cpassword%20FROM%20users--",
        "/products?id=12%20AND%20SLEEP(5)",
        "/products?id=12%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables--",
        "/products?id=12%252527%2520OR%25201%253D1",  # double-encoded
    ]
    for i, payload in enumerate(payloads * 3):
        req(at(1, 12) + timedelta(seconds=i * 3), ip, "GET", payload, random.choice([200, 500]), ua)

    # Reflected XSS attempts typed by hand in a browser.
    ip = "192.0.2.140"
    for i, payload in enumerate(["/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(document.cookie)%3E", "/contact?name=%3Csvg%20onload%3Dalert(1)%3E"]):
        req(at(13, 20) + timedelta(seconds=i * 40), ip, "GET", payload, 200)

    # Path traversal, command injection and secret-file probing.
    ip = "198.51.100.51"
    probes = [
        ("/download?file=..%2F..%2F..%2Fetc%2Fpasswd", 400),
        ("/download?file=....//....//etc/passwd", 400),
        ("/ping?host=127.0.0.1%3Bcat%20%2Fetc%2Fpasswd", 500),
        ("/ping?host=%24(whoami)", 500),
        ("/.env", 404),
        ("/.git/config", 404),
        ("/wp-config.php", 404),
    ]
    for i, (path, status) in enumerate(probes):
        req(at(18, 2) + timedelta(seconds=i * 7), ip, "GET", path, status, "curl/8.5.0")

    # Directory brute force with gobuster: many 404s very quickly.
    ip, ua = "203.0.113.200", "gobuster/3.6"
    words = ["admin", "backup", "old", "test", "dev", "api", "private", "uploads", "config", "db", "logs", "tmp", "secret", "panel", "cms", "staging", "portal", "manage", "data", "beta", "files", "internal", "v1", "v2"]
    for i, word in enumerate(words * 2):
        req(at(21, 47) + timedelta(seconds=i * 0.5), ip, "GET", f"/{word}{'/' if i >= len(words) else ''}", 200 if word == "api" else 404, ua, size=162)

    lines.sort(key=lambda item: item[0])
    return [text for _, text in lines]


def main():
    OUT.mkdir(exist_ok=True)
    for name, builder in (("auth.log", auth_log), ("firewall.log", firewall_log), ("access.log", access_log)):
        content = builder()
        (OUT / name).write_text("\n".join(content) + "\n", encoding="utf-8")
        print(f"wrote {OUT / name} ({len(content)} lines)")


if __name__ == "__main__":
    main()
