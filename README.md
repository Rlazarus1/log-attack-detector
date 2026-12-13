# Log Attack Detector

A Python command-line tool that reads server logs and flags attacks: SSH brute force (including brute force that succeeded), port scans, network sweeps and common web attacks.

It is rule-based, has no dependencies beyond the Python standard library, and every threshold can be tuned in a JSON config file.

## What it detects

| Rule | Log it reads | How it decides | Severity |
|---|---|---|---|
| `ssh_bruteforce` | auth.log / secure | 5+ failed SSH logins from one IP within 60 s | high |
| `ssh_bruteforce_success` | auth.log / secure | a brute-force burst followed by a successful login from the same IP within 5 min | critical |
| `port_scan` | iptables / UFW | one IP probing 15+ different ports within 60 s | medium, high at 100+ ports |
| `host_sweep` | iptables / UFW | one IP probing 10+ different hosts within 60 s | medium |
| `web_sql_injection` | access.log | `UNION SELECT`, `' OR '1'='1`, `SLEEP(5)`, `information_schema` … | high |
| `web_xss` | access.log | `<script>`, `onerror=`, `javascript:` … | medium |
| `web_path_traversal` | access.log | `../`, `/etc/passwd` … | high |
| `web_command_injection` | access.log | `;cat`, `$(whoami)`, `\|id` … | high |
| `web_sensitive_file_probe` | access.log | `/.env`, `/.git/`, `wp-config.php` … | low |
| `web_scanner_tool` | access.log | user agents like sqlmap, nikto, gobuster, nuclei | medium |
| `web_dir_bruteforce` | access.log | 20+ `404 Not Found` responses for one IP within 60 s | medium |

Web request paths are URL-decoded twice before matching, so double-encoded payloads (`%2527` → `'`) are still caught.

## Running it

Needs Python 3.8 or newer. Nothing to install for the tool itself.

```bash
git clone https://github.com/Rlazarus1/log-attack-detector.git
cd log-attack-detector
python -m logdetect sample_logs/auth.log sample_logs/firewall.log sample_logs/access.log
```

Point it at real logs the same way (you may need `sudo` to read them):

```bash
sudo python -m logdetect /var/log/auth.log /var/log/ufw.log /var/log/nginx/access.log
```

Log formats are recognised line by line, so you can pass files in any order, or a mixed file such as `/var/log/syslog`.

### Options

| Option | What it does |
|---|---|
| `-v`, `--verbose` | show details and the log lines behind each alert |
| `--json FILE` | also save alerts as JSON |
| `--csv FILE` | also save alerts as CSV |
| `--min-severity LEVEL` | hide alerts below `low`, `medium`, `high` or `critical` |
| `-c FILE`, `--config FILE` | load thresholds and an allowlist from JSON (see `config.example.json`) |
| `--year YEAR` | year for classic syslog lines, which don't record one (default: current year) |

## Example output

This is real output from the sample logs in this repo:

```text
$ python -m logdetect sample_logs/auth.log sample_logs/firewall.log sample_logs/access.log --json report.json
Scanned 3 file(s), 660 relevant event(s).
13 alert(s): 1 critical, 5 high, 6 medium, 1 low

SEVERITY  RULE                      SOURCE IP      FIRST SEEN           DURATION  COUNT  SUMMARY
--------  ------------------------  -------------  -------------------  --------  -----  --------------------------------------------------------
CRITICAL  ssh_bruteforce_success    192.0.2.66     2026-12-10 14:40:00  41s       9      9 failed SSH logins, then a successful login as 'deploy'
HIGH      web_sql_injection         203.0.113.77   2026-12-10 01:12:00  42s       15     15 request(s) matching sql injection
HIGH      ssh_bruteforce            203.0.113.45   2026-12-10 02:14:05  117s      48     48 failed SSH logins for 7 user(s)
HIGH      port_scan                 198.51.100.23  2026-12-10 03:30:00  27s       140    Probed 140 different ports on 1 host(s)
HIGH      web_path_traversal        198.51.100.51  2026-12-10 18:02:00  14s       3      3 request(s) matching path traversal
HIGH      web_command_injection     198.51.100.51  2026-12-10 18:02:14  7s        2      2 request(s) matching command injection
MEDIUM    web_scanner_tool          203.0.113.77   2026-12-10 01:12:00  42s       15     15 request(s) from an attack tool (sqlmap)
MEDIUM    host_sweep                203.0.113.99   2026-12-10 11:05:01  23s       25     Probed 25 different hosts on port(s) 445
MEDIUM    web_xss                   192.0.2.140    2026-12-10 13:20:00  80s       3      3 request(s) matching xss
MEDIUM    port_scan                 192.0.2.201    2026-12-10 16:45:00  27s       20     Probed 20 different ports on 1 host(s)
MEDIUM    web_scanner_tool          203.0.113.200  2026-12-10 21:47:00  23s       48     48 request(s) from an attack tool (gobuster)
MEDIUM    web_dir_bruteforce        203.0.113.200  2026-12-10 21:47:00  23s       46     46 '404 Not Found' responses (guessing hidden pages)
LOW       web_sensitive_file_probe  198.51.100.51  2026-12-10 18:02:28  14s       3      3 request(s) matching sensitive file probe

JSON report written to report.json
```

With `-v` each alert also shows its details and evidence:

```text
$ python -m logdetect sample_logs/auth.log -v --min-severity critical
Scanned 1 file(s), 86 relevant event(s).
1 alert(s): 1 critical

SEVERITY  RULE                    SOURCE IP   FIRST SEEN           DURATION  COUNT  SUMMARY
--------  ----------------------  ----------  -------------------  --------  -----  --------------------------------------------------------
CRITICAL  ssh_bruteforce_success  192.0.2.66  2026-12-10 14:40:00  41s       9      9 failed SSH logins, then a successful login as 'deploy'

[1] CRITICAL ssh_bruteforce_success from 192.0.2.66
    9 failed SSH logins, then a successful login as 'deploy'
    2026-12-10 14:40:00 -> 2026-12-10 14:40:41
    users_tried: ['deploy']
    logged_in_as: deploy
    evidence:
      Dec 10 14:40:00 web01 sshd[2371]: Failed password for deploy from 192.0.2.66 port 58460 ssh2
      Dec 10 14:40:04 web01 sshd[2374]: Failed password for deploy from 192.0.2.66 port 47677 ssh2
      Dec 10 14:40:41 web01 sshd[2411]: Accepted password for deploy from 192.0.2.66 port 56876 ssh2
```

One alert in the JSON report:

```json
{
  "rule": "ssh_bruteforce_success",
  "severity": "critical",
  "source_ip": "192.0.2.66",
  "first_seen": "2026-12-10T14:40:00",
  "last_seen": "2026-12-10T14:40:41",
  "count": 9,
  "summary": "9 failed SSH logins, then a successful login as 'deploy'",
  "details": { "users_tried": ["deploy"], "logged_in_as": "deploy" },
  "evidence": ["Dec 10 14:40:00 web01 sshd[2371]: Failed password for deploy from 192.0.2.66 port 58460 ssh2", "..."]
}
```

## How detection works

1. **Parse.** Every line is offered to three parsers (SSH, firewall, web access log). The first one that recognises it turns it into an `Event` with a timestamp, source IP and the fields that matter (user, destination port, URL path…). Unrecognised lines are skipped.
2. **Detect.** Each rule groups events by source IP.
   - The SSH, port-scan, sweep and 404 rules use a **sliding time window**: "did this IP reach N within T seconds?". Overlapping windows are merged so one long attack gives one alert. Port scans count *different* ports, so hammering port 22 is not a scan.
   - The web rules use **signatures**: regular expressions for known attack patterns, checked against each decoded URL and user agent.
3. **Report.** Alerts are sorted by severity, then time, and printed as a table. JSON and CSV are optional.

See [WALKTHROUGH.md](WALKTHROUGH.md) for a module-by-module explanation and design choices.

### What it deliberately doesn't catch

- **Low-and-slow attacks.** An attacker who guesses once every five minutes never fills a 60-second window. The sample `auth.log` includes one (`198.51.100.7`) to show this. A longer window or a per-day count would catch it, at the cost of more false alarms.
- **Distributed attacks.** Many IPs each making a few attempts stay under a per-IP threshold.
- **New or obfuscated web payloads** that don't match the signatures.

## Sample logs

`sample_logs/` holds three made-up logs with normal traffic and planted attacks. They are generated by `scripts/generate_samples.py` (fixed random seed, so the output is reproducible). All addresses are from the ranges reserved for documentation (RFC 5737) or private `10.0.0.x` addresses, so no real IPs appear.

The normal traffic includes things that should **not** alert: a staff member mistyping their password twice, a few broken links returning 404, a blog URL containing the words "union" and "select", and single background probes on the firewall.

## Tests

```bash
pip install -r requirements.txt
python -m pytest
```

45 tests cover the parsers (both syslog timestamp styles, IPv6, double URL encoding), each rule's thresholds and windows, the cases that must not alert, and end-to-end runs of the CLI on the sample logs.

## Project layout

```text
logdetect/
  models.py      Event and Alert data classes
  parsers.py     log line -> Event
  config.py      default thresholds, JSON config loading, allowlist
  detectors.py   the rules (Events -> Alerts)
  report.py      table, JSON and CSV output
  cli.py         command-line options
sample_logs/     generated example logs
scripts/         sample log generator
tests/           pytest tests
```

## Tech

Python 3 (standard library only: `re`, `datetime`, `ipaddress`, `argparse`, `json`, `csv`), pytest.

## License

MIT, see [LICENSE](LICENSE).
