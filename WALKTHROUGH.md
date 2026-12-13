# Walkthrough

This explains how the code fits together and why it's built this way, in the order the data flows through it.

## The big picture

```text
log files ──> parsers.py ──> [Event, Event, ...] ──> detectors.py ──> [Alert, ...] ──> report.py ──> table / JSON / CSV
                                                          ^
                                                     config.py
```

The tool is a small pipeline with three stages: **parse**, **detect**, **report**. Each stage only talks to the next one through plain data classes (`Event` and `Alert` in `models.py`). That keeps each part simple and lets the tests check each stage on its own.

## models.py

Two data classes.

- `Event` is one log line that mattered: what kind it is (`ssh_failed`, `ssh_accepted`, `firewall`, `http`), when it happened, the source IP and the raw line. Each kind fills in its own extra fields (user, destination port, URL path…), and the rest stay `None`.
- `Alert` is one finding: which rule fired, how severe, which IP, the time range, how many events, a one-line summary, a `details` dict and a few raw lines as evidence.

Keeping the raw line in both is deliberate. An alert you can't trace back to the log is hard to trust, so every alert carries the lines that caused it.

## parsers.py

Turns text into `Event`s with regular expressions.

- **SSH:** matches the syslog prefix, checks the program is `sshd`, then looks for `Failed password for …` or `Accepted … for …`.
- **Firewall:** matches kernel lines and pulls out every `KEY=value` pair (`SRC=`, `DST=`, `DPT=`, `PROTO=`). This works for UFW and plain iptables `LOG` rules, because they share that format.
- **Web:** matches the Apache/Nginx "combined" format.

Design choices worth knowing:

- **Every line is offered to every parser.** No `--type` flag, and a mixed file like `/var/log/syslog` just works. The cost is a few extra regex checks per line, which is fine at this scale.
- **Only `Failed …` lines count as SSH failures.** sshd writes an `Invalid user admin from …` line *and* a `Failed password for invalid user admin …` line for one attempt. Counting both would double every number.
- **Two timestamp styles.** Classic syslog (`Dec 10 08:14:02`) has no year, so the parser uses `--year` or the current year, and steps back a year if that lands in the future (December logs read in January). Newer Ubuntu/Debian write RFC 3339 (`2026-12-10T08:14:02.123456+00:00`), which already carries the year and time zone.
- **URLs are decoded twice.** Attackers double-encode payloads (`%2527` → `%27` → `'`) to sneak past filters that decode once.
- **Bad lines are skipped, not fatal.** Real logs contain junk and odd bytes; the file is opened with `errors="replace"`.

## config.py

Holds the default thresholds and windows, and merges a user's JSON file on top. Unknown keys raise an error so a typo like `"tresholds"` fails loudly instead of silently doing nothing.

The `Allowlist` class uses Python's `ipaddress` module, so entries can be single IPs (`10.0.0.5`) or whole ranges (`10.0.0.0/24`), and IPv6 works too.

## detectors.py

The heart of the project.

### The sliding window (`find_bursts`)

Most rules ask the same question: *"Did one IP do X at least N times within T seconds?"* So that logic lives in one function that every rule reuses.

It walks through one IP's events in time order, keeping a window that only holds the last T seconds:

1. Add the next event to the window.
2. Drop events from the front that are now older than T seconds.
3. If what's left reaches the threshold, that stretch is part of an attack.
4. If this stretch overlaps the previous one, extend it instead of starting a new one, so a 10-minute attack becomes one alert, not hundreds.

The optional `distinct` argument changes what is counted. For SSH we count events ("5 failures"). For port scans we count **different** ports ("15 different ports"), because one IP retrying port 22 fifty times is not a scan. The same function with `distinct=dst_ip` gives the network sweep rule.

Why a window instead of a total count per IP? A total count can't tell a real attack (50 guesses in a minute) from a forgetful user over a month (50 typos spread over 30 days). The window measures **rate**, which is what separates them.

### SSH brute force

Groups failed logins by IP and runs `find_bursts`. For each burst it then checks whether the same IP logged in successfully during the burst or within 5 minutes after. If so, the alert becomes `ssh_bruteforce_success` and **critical**, because that likely means a guessed password, which is the case a real analyst cares about most.

### Port scans and sweeps

Same window, counting different ports (vertical scan) or different destination hosts (horizontal sweep). A scan of 100+ ports is raised to high because that is clearly automated.

### Web attacks

Two approaches side by side:

- **Signatures:** a list of `(name, severity, regex)` checked against each decoded URL, plus a regex for attack tools' user agents. Hits are grouped so each `(IP, attack type)` gives one alert with a count, instead of one alert per request.
- **Rate:** many 404s in a short time means someone is guessing hidden pages, which reuses `find_bursts`.

The signatures are kept readable on purpose. Real web application firewalls (like the OWASP Core Rule Set) have hundreds of rules; these cover the classic cases and are easy to extend by adding a line to `WEB_SIGNATURES`.

### False positives

The sample logs include normal behaviour that should stay quiet, and tests check it does: a user mistyping their password twice then logging in, occasional 404s, a URL with "union" and "select" in normal words (`/blog/selecting-a-union-for-pipes`), and a URL parameter like `;id=5` (which starts like the shell command `;id`). The command injection regex requires the command to end at a space, separator or the end of the string for that reason.

## report.py

Prints a summary line, then a table sorted by severity and time, sized to its contents. `-v` adds details and evidence. JSON keeps the full structure (good for feeding into other tools); CSV flattens it for a spreadsheet.

## cli.py

`argparse` options, then the pipeline: load config → parse every file → run every detector → filter by `--min-severity` → print and save. File and config errors print a clean message and exit with code 2 instead of a traceback.

## Tests

- `test_parsers.py`: each format, both timestamp styles, IPv6, double decoding, lines that must be ignored.
- `test_detectors.py`: threshold edges (4 vs 5 failures), window edges, merging, distinct counting, the success-after-brute-force case, allowlists, each web signature, and the false-positive cases.
- `test_cli.py`: runs the real command on the sample logs and checks every planted attack is found and the innocent IPs aren't.

## Ideas to add next

1. **GeoIP and reputation lookups.** Add the country and ASN for each attacking IP (MaxMind's free GeoLite2 database), and optionally check it against AbuseIPDB. Analysts triage faster when they see "48 failed logins from a hosting provider abroad".
2. **ML anomaly scoring.** Connect this to your Network Traffic Classification project: turn each IP's activity into features (attempts per minute, distinct users, distinct ports, 404 ratio) and score it with an Isolation Forest or your Random Forest. That catches things no fixed rule describes, like the low-and-slow attacker.
3. **Live tail mode.** A `--follow` flag that watches a log file as it grows (like `tail -f`) and prints alerts in real time, with a sliding window kept in memory per IP.
4. **Alerting and blocking.** Send critical alerts to Discord or Slack through a webhook, or print the `ufw deny from <ip>` / `iptables` commands to block offenders (what fail2ban does automatically).
5. **More log sources.** Windows Security event logs (event ID 4625 for failed logons), or JSON logs from cloud services. Each one is just a new parser function that returns `Event`s, so the detectors don't change.
