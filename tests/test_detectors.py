from helpers import config, events, fw, http, ssh_accepted, ssh_failed

from logdetect.detectors import detect_port_scan, detect_ssh_bruteforce, detect_web_attacks, find_bursts, run_all

# --- the sliding window ------------------------------------------------------


def test_find_bursts_respects_threshold():
    evs = events([ssh_failed(i) for i in range(4)])
    assert find_bursts(evs, window_seconds=60, threshold=5) == []
    evs = events([ssh_failed(i) for i in range(5)])
    assert len(find_bursts(evs, window_seconds=60, threshold=5)) == 1


def test_find_bursts_respects_window():
    # 5 attempts, but 20 seconds apart: never 5 inside any 60 second window.
    evs = events([ssh_failed(i * 20) for i in range(5)])
    assert find_bursts(evs, window_seconds=60, threshold=5) == []


def test_one_long_attack_is_one_burst():
    evs = events([ssh_failed(i * 2) for i in range(100)])
    bursts = find_bursts(evs, window_seconds=60, threshold=5)
    assert len(bursts) == 1
    assert len(bursts[0]) == 100


def test_two_separate_attacks_are_two_bursts():
    lines = [ssh_failed(i) for i in range(6)] + [ssh_failed(3600 + i) for i in range(6)]
    assert len(find_bursts(events(lines), window_seconds=60, threshold=5)) == 2


def test_distinct_counts_values_not_events():
    same_port = events([fw(i, dpt=22) for i in range(50)])
    assert find_bursts(same_port, 60, 15, distinct=lambda e: e.dst_port) == []


# --- SSH brute force -----------------------------------------------------------


def test_bruteforce_alert():
    alerts = detect_ssh_bruteforce(events([ssh_failed(i, user=u) for i, u in enumerate(["root", "admin"] * 5)]), config())
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.rule, a.severity, a.count) == ("ssh_bruteforce", "high", 10)
    assert a.details["users_tried"] == ["admin", "root"]


def test_typos_then_login_is_not_an_attack():
    lines = [ssh_failed(0, user="ryan"), ssh_failed(5, user="ryan"), ssh_accepted(10, user="ryan")]
    assert detect_ssh_bruteforce(events(lines), config()) == []


def test_bruteforce_then_success_is_critical():
    lines = [ssh_failed(i, user="deploy") for i in range(8)] + [ssh_accepted(30, user="deploy")]
    alerts = detect_ssh_bruteforce(events(lines), config())
    assert alerts[0].rule == "ssh_bruteforce_success"
    assert alerts[0].severity == "critical"
    assert alerts[0].details["logged_in_as"] == "deploy"


def test_success_from_another_ip_does_not_escalate():
    lines = [ssh_failed(i) for i in range(8)] + [ssh_accepted(30, ip="10.0.0.12")]
    assert detect_ssh_bruteforce(events(lines), config())[0].severity == "high"


def test_success_long_after_attack_does_not_escalate():
    lines = [ssh_failed(i) for i in range(8)] + [ssh_accepted(5000)]
    assert detect_ssh_bruteforce(events(lines), config())[0].severity == "high"


def test_thresholds_come_from_config():
    lines = [ssh_failed(i) for i in range(3)]
    assert detect_ssh_bruteforce(events(lines), config()) == []
    assert len(detect_ssh_bruteforce(events(lines), config(ssh_bruteforce={"threshold": 3}))) == 1


def test_allowlist_hides_ip_and_cidr():
    lines = [ssh_failed(i, ip="10.0.0.7") for i in range(10)]
    assert detect_ssh_bruteforce(events(lines), config(allowlist=["10.0.0.0/24"])) == []
    assert detect_ssh_bruteforce(events(lines), config(allowlist=["10.0.0.7"])) == []


# --- port scans ----------------------------------------------------------------


def test_vertical_port_scan():
    alerts = detect_port_scan(events([fw(i, dpt=1000 + i) for i in range(20)]), config())
    assert [a.rule for a in alerts] == ["port_scan"]
    assert alerts[0].severity == "medium"


def test_big_port_scan_is_high():
    alerts = detect_port_scan(events([fw(i * 0.1, dpt=i + 1) for i in range(150)]), config())
    assert alerts[0].severity == "high"


def test_horizontal_sweep():
    alerts = detect_port_scan(events([fw(i, dpt=445, dst=f"10.0.0.{i}") for i in range(1, 15)]), config())
    assert [a.rule for a in alerts] == ["host_sweep"]


def test_slow_scan_below_window_is_missed():
    # A known limit of fixed windows: one port every 10 seconds stays under 15 per 60s.
    assert detect_port_scan(events([fw(i * 10, dpt=1000 + i) for i in range(30)]), config()) == []


# --- web attacks ---------------------------------------------------------------


def rules_for(path, ua="Mozilla/5.0"):
    return {a.rule for a in detect_web_attacks(events([http(0, path, ua=ua)]), config())}


def test_sql_injection():
    assert "web_sql_injection" in rules_for("/p?id=1%27%20OR%20%271%27%3D%271")
    assert "web_sql_injection" in rules_for("/p?id=1%20UNION%20ALL%20SELECT%20password%20FROM%20users")
    assert "web_sql_injection" in rules_for("/p?id=1%20AND%20SLEEP(5)")


def test_xss():
    assert "web_xss" in rules_for("/s?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert "web_xss" in rules_for("/s?q=%3Cimg%20src=x%20onerror=alert(1)%3E")


def test_path_traversal():
    assert "web_path_traversal" in rules_for("/download?file=..%2F..%2Fetc%2Fpasswd")


def test_command_injection():
    assert "web_command_injection" in rules_for("/ping?host=1.1.1.1%3Bwhoami")
    assert "web_command_injection" in rules_for("/ping?host=%24(id)")


def test_scanner_user_agent():
    assert "web_scanner_tool" in rules_for("/", ua="Mozilla/5.00 (Nikto/2.5.0)")


def test_normal_pages_are_clean():
    for path in ["/", "/blog/selecting-a-union-for-pipes", "/search?q=red+shoes", "/products?id=12", "/page;jsessionid=abc", "/item;id=5", "/about-us/sh"]:
        assert rules_for(path) == set(), path


def test_directory_bruteforce():
    lines = [http(i * 0.5, f"/guess{i}", ip="203.0.113.200", status=404) for i in range(25)]
    alerts = detect_web_attacks(events(lines), config())
    assert [a.rule for a in alerts] == ["web_dir_bruteforce"]


def test_a_few_broken_links_are_fine():
    lines = [http(i * 30, "/old-page", status=404) for i in range(10)]
    assert detect_web_attacks(events(lines), config()) == []


# --- everything together --------------------------------------------------------


def test_run_all_sorts_most_severe_first():
    lines = [fw(i, dpt=1000 + i) for i in range(20)] + [ssh_failed(i) for i in range(8)] + [ssh_accepted(20)]
    severities = [a.severity for a in run_all(events(lines), config())]
    assert severities == ["critical", "medium"]
