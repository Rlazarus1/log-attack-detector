"""End-to-end tests: run the real command on the sample logs."""

import csv
import json
from pathlib import Path

from logdetect.cli import main

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = [str(ROOT / "sample_logs" / name) for name in ("auth.log", "firewall.log", "access.log")]


def run(capsys, *args):
    code = main([*SAMPLES, "--year", "2026", *args])
    return code, capsys.readouterr().out


def test_samples_find_every_planted_attack(capsys, tmp_path):
    report = tmp_path / "alerts.json"
    code, out = run(capsys, "--json", str(report))
    assert code == 0
    assert "13 alert(s)" in out

    alerts = json.loads(report.read_text())
    found = {(a["rule"], a["source_ip"]) for a in alerts}
    assert ("ssh_bruteforce_success", "192.0.2.66") in found
    assert ("ssh_bruteforce", "203.0.113.45") in found
    assert ("port_scan", "198.51.100.23") in found
    assert ("host_sweep", "203.0.113.99") in found
    assert ("web_sql_injection", "203.0.113.77") in found
    assert ("web_dir_bruteforce", "203.0.113.200") in found


def test_samples_have_no_false_positives_on_normal_traffic(capsys, tmp_path):
    report = tmp_path / "alerts.json"
    run(capsys, "--json", str(report))
    ips = {a["source_ip"] for a in json.loads(report.read_text())}
    assert "10.0.0.12" not in ips  # the staff member who mistyped a password
    assert "198.51.100.7" not in ips  # the slow attacker, below the threshold by design


def test_min_severity_filter(capsys):
    _, out = run(capsys, "--min-severity", "critical")
    assert "1 alert(s): 1 critical" in out


def test_csv_output(capsys, tmp_path):
    report = tmp_path / "alerts.csv"
    run(capsys, "--csv", str(report))
    rows = list(csv.DictReader(report.open()))
    assert len(rows) == 13
    assert rows[0]["severity"] == "critical"


def test_config_file_and_allowlist(capsys, tmp_path):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"allowlist": ["192.0.2.66"]}))
    _, out = run(capsys, "--config", str(cfg))
    assert "192.0.2.66" not in out


def test_missing_file_is_a_clean_error(capsys):
    assert main(["does-not-exist.log"]) == 2
    assert "error" in capsys.readouterr().err


def test_bad_config_key_is_a_clean_error(capsys, tmp_path):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"tresholds": 3}))
    assert main([SAMPLES[0], "--config", str(cfg)]) == 2
