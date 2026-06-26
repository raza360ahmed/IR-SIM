"""
test_irsim.py — Unit Tests for IR-Sim
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from datetime import datetime
from src.parser   import parse_apache_line, parse_ssh_line, parse_firewall_line, detect_log_format
from src.detector import detect_brute_force, detect_sqli, detect_xss, detect_sensitive_access
from src.ioc      import classify_ip, extract_iocs, build_timeline


# ─── Parser Tests ───

class TestApacheParser:
    def test_parse_valid_line(self):
        line = '192.168.1.1 - - [15/Jun/2024:08:01:12 +0500] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'
        entry = parse_apache_line(line)
        assert entry is not None
        assert entry["source_ip"] == "192.168.1.1"
        assert entry["log_type"] == "apache"
        assert entry["fields"]["status"] == 200
        assert entry["fields"]["method"] == "GET"
        assert entry["fields"]["path"] == "/index.html"

    def test_parse_invalid_line(self):
        assert parse_apache_line("this is not a log line") is None

    def test_parse_sqli_in_path(self):
        line = '10.0.0.1 - - [15/Jun/2024:09:00:01 +0500] "GET /login.php?id=1\' HTTP/1.1" 500 234 "-" "sqlmap/1.7"'
        entry = parse_apache_line(line)
        assert entry is not None
        assert "login.php" in entry["fields"]["path"]


class TestSSHParser:
    def test_parse_failed_login(self):
        line = "Jun 15 08:30:00 webserver sshd[1234]: Failed password for root from 185.220.101.45 port 54321 ssh2"
        entry = parse_ssh_line(line)
        assert entry is not None
        assert entry["source_ip"] == "185.220.101.45"
        assert entry["fields"]["event_type"] == "failed_login"
        assert entry["fields"]["user"] == "root"

    def test_parse_accepted_login(self):
        line = "Jun 15 08:35:00 webserver sshd[1235]: Accepted password for deploy from 192.168.1.50 port 22222 ssh2"
        entry = parse_ssh_line(line)
        assert entry is not None
        assert entry["fields"]["event_type"] == "accepted_login"
        assert entry["fields"]["user"] == "deploy"

    def test_parse_comment_returns_none(self):
        assert parse_ssh_line("# This is a comment") is None


class TestFirewallParser:
    def test_parse_block(self):
        line = "Jun 15 08:00:01 webserver kernel: [UFW BLOCK] IN=eth0 OUT= SRC=185.220.101.45 DST=10.0.0.10 PROTO=TCP SPT=12345 DPT=22"
        entry = parse_firewall_line(line)
        assert entry is not None
        assert entry["source_ip"] == "185.220.101.45"
        assert entry["fields"]["action"] == "BLOCK"
        assert entry["fields"]["dst_port"] == 22

    def test_parse_allow(self):
        line = "Jun 15 07:30:00 webserver kernel: [UFW ALLOW] IN=eth0 OUT= SRC=192.168.1.100 DST=10.0.0.10 PROTO=TCP SPT=54321 DPT=80"
        entry = parse_firewall_line(line)
        assert entry is not None
        assert entry["fields"]["action"] == "ALLOW"
        assert entry["fields"]["dst_port"] == 80


# ─── Detector Tests ───

def make_ssh_entry(ip, event_type, user="root", ts=None):
    return {
        "timestamp":  ts or datetime(2024, 6, 15, 8, 30, 0),
        "source_ip":  ip,
        "log_type":   "ssh",
        "raw":        f"Failed password for {user} from {ip}",
        "fields":     {"event_type": event_type, "user": user}
    }

def make_apache_entry(ip, path, status=200, ua="Mozilla/5.0", ts=None):
    return {
        "timestamp":  ts or datetime(2024, 6, 15, 9, 0, 0),
        "source_ip":  ip,
        "log_type":   "apache",
        "raw":        f'{ip} - - [15/Jun/2024:09:00:00 +0500] "GET {path} HTTP/1.1" {status} 1234 "-" "{ua}"',
        "fields":     {"method": "GET", "path": path, "status": status, "ua": ua, "size": 1234}
    }


class TestDetectors:
    def test_brute_force_detected(self):
        # 6 failed logins from same IP within 60 seconds
        from datetime import timedelta
        base = datetime(2024, 6, 15, 8, 30, 0)
        entries = [
            make_ssh_entry("185.220.101.45", "failed_login", ts=base + timedelta(seconds=i))
            for i in range(6)
        ]
        alerts = detect_brute_force(entries)
        assert len(alerts) == 1
        assert alerts[0]["alert_type"] == "SSH Brute Force"
        assert alerts[0]["source_ip"] == "185.220.101.45"

    def test_brute_force_not_triggered(self):
        # Only 3 failed logins — below threshold
        entries = [make_ssh_entry("1.2.3.4", "failed_login") for _ in range(3)]
        alerts = detect_brute_force(entries)
        assert len(alerts) == 0

    def test_sqli_detected(self):
        entries = [
            make_apache_entry("185.220.101.45", "/login.php?id=1'+OR+'1'='1", status=200),
            make_apache_entry("185.220.101.45", "/page.php?id=1+UNION+SELECT+NULL--", status=200),
        ]
        alerts = detect_sqli(entries)
        assert len(alerts) >= 1
        assert any("SQL Injection" in a["alert_type"] for a in alerts)

    def test_xss_detected(self):
        entries = [
            make_apache_entry("203.0.113.99", "/search.php?q=<script>alert(1)</script>", status=200),
        ]
        alerts = detect_xss(entries)
        assert len(alerts) >= 1
        assert any("XSS" in a["alert_type"] for a in alerts)

    def test_sensitive_file_access(self):
        entries = [
            make_apache_entry("10.0.0.55", "/.git/config", status=200),
            make_apache_entry("10.0.0.55", "/.env", status=200),
        ]
        alerts = detect_sensitive_access(entries)
        assert len(alerts) >= 1
        assert any("Sensitive" in a["alert_type"] for a in alerts)


# ─── IOC Tests ───

class TestIOC:
    def test_classify_ip_internal(self):
        assert classify_ip("192.168.1.1") == "internal"
        assert classify_ip("10.0.0.1")    == "internal"
        assert classify_ip("172.16.0.1")  == "internal"

    def test_classify_ip_external(self):
        assert classify_ip("185.220.101.45") == "external"
        assert classify_ip("203.0.113.99")   == "external"
        assert classify_ip("8.8.8.8")        == "external"

    def test_classify_ip_empty(self):
        assert classify_ip("") == "unknown"

    def test_extract_iocs_returns_structure(self):
        entries = [make_apache_entry("1.2.3.4", "/test")]
        iocs = extract_iocs(entries, [])
        assert "ip_addresses" in iocs
        assert "targeted_usernames" in iocs
        assert "attacked_paths" in iocs
        assert "malicious_ips" in iocs

    def test_build_timeline_sorted(self):
        from datetime import timedelta
        base = datetime(2024, 6, 15, 8, 0, 0)
        alerts = [
            {
                "alert_type": "SSH Brute Force", "severity": "HIGH",
                "source_ip": "1.2.3.4", "description": "test",
                "first_seen": (base + timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"),
                "last_seen":  (base + timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"),
                "event_count": 1,
            },
            {
                "alert_type": "Port Scan", "severity": "HIGH",
                "source_ip": "1.2.3.4", "description": "test",
                "first_seen": base.strftime("%Y-%m-%d %H:%M:%S"),
                "last_seen":  base.strftime("%Y-%m-%d %H:%M:%S"),
                "event_count": 1,
            }
        ]
        timeline = build_timeline([], alerts)
        # Port scan should come before brute force (earlier timestamp)
        assert len(timeline) == 2
        assert timeline[0]["timestamp"] < timeline[1]["timestamp"]
