"""
parser.py — Multi-Format Log Parser
-------------------------------------
Reads and normalizes log entries from different sources into
a unified format that the detector can analyze.

WHY NORMALIZATION MATTERS:
  Apache log:   '185.220.101.45 - - [15/Jun/2024:09:00:01] "GET /login.php?id=1'" 500'
  SSH log:      'Jun 15 08:30:00 webserver sshd[1234]: Failed password for root from 185.220.101.45'
  Firewall log: 'Jun 15 08:00:01 webserver kernel: [UFW BLOCK] IN=eth0 SRC=185.220.101.45 DPT=22'

All different formats — but we want ONE consistent structure:
  {
    "timestamp": datetime object,
    "source_ip": "185.220.101.45",
    "log_type": "apache",
    "raw": "original line",
    "fields": { ... format-specific fields ... }
  }

This is exactly what SIEMs (Splunk, Elastic) do: normalize logs from
hundreds of sources into a common schema for unified analysis.
"""

import re
from datetime import datetime
from pathlib import Path


# ─────────────────────────────────────────────
#  UNIFIED LOG ENTRY STRUCTURE
# ─────────────────────────────────────────────
def make_entry(timestamp, source_ip, log_type, raw_line, fields=None):
    """
    Create a normalized log entry dict.
    Every parsed line becomes this structure regardless of source format.

    Args:
        timestamp  : datetime object
        source_ip  : Source IP address string (or "" if not applicable)
        log_type   : "apache" | "ssh" | "firewall" | "unknown"
        raw_line   : Original unparsed log line
        fields     : Dict of format-specific additional fields

    Returns:
        Normalized entry dict
    """
    return {
        "timestamp":  timestamp,
        "source_ip":  source_ip,
        "log_type":   log_type,
        "raw":        raw_line.strip(),
        "fields":     fields or {}
    }


# ─────────────────────────────────────────────
#  APACHE ACCESS LOG PARSER
#  Format: Combined Log Format (CLF)
#  IP - user [day/Mon/year:H:M:S +tz] "METHOD /path HTTP/ver" status size
# ─────────────────────────────────────────────
APACHE_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)'           # Source IP
    r'\s+-\s+-\s+'                            # ident and authuser (usually - -)
    r'\[(?P<time>[^\]]+)\]'                   # [15/Jun/2024:08:01:12 +0500]
    r'\s+"(?P<method>\w+)\s+'                 # "GET
    r'(?P<path>[^\s"]+)'                      # /page.php?id=1
    r'(?:\s+HTTP/[\d.]+)?"\s+'               # HTTP/1.1"
    r'(?P<status>\d{3})'                      # 200
    r'\s+(?P<size>\d+|-)'                     # 1234 (or - if empty)
    r'(?:\s+"(?P<referrer>[^"]*)")?'          # "referrer" (optional)
    r'(?:\s+"(?P<ua>[^"]*)")?'               # "user-agent" (optional)
)

APACHE_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_apache_line(line: str):
    """Parse a single Apache Combined Log Format line."""
    m = APACHE_PATTERN.match(line.strip())
    if not m:
        return None

    try:
        ts = datetime.strptime(m.group("time"), APACHE_TIME_FORMAT)
        ts = ts.replace(tzinfo=None)  # Strip timezone for uniform comparison
    except ValueError:
        ts = datetime.now()

    fields = {
        "method":   m.group("method"),
        "path":     m.group("path"),
        "status":   int(m.group("status")),
        "size":     int(m.group("size")) if m.group("size") != "-" else 0,
        "referrer": m.group("referrer") or "",
        "ua":       m.group("ua") or "",
    }

    return make_entry(ts, m.group("ip"), "apache", line, fields)


# ─────────────────────────────────────────────
#  SSH AUTH LOG PARSER
#  Format: Mon DD HH:MM:SS hostname process[pid]: message
#  Examples:
#    Jun 15 08:30:00 webserver sshd[1234]: Failed password for root from 1.2.3.4
#    Jun 15 08:35:00 webserver sshd[1235]: Accepted password for deploy from 1.2.3.4
#    Jun 15 10:15:00 webserver sudo[1400]: deploy : USER=root ; COMMAND=/bin/bash
# ─────────────────────────────────────────────
SSH_TIME_PATTERN = re.compile(
    r'(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)'
)

SSH_FAILED_PATTERN = re.compile(
    r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)'
)

SSH_ACCEPTED_PATTERN = re.compile(
    r'Accepted (?P<method>\w+) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)'
)

SSH_SUDO_PATTERN = re.compile(
    r'(?P<user>\S+)\s+:\s+.*?COMMAND=(?P<cmd>.+?)$'
)

SSH_INVALID_PATTERN = re.compile(
    r'Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)'
)


def parse_ssh_timestamp(line: str, year: int = None) -> datetime:
    """
    Parse SSH log timestamp.
    SSH logs don't include the year (frustrating!) so we use current year.
    Format: 'Jun 15 08:30:00'
    """
    m = SSH_TIME_PATTERN.search(line)
    if not m:
        return datetime.now()

    year = year or datetime.now().year
    time_str = f"{m.group('month')} {m.group('day')} {m.group('time')} {year}"
    try:
        return datetime.strptime(time_str, "%b %d %H:%M:%S %Y")
    except ValueError:
        return datetime.now()


def parse_ssh_line(line: str):
    """Parse a single SSH auth.log line."""
    # Skip comment lines
    if line.startswith("#") or not line.strip():
        return None

    ts = parse_ssh_timestamp(line, year=2024)  # Use 2024 for our sample logs
    source_ip = ""
    fields = {"event_type": "unknown", "user": "", "cmd": ""}

    # Failed login
    m = SSH_FAILED_PATTERN.search(line)
    if m:
        source_ip = m.group("ip")
        fields = {
            "event_type": "failed_login",
            "user": m.group("user"),
            "cmd": ""
        }
        return make_entry(ts, source_ip, "ssh", line, fields)

    # Successful login
    m = SSH_ACCEPTED_PATTERN.search(line)
    if m:
        source_ip = m.group("ip")
        fields = {
            "event_type": "accepted_login",
            "user": m.group("user"),
            "method": m.group("method"),
            "cmd": ""
        }
        return make_entry(ts, source_ip, "ssh", line, fields)

    # Invalid user
    m = SSH_INVALID_PATTERN.search(line)
    if m:
        source_ip = m.group("ip")
        fields = {
            "event_type": "invalid_user",
            "user": m.group("user"),
            "cmd": ""
        }
        return make_entry(ts, source_ip, "ssh", line, fields)

    # Sudo command
    m = SSH_SUDO_PATTERN.search(line)
    if m and "sudo" in line:
        fields = {
            "event_type": "sudo_command",
            "user": m.group("user"),
            "cmd": m.group("cmd").strip()
        }
        return make_entry(ts, "", "ssh", line, fields)

    # Generic SSH event (session open/close, etc.)
    if "sshd" in line or "sudo" in line or "pam_unix" in line:
        # Try to extract IP if present
        ip_match = re.search(r'from (\d+\.\d+\.\d+\.\d+)', line)
        if ip_match:
            source_ip = ip_match.group(1)
        fields["event_type"] = "session_event"
        return make_entry(ts, source_ip, "ssh", line, fields)

    return None


# ─────────────────────────────────────────────
#  FIREWALL LOG PARSER
#  UFW/iptables format:
#  Jun 15 08:00:01 host kernel: [UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=10.0.0.10 PROTO=TCP DPT=22
# ─────────────────────────────────────────────
FW_PATTERN = re.compile(
    r'(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)'
    r'.*?\[UFW (?P<action>BLOCK|ALLOW)\]'
    r'.*?SRC=(?P<src>\d+\.\d+\.\d+\.\d+)'
    r'.*?DST=(?P<dst>\d+\.\d+\.\d+\.\d+)'
    r'.*?PROTO=(?P<proto>\w+)'
    r'(?:.*?SPT=(?P<spt>\d+))?'
    r'(?:.*?DPT=(?P<dpt>\d+))?'
)


def parse_firewall_line(line: str):
    """Parse a single UFW/iptables firewall log line."""
    if line.startswith("#") or not line.strip():
        return None

    m = FW_PATTERN.search(line)
    if not m:
        return None

    year = 2024  # Use sample year
    time_str = f"{m.group('month')} {m.group('day')} {m.group('time')} {year}"
    try:
        ts = datetime.strptime(time_str, "%b %d %H:%M:%S %Y")
    except ValueError:
        ts = datetime.now()

    fields = {
        "action":   m.group("action"),           # BLOCK or ALLOW
        "dst_ip":   m.group("dst"),              # Destination IP (our server)
        "protocol": m.group("proto"),             # TCP/UDP/ICMP
        "src_port": int(m.group("spt") or 0),   # Source port
        "dst_port": int(m.group("dpt") or 0),   # Destination port
    }

    return make_entry(ts, m.group("src"), "firewall", line, fields)


# ─────────────────────────────────────────────
#  AUTO-DETECT LOG FORMAT
# ─────────────────────────────────────────────
def detect_log_format(filepath: str) -> str:
    """
    Auto-detect the format of a log file by reading the first few lines.

    Strategy: Try each parser on the first non-comment line.
    Whichever one succeeds = that's the format.

    Returns: "apache" | "ssh" | "firewall" | "unknown"
    """
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("#") or not line.strip():
                    continue

                if parse_apache_line(line):
                    return "apache"
                if parse_ssh_line(line):
                    return "ssh"
                if parse_firewall_line(line):
                    return "firewall"
                break  # Give up after first real line
    except Exception:
        pass

    return "unknown"


# ─────────────────────────────────────────────
#  MAIN PARSE FUNCTION
# ─────────────────────────────────────────────
def parse_log_file(filepath: str, log_format: str = "auto") -> list:
    """
    Parse an entire log file into a list of normalized entry dicts.

    Args:
        filepath   : Path to log file
        log_format : "apache" | "ssh" | "firewall" | "auto" (detect automatically)

    Returns:
        List of normalized entry dicts, sorted by timestamp
    """
    path = Path(filepath)
    if not path.exists():
        print(f"  [ERROR] File not found: {filepath}")
        return []

    # Auto-detect format if needed
    if log_format == "auto":
        log_format = detect_log_format(filepath)
        print(f"  [*] Detected format: {log_format} ({path.name})")

    # Select parser function
    parsers = {
        "apache":   parse_apache_line,
        "ssh":      parse_ssh_line,
        "firewall": parse_firewall_line,
    }

    parser_func = parsers.get(log_format)
    if not parser_func:
        print(f"  [WARNING] Unknown log format: {log_format}")
        return []

    entries = []
    errors = 0

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line_num, line in enumerate(f, 1):
            if line.startswith("#") or not line.strip():
                continue
            try:
                entry = parser_func(line)
                if entry:
                    entries.append(entry)
            except Exception:
                errors += 1

    print(f"  [*] Parsed {len(entries)} entries from {path.name} ({errors} errors)")

    # Sort by timestamp for chronological analysis
    entries.sort(key=lambda e: e["timestamp"])
    return entries


def parse_multiple_logs(file_paths: list) -> list:
    """
    Parse multiple log files and merge into one chronologically sorted list.

    Args:
        file_paths : List of log file paths

    Returns:
        Merged, sorted list of all entries across all files
    """
    all_entries = []
    for fp in file_paths:
        entries = parse_log_file(fp, log_format="auto")
        all_entries.extend(entries)

    # Sort everything together by timestamp
    all_entries.sort(key=lambda e: e["timestamp"])
    print(f"\n  [*] Total entries across all logs: {len(all_entries)}")
    return all_entries
