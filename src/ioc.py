"""
ioc.py — Indicators of Compromise (IOC) Extractor & Timeline Builder
----------------------------------------------------------------------
IOCs are artifacts that indicate a security incident occurred.
Analysts collect them to:
  1. Block the attacker (firewall rules, threat intel sharing)
  2. Hunt for the same attacker in other systems
  3. Document the incident for legal/compliance purposes

TYPES OF IOCs:
  IP addresses   — attacker infrastructure
  URLs/paths     — attack vectors used
  Usernames      — targeted or compromised accounts
  User-Agents    — tools the attacker used
  File hashes    — (not in logs, but in memory/disk forensics)
  Domains        — C2 infrastructure

TIMELINE:
  A chronological reconstruction of the attack shows:
    - When the attacker arrived
    - What reconnaissance they did
    - What they attempted/exploited
    - What they accessed
    - When they left

  This is the core deliverable of any IR engagement.
"""

import re
from datetime import datetime
from collections import defaultdict, Counter


# ─────────────────────────────────────────────
#  IP ADDRESS EXTRACTION & CLASSIFICATION
# ─────────────────────────────────────────────
def classify_ip(ip: str) -> str:
    """
    Classify an IP address as private (internal) or public (external).

    RFC 1918 private ranges:
      10.0.0.0/8       — Large enterprise networks
      172.16.0.0/12    — Medium networks
      192.168.0.0/16   — Home/small office networks
      127.0.0.0/8      — Loopback (this machine)

    Why it matters:
      External IPs = potential attacker
      Internal IPs = insider threat or lateral movement
    """
    if not ip:
        return "unknown"
    if (ip.startswith("10.")         or
        ip.startswith("127.")        or
        ip.startswith("192.168.")    or
        ip.startswith("172.16.")     or
        ip.startswith("172.17.")     or
        ip.startswith("172.18.")     or
        ip.startswith("172.19.")     or
        ip.startswith("172.20.")     or
        ip.startswith("172.21.")     or
        ip.startswith("172.22.")     or
        ip.startswith("172.23.")     or
        ip.startswith("172.24.")     or
        ip.startswith("172.25.")     or
        ip.startswith("172.26.")     or
        ip.startswith("172.27.")     or
        ip.startswith("172.28.")     or
        ip.startswith("172.29.")     or
        ip.startswith("172.30.")     or
        ip.startswith("172.31.")):
        return "internal"
    return "external"


def extract_iocs(entries: list, alerts: list) -> dict:
    """
    Extract all Indicators of Compromise from log entries and alerts.

    Returns a structured IOC report with:
      - IP addresses (with classification and request counts)
      - Targeted usernames
      - Attacker tools (user agents)
      - Attacked paths/URLs
      - Targeted ports
      - Timeline of events
    """

    # ─── IP Addresses ───
    ip_counter = Counter()
    ip_log_types = defaultdict(set)

    for entry in entries:
        ip = entry.get("source_ip", "")
        if ip:
            ip_counter[ip] += 1
            ip_log_types[ip].add(entry["log_type"])

    # Get IPs from alerts too (may aggregate multiple IPs)
    alert_ips = set()
    for alert in alerts:
        for ip in alert["source_ip"].split(", "):
            ip = ip.strip()
            if ip:
                alert_ips.add(ip)

    ip_iocs = []
    for ip, count in ip_counter.most_common():
        classification = classify_ip(ip)
        is_malicious = ip in alert_ips
        ip_iocs.append({
            "ip": ip,
            "classification": classification,
            "request_count": count,
            "log_sources": sorted(ip_log_types[ip]),
            "flagged_malicious": is_malicious,
            "threat_level": "HIGH" if is_malicious and classification == "external" else
                           "MEDIUM" if is_malicious else "LOW"
        })

    # Sort: flagged + external first
    ip_iocs.sort(key=lambda x: (not x["flagged_malicious"], x["classification"] == "internal"))

    # ─── Targeted Usernames ───
    username_counter = Counter()
    for entry in entries:
        user = entry["fields"].get("user", "")
        if user and entry["log_type"] == "ssh":
            username_counter[user] += 1

    # ─── Attacker Tools (User-Agents) ───
    ua_counter = Counter()
    for entry in entries:
        ua = entry["fields"].get("ua", "")
        if ua and ua not in ("-", ""):
            ua_counter[ua] += 1

    # ─── Attacked Paths ───
    path_counter = Counter()
    for entry in entries:
        path = entry["fields"].get("path", "")
        status = entry["fields"].get("status", 0)
        if path and status in [200, 403, 500]:  # Interesting status codes
            # Strip query string for grouping
            base_path = path.split("?")[0]
            path_counter[base_path] += 1

    # ─── Targeted Ports ───
    port_counter = Counter()
    for entry in entries:
        if entry["log_type"] == "firewall":
            port = entry["fields"].get("dst_port", 0)
            if port:
                port_counter[port] += 1

    return {
        "ip_addresses": ip_iocs,
        "targeted_usernames": [
            {"username": u, "attempt_count": c}
            for u, c in username_counter.most_common(20)
        ],
        "attacker_tools": [
            {"user_agent": ua[:100], "request_count": c}
            for ua, c in ua_counter.most_common(10)
        ],
        "attacked_paths": [
            {"path": p, "hit_count": c}
            for p, c in path_counter.most_common(20)
        ],
        "targeted_ports": [
            {"port": p, "hit_count": c}
            for p, c in port_counter.most_common(15)
        ],
        "total_unique_ips": len(ip_counter),
        "total_external_ips": sum(1 for ip in ip_counter if classify_ip(ip) == "external"),
        "malicious_ips": [ioc["ip"] for ioc in ip_iocs if ioc["flagged_malicious"]],
    }


# ─────────────────────────────────────────────
#  ATTACK TIMELINE BUILDER
#  Reconstructs the attack chronologically
# ─────────────────────────────────────────────

# Map alert types to attack phase (MITRE ATT&CK inspired)
ATTACK_PHASES = {
    "Port Scan":              ("Reconnaissance",         "TA0043"),
    "Web Scanner Detected":   ("Reconnaissance",         "TA0043"),
    "SSH Brute Force":        ("Initial Access",         "TA0001"),
    "SQL Injection Attempt":  ("Initial Access",         "TA0001"),
    "XSS Attempt":            ("Initial Access",         "TA0001"),
    "Sensitive File Exposed":  ("Collection",            "TA0009"),
    "Sensitive Path Probing": ("Discovery",              "TA0007"),
    "Privilege Escalation":   ("Privilege Escalation",   "TA0004"),
}


def build_timeline(entries: list, alerts: list) -> list:
    """
    Build a chronological attack timeline combining log entries and alerts.

    Each timeline event has:
      - timestamp
      - phase (Reconnaissance, Initial Access, etc.)
      - event_type
      - source_ip
      - description
      - severity

    The timeline tells the STORY of the attack — who did what, when.
    """
    timeline_events = []

    # Add alert-based events
    for alert in alerts:
        phase, mitre_id = ATTACK_PHASES.get(alert["alert_type"], ("Unknown", ""))

        timeline_events.append({
            "timestamp":    alert["first_seen"],
            "phase":        phase,
            "mitre_id":     mitre_id,
            "event_type":   alert["alert_type"],
            "source_ip":    alert["source_ip"],
            "description":  alert["description"],
            "severity":     alert["severity"],
            "evidence_count": alert["event_count"],
            "is_alert":     True,
        })

    # Add notable individual log entries (sensitive file access, logins)
    for entry in entries:
        if entry["log_type"] == "ssh":
            event_type = entry["fields"].get("event_type", "")
            if event_type == "accepted_login":
                timeline_events.append({
                    "timestamp":    entry["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    "phase":        "Initial Access",
                    "mitre_id":     "TA0001",
                    "event_type":   "Successful SSH Login",
                    "source_ip":    entry["source_ip"],
                    "description":  f"SSH login accepted for user '{entry['fields'].get('user', '?')}' from {entry['source_ip']}",
                    "severity":     "HIGH" if classify_ip(entry["source_ip"]) == "external" else "MEDIUM",
                    "evidence_count": 1,
                    "is_alert":     False,
                })

        elif entry["log_type"] == "apache":
            status = entry["fields"].get("status", 0)
            path   = entry["fields"].get("path", "")
            # Log successful access to sensitive paths
            if status == 200 and any(
                re.search(p, path, re.IGNORECASE)
                for p in [r"\.git", r"\.env", r"\.sql", r"backup", r"phpinfo"]
            ):
                timeline_events.append({
                    "timestamp":    entry["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    "phase":        "Collection",
                    "mitre_id":     "TA0009",
                    "event_type":   "Sensitive File Accessed",
                    "source_ip":    entry["source_ip"],
                    "description":  f"HTTP 200 for sensitive path: {path[:80]}",
                    "severity":     "CRITICAL",
                    "evidence_count": 1,
                    "is_alert":     False,
                })

    # Sort chronologically
    def sort_key(e):
        ts = e["timestamp"]
        if isinstance(ts, str):
            try:
                return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
            except Exception:
                return datetime.min
        return ts

    timeline_events.sort(key=sort_key)

    # Normalize all timestamps to strings
    for event in timeline_events:
        if isinstance(event["timestamp"], datetime):
            event["timestamp"] = event["timestamp"].strftime("%Y-%m-%d %H:%M:%S")

    return timeline_events


def generate_executive_summary(alerts: list, iocs: dict, timeline: list) -> dict:
    """
    Generate a high-level executive summary for the IR report.

    The executive summary answers:
      - Was there an incident? How severe?
      - How many attackers? From where?
      - What did they do?
      - What was exposed?
      - What should be done immediately?

    This is what a CISO or manager reads — non-technical, action-focused.
    """
    from collections import Counter

    severity_counts = Counter(a["severity"] for a in alerts)
    overall_severity = (
        "CRITICAL" if severity_counts["CRITICAL"] > 0 else
        "HIGH"     if severity_counts["HIGH"] > 0     else
        "MEDIUM"   if severity_counts["MEDIUM"] > 0   else
        "LOW"
    )

    # Identify attack phases present
    phases = list({e["phase"] for e in timeline if e.get("phase") != "Unknown"})

    # Identify if any attack succeeded (200 responses on attack payloads)
    critical_alerts = [a for a in alerts if a["severity"] == "CRITICAL"]

    immediate_actions = []
    if any("SSH Brute Force" in a["alert_type"] for a in alerts):
        immediate_actions.append("Block attacking IPs at firewall and enable SSH key-only auth")
    if any("Sensitive File" in a["alert_type"] for a in alerts):
        immediate_actions.append("URGENT: Rotate all credentials — sensitive files may have been accessed")
    if any("SQL Injection" in a["alert_type"] for a in alerts):
        immediate_actions.append("Audit database for unauthorized queries or data exfiltration")
    if any("Privilege Escalation" in a["alert_type"] for a in alerts):
        immediate_actions.append("CRITICAL: Conduct full forensic investigation — possible system compromise")
    if not immediate_actions:
        immediate_actions.append("Continue monitoring — review detection rules for tuning")

    return {
        "overall_severity":     overall_severity,
        "total_alerts":         len(alerts),
        "severity_breakdown":   dict(severity_counts),
        "attacker_count":       len(iocs["malicious_ips"]),
        "malicious_ips":        iocs["malicious_ips"],
        "attack_phases":        phases,
        "critical_alerts":      len(critical_alerts),
        "immediate_actions":    immediate_actions,
        "incident_confirmed":   overall_severity in ["CRITICAL", "HIGH"],
    }
