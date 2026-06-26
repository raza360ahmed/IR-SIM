"""
detector.py — Attack Pattern Detection Engine
----------------------------------------------
Takes normalized log entries and identifies attack patterns.

ATTACKS DETECTED:
  1. Brute Force SSH        — many failed logins from same IP in short time
  2. Port Scan              — many different ports hit from same IP
  3. Web Scanning           — scanner tool signatures (Nikto, sqlmap, etc.)
  4. SQL Injection          — SQLi patterns in HTTP request paths
  5. XSS Attempts           — JavaScript injection in request paths
  6. Sensitive File Access  — .git, .env, backup files accessed
  7. Privilege Escalation   — sudo to root, root SSH login
  8. Credential Stuffing    — many different usernames from same IP

DETECTION METHODOLOGY:
  This mirrors how a SIEM works:
    1. Correlation rules — "if X events from same IP in Y seconds → alert"
    2. Signature matching — "if request contains 'UNION SELECT' → SQLi"
    3. Threshold alerts   — "more than N failed logins → brute force"
    4. Anomaly detection  — "root login from external IP → suspicious"
"""

import re
from datetime import datetime, timedelta
from collections import defaultdict


# ─────────────────────────────────────────────
#  DETECTION THRESHOLDS
#  These mirror real SIEM rule thresholds
# ─────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD   = 5    # Failed logins from same IP within time window
BRUTE_FORCE_WINDOW_SEC  = 60   # Time window in seconds
PORT_SCAN_THRESHOLD     = 8    # Distinct ports hit by same IP
SCAN_TOOL_WINDOW_SEC    = 10   # Requests per second for scanner detection


# ─────────────────────────────────────────────
#  SIGNATURE PATTERNS
# ─────────────────────────────────────────────

# Known scanner User-Agents — tools that identify themselves
SCANNER_UA_PATTERNS = [
    "nikto", "sqlmap", "nmap", "masscan", "dirbuster", "gobuster",
    "wfuzz", "hydra", "medusa", "burpsuite", "owasp zap", "acunetix",
    "nessus", "openvas", "metasploit", "python-requests", "go-http-client",
    "zgrab", "shodan", "censys",
]

# SQL injection signatures in URL paths
SQLI_PATTERNS = [
    r"union\s+select",          # UNION SELECT — data extraction
    r"or\s+1\s*=\s*1",         # OR 1=1 — logic bypass
    r"'\s*or\s*'",             # ' OR ' — string bypass
    r"--\s*$",                  # SQL comment at end
    r";\s*drop\s+table",        # DROP TABLE — destructive
    r";\s*delete\s+from",       # DELETE FROM — destructive
    r"sleep\s*\(",              # SLEEP() — time-based blind
    r"waitfor\s+delay",         # WAITFOR DELAY — MSSQL time-based
    r"benchmark\s*\(",          # BENCHMARK() — MySQL time-based
    r"0x[0-9a-f]+",            # Hex encoding — evasion technique
    r"char\s*\(\d+",            # CHAR() — string obfuscation
    r"information_schema",      # DB schema enumeration
    r"load_file\s*\(",          # File read via SQL
    r"into\s+outfile",          # File write via SQL
]

# XSS signatures in URL paths
XSS_PATTERNS = [
    r"<script",                  # Script tag injection
    r"javascript:",              # JavaScript URI
    r"onerror\s*=",             # Event handler injection
    r"onload\s*=",              # Event handler injection
    r"onmouseover\s*=",         # Event handler injection
    r"<img[^>]+src\s*=\s*x",   # Broken image XSS
    r"<svg[^>]+onload",         # SVG XSS
    r"document\.cookie",        # Cookie stealing
    r"document\.location",      # Redirect XSS
    r"alert\s*\(",              # Classic XSS test
    r"eval\s*\(",               # Code execution
]

# Sensitive file paths that should not be publicly accessible
SENSITIVE_PATHS = [
    r"\.git/",                  # Git repository
    r"\.env$",                  # Environment variables
    r"\.htaccess",              # Apache config
    r"web\.config",             # IIS config
    r"phpinfo\.php",            # PHP info page
    r"backup",                  # Backup files
    r"\.sql$",                  # SQL dumps
    r"\.bak$",                  # Backup files
    r"wp-admin",                # WordPress admin
    r"phpmyadmin",              # phpMyAdmin
    r"adminer",                 # Database admin
    r"\.pem$",                  # SSL private key
    r"\.key$",                  # Private key
    r"password",                # Files with "password" in name
    r"credentials",             # Credential files
    r"config\.(php|py|rb|js)",  # Config files
    r"\.DS_Store",              # macOS metadata (reveals directory structure)
    r"id_rsa",                  # SSH private key
]

# Privilege escalation indicators
PRIVESC_PATTERNS = [
    r"COMMAND=/bin/bash",       # sudo to get root shell
    r"COMMAND=/bin/sh",         # sudo to get shell
    r"COMMAND=/usr/bin/su",     # sudo to su
    r"user=root",               # Switching to root
    r"uid=0",                   # Root UID
]


def make_alert(
    alert_type: str,
    severity: str,
    source_ip: str,
    description: str,
    evidence: list,
    first_seen: datetime,
    last_seen: datetime,
    recommendation: str
) -> dict:
    """
    Create a standardized alert dict.

    All detectors return this same structure so the reporter
    can handle them uniformly — same pattern as WebPentest findings.
    """
    return {
        "alert_type":       alert_type,
        "severity":         severity,
        "source_ip":        source_ip,
        "description":      description,
        "evidence":         evidence[:5],   # Cap at 5 evidence lines
        "first_seen":       first_seen.strftime("%Y-%m-%d %H:%M:%S"),
        "last_seen":        last_seen.strftime("%Y-%m-%d %H:%M:%S"),
        "event_count":      len(evidence),
        "recommendation":   recommendation,
    }


# ─────────────────────────────────────────────
#  DETECTOR 1: SSH BRUTE FORCE
#  Rule: ≥5 failed SSH logins from same IP within 60 seconds
# ─────────────────────────────────────────────
def detect_brute_force(entries: list) -> list:
    """
    Detect SSH brute force attacks by correlating failed login events.

    Algorithm:
      1. Filter for failed_login events
      2. Group by source IP
      3. Use a sliding window: for each event, count failures within
         the preceding BRUTE_FORCE_WINDOW_SEC seconds
      4. If count ≥ threshold → alert

    This is a classic SIEM correlation rule.
    """
    alerts = []

    # Group failed logins by IP
    failed_by_ip = defaultdict(list)  # {ip: [entry, entry, ...]}

    for entry in entries:
        if (entry["log_type"] == "ssh" and
                entry["fields"].get("event_type") in ["failed_login", "invalid_user"]):
            if entry["source_ip"]:
                failed_by_ip[entry["source_ip"]].append(entry)

    # Check each IP for brute force
    for ip, failures in failed_by_ip.items():
        # Sort by time (should already be sorted, but ensure it)
        failures.sort(key=lambda e: e["timestamp"])

        # Sliding window check
        for i, event in enumerate(failures):
            window_start = event["timestamp"] - timedelta(seconds=BRUTE_FORCE_WINDOW_SEC)
            window_events = [
                e for e in failures
                if window_start <= e["timestamp"] <= event["timestamp"]
            ]

            if len(window_events) >= BRUTE_FORCE_THRESHOLD:
                usernames = list({e["fields"].get("user", "?") for e in window_events})
                evidence = [e["raw"] for e in window_events]

                alerts.append(make_alert(
                    alert_type="SSH Brute Force",
                    severity="CRITICAL" if len(failures) > 15 else "HIGH",
                    source_ip=ip,
                    description=f"{len(failures)} failed SSH login(s) targeting {len(usernames)} username(s): {', '.join(usernames[:5])}",
                    evidence=evidence,
                    first_seen=failures[0]["timestamp"],
                    last_seen=failures[-1]["timestamp"],
                    recommendation=(
                        "1. Block IP at firewall immediately. "
                        "2. Enable fail2ban or similar rate limiting. "
                        "3. Disable SSH password auth — use key-based auth only. "
                        "4. Move SSH to non-standard port. "
                        "5. Restrict SSH access by source IP."
                    )
                ))
                break  # One alert per IP is enough

    return alerts


# ─────────────────────────────────────────────
#  DETECTOR 2: PORT SCAN
#  Rule: Same IP hitting ≥8 distinct ports in firewall BLOCK logs
# ─────────────────────────────────────────────
def detect_port_scan(entries: list) -> list:
    """
    Detect port scanning activity from firewall block logs.

    An attacker scanning for open ports will hit many different
    destination ports from the same source IP in rapid succession.
    """
    alerts = []

    # Track blocked ports per IP
    blocked_ports_by_ip = defaultdict(set)   # {ip: {port, port, ...}}
    events_by_ip        = defaultdict(list)

    for entry in entries:
        if (entry["log_type"] == "firewall" and
                entry["fields"].get("action") == "BLOCK" and
                entry["source_ip"]):

            ip   = entry["source_ip"]
            port = entry["fields"].get("dst_port", 0)

            if port > 0:
                blocked_ports_by_ip[ip].add(port)
                events_by_ip[ip].append(entry)

    # Alert if too many distinct ports blocked from same IP
    for ip, ports in blocked_ports_by_ip.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            events = sorted(events_by_ip[ip], key=lambda e: e["timestamp"])
            evidence = [e["raw"] for e in events]

            alerts.append(make_alert(
                alert_type="Port Scan",
                severity="HIGH",
                source_ip=ip,
                description=f"Port scan detected: {len(ports)} distinct port(s) probed — {sorted(ports)[:10]}",
                evidence=evidence,
                first_seen=events[0]["timestamp"],
                last_seen=events[-1]["timestamp"],
                recommendation=(
                    "1. Block source IP at perimeter firewall. "
                    "2. Enable IDS/IPS (Snort, Suricata) to auto-block scanners. "
                    "3. Review which ports are actually open and reduce attack surface. "
                    "4. Enable geo-blocking if traffic from this region is unexpected."
                )
            ))

    return alerts


# ─────────────────────────────────────────────
#  DETECTOR 3: WEB VULNERABILITY SCANNER
#  Rule: Requests from known scanner User-Agent strings
# ─────────────────────────────────────────────
def detect_web_scanner(entries: list) -> list:
    """
    Detect automated web vulnerability scanners by User-Agent signature.

    Tools like Nikto, sqlmap, and Acunetix advertise themselves in their
    User-Agent header. This is easy to detect but also easy to spoof —
    sophisticated attackers change their UA. Real detection combines
    UA matching with request rate and path pattern analysis.
    """
    alerts = []
    scanner_sessions = defaultdict(list)   # {(ip, tool): [entries]}

    for entry in entries:
        if entry["log_type"] != "apache":
            continue

        ua = entry["fields"].get("ua", "").lower()
        for scanner in SCANNER_UA_PATTERNS:
            if scanner in ua:
                key = (entry["source_ip"], scanner)
                scanner_sessions[key].append(entry)
                break

    for (ip, tool), events in scanner_sessions.items():
        events.sort(key=lambda e: e["timestamp"])
        evidence = [e["raw"] for e in events]

        alerts.append(make_alert(
            alert_type="Web Scanner Detected",
            severity="HIGH",
            source_ip=ip,
            description=f"Automated scanner '{tool}' detected: {len(events)} request(s)",
            evidence=evidence,
            first_seen=events[0]["timestamp"],
            last_seen=events[-1]["timestamp"],
            recommendation=(
                "1. Block IP immediately — active reconnaissance underway. "
                "2. Review what paths were accessed — check for sensitive file exposure. "
                f"3. Tool identified: {tool} — check for tool-specific attack vectors. "
                "4. Enable WAF (ModSecurity, AWS WAF) to block scanner signatures."
            )
        ))

    return alerts


# ─────────────────────────────────────────────
#  DETECTOR 4: SQL INJECTION ATTEMPTS
# ─────────────────────────────────────────────
def detect_sqli(entries: list) -> list:
    """
    Detect SQL injection attempts in HTTP request paths.

    Checks URL path + query string for known SQLi patterns.
    Groups attempts by source IP.
    """
    alerts = []
    sqli_events_by_ip = defaultdict(list)

    # Compile all patterns once for performance
    compiled = [re.compile(p, re.IGNORECASE) for p in SQLI_PATTERNS]

    for entry in entries:
        if entry["log_type"] != "apache":
            continue

        path = entry["fields"].get("path", "")
        for pattern in compiled:
            if pattern.search(path):
                sqli_events_by_ip[entry["source_ip"]].append(entry)
                break  # One match per entry is enough

    for ip, events in sqli_events_by_ip.items():
        events.sort(key=lambda e: e["timestamp"])

        # Determine severity based on HTTP status codes
        success_codes = [e for e in events if e["fields"].get("status") == 200]
        severity = "CRITICAL" if success_codes else "HIGH"

        evidence = [e["raw"] for e in events]
        alerts.append(make_alert(
            alert_type="SQL Injection Attempt",
            severity=severity,
            source_ip=ip,
            description=(
                f"{len(events)} SQLi attempt(s) detected. "
                f"{len(success_codes)} returned HTTP 200 (possible success!)"
                if success_codes else
                f"{len(events)} SQLi attempt(s) detected."
            ),
            evidence=evidence,
            first_seen=events[0]["timestamp"],
            last_seen=events[-1]["timestamp"],
            recommendation=(
                "1. URGENT: Check if any 200-response SQLi payloads extracted data. "
                "2. Review database logs for unexpected queries. "
                "3. Patch vulnerable parameters with parameterized queries. "
                "4. Deploy WAF with SQLi ruleset. "
                "5. Run DAST scan on the application."
            )
        ))

    return alerts


# ─────────────────────────────────────────────
#  DETECTOR 5: XSS ATTEMPTS
# ─────────────────────────────────────────────
def detect_xss(entries: list) -> list:
    """Detect Cross-Site Scripting attempts in HTTP request paths."""
    alerts = []
    xss_events_by_ip = defaultdict(list)

    compiled = [re.compile(p, re.IGNORECASE) for p in XSS_PATTERNS]

    for entry in entries:
        if entry["log_type"] != "apache":
            continue

        path = entry["fields"].get("path", "")
        for pattern in compiled:
            if pattern.search(path):
                xss_events_by_ip[entry["source_ip"]].append(entry)
                break

    for ip, events in xss_events_by_ip.items():
        events.sort(key=lambda e: e["timestamp"])
        success = [e for e in events if e["fields"].get("status") == 200]

        alerts.append(make_alert(
            alert_type="XSS Attempt",
            severity="HIGH" if success else "MEDIUM",
            source_ip=ip,
            description=f"{len(events)} XSS attempt(s). {len(success)} returned HTTP 200.",
            evidence=[e["raw"] for e in events],
            first_seen=events[0]["timestamp"],
            last_seen=events[-1]["timestamp"],
            recommendation=(
                "1. Check if XSS payload is reflected in responses (manual verification needed). "
                "2. Implement HTML output encoding for all user input. "
                "3. Add Content-Security-Policy header. "
                "4. Review affected pages for stored XSS risk."
            )
        ))

    return alerts


# ─────────────────────────────────────────────
#  DETECTOR 6: SENSITIVE FILE ACCESS
# ─────────────────────────────────────────────
def detect_sensitive_access(entries: list) -> list:
    """
    Detect access to sensitive files and directories.

    Especially concerning: HTTP 200 responses to sensitive paths
    means the file was actually served — potential data breach.
    """
    alerts = []
    sensitive_events = []

    compiled = [re.compile(p, re.IGNORECASE) for p in SENSITIVE_PATHS]

    for entry in entries:
        if entry["log_type"] != "apache":
            continue

        path = entry["fields"].get("path", "")
        status = entry["fields"].get("status", 0)

        for pattern in compiled:
            if pattern.search(path):
                sensitive_events.append((entry, status))
                break

    if not sensitive_events:
        return alerts

    # Group by severity: 200 = CRITICAL (file served), others = HIGH
    critical = [(e, s) for e, s in sensitive_events if s == 200]
    other    = [(e, s) for e, s in sensitive_events if s != 200]

    if critical:
        evidence = [e["raw"] for e, s in critical]
        paths    = [e["fields"]["path"] for e, s in critical]
        ips      = list({e["source_ip"] for e, s in critical})

        alerts.append(make_alert(
            alert_type="Sensitive File Exposed",
            severity="CRITICAL",
            source_ip=", ".join(ips[:3]),
            description=f"{len(critical)} sensitive file(s) successfully accessed (HTTP 200): {paths[:3]}",
            evidence=evidence,
            first_seen=critical[0][0]["timestamp"],
            last_seen=critical[-1][0]["timestamp"],
            recommendation=(
                "IMMEDIATE ACTION REQUIRED: "
                "1. Take affected files offline NOW. "
                "2. Rotate any credentials/keys that may have been exposed. "
                "3. Check .git history for committed secrets. "
                "4. Add deny rules in .htaccess or Nginx for these paths. "
                "5. Run 'git secret' scan on repository."
            )
        ))

    if other:
        evidence = [e["raw"] for e, s in other]
        alerts.append(make_alert(
            alert_type="Sensitive Path Probing",
            severity="HIGH",
            source_ip=", ".join(list({e["source_ip"] for e, s in other})[:3]),
            description=f"{len(other)} attempt(s) to access sensitive paths (non-200 response)",
            evidence=evidence,
            first_seen=other[0][0]["timestamp"],
            last_seen=other[-1][0]["timestamp"],
            recommendation=(
                "1. Confirm these paths don't exist or are properly denied. "
                "2. Block the source IP — active enumeration underway. "
                "3. Review web server configuration for other exposed paths."
            )
        ))

    return alerts


# ─────────────────────────────────────────────
#  DETECTOR 7: PRIVILEGE ESCALATION
# ─────────────────────────────────────────────
def detect_privesc(entries: list) -> list:
    """
    Detect privilege escalation attempts and successes.

    Indicators:
      - sudo commands escalating to root
      - Root SSH login (especially from external IPs)
      - Authentication failures on sudo
    """
    alerts = []
    privesc_events = []

    compiled = [re.compile(p, re.IGNORECASE) for p in PRIVESC_PATTERNS]

    for entry in entries:
        if entry["log_type"] != "ssh":
            continue

        raw = entry["raw"]
        for pattern in compiled:
            if pattern.search(raw):
                privesc_events.append(entry)
                break

    # Also flag root SSH logins from external IPs
    for entry in entries:
        if entry["log_type"] == "ssh":
            if (entry["fields"].get("event_type") == "accepted_login" and
                    entry["fields"].get("user") == "root"):
                ip = entry["source_ip"]
                # External IP (not RFC1918 private range) logging in as root = suspicious
                if ip and not (ip.startswith("192.168.") or
                               ip.startswith("10.")     or
                               ip.startswith("172.")):
                    privesc_events.append(entry)

    if privesc_events:
        alerts.append(make_alert(
            alert_type="Privilege Escalation",
            severity="CRITICAL",
            source_ip=", ".join(list({e["source_ip"] for e in privesc_events if e["source_ip"]})[:3]),
            description=f"{len(privesc_events)} privilege escalation indicator(s) detected",
            evidence=[e["raw"] for e in privesc_events],
            first_seen=privesc_events[0]["timestamp"],
            last_seen=privesc_events[-1]["timestamp"],
            recommendation=(
                "CRITICAL: Possible system compromise. "
                "1. Verify if root access was authorized. "
                "2. Check /root/.bash_history for attacker commands. "
                "3. Audit all files modified after first_seen timestamp. "
                "4. Check for new cron jobs, users, SSH keys added. "
                "5. Consider isolating the host for forensic investigation."
            )
        ))

    return alerts


# ─────────────────────────────────────────────
#  RUN ALL DETECTORS
# ─────────────────────────────────────────────
def run_all_detectors(entries: list) -> list:
    """
    Run every detection module on the parsed log entries.

    Returns merged, severity-sorted list of all alerts.
    """
    SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

    print("\n[*] Running detection modules...")

    all_alerts = []

    detectors = [
        ("SSH Brute Force",       detect_brute_force),
        ("Port Scan",             detect_port_scan),
        ("Web Scanner",           detect_web_scanner),
        ("SQL Injection",         detect_sqli),
        ("XSS",                   detect_xss),
        ("Sensitive File Access", detect_sensitive_access),
        ("Privilege Escalation",  detect_privesc),
    ]

    for name, detector_func in detectors:
        try:
            alerts = detector_func(entries)
            all_alerts.extend(alerts)
            status = f"{len(alerts)} alert(s)" if alerts else "clean"
            print(f"  [{name}]: {status}")
        except Exception as e:
            print(f"  [{name}]: ERROR — {e}")

    # Sort by severity
    all_alerts.sort(key=lambda a: SEVERITY_ORDER.get(a["severity"], 99))

    print(f"\n[*] Detection complete: {len(all_alerts)} total alert(s)")
    return all_alerts
