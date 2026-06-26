"""
reporter.py — Incident Response Report Generator
-------------------------------------------------
Generates a professional IR report with:
  - Executive summary (severity, incident confirmed/denied)
  - IOC table (malicious IPs, tools, targeted paths)
  - Chronological attack timeline with MITRE ATT&CK phase labels
  - Alert details with evidence and remediation steps
  - JSON export for SIEM ingestion
"""

import json
import os
from datetime import datetime


SEVERITY_COLORS = {
    "CRITICAL": "#d32f2f",
    "HIGH":     "#f57c00",
    "MEDIUM":   "#fbc02d",
    "LOW":      "#388e3c",
    "INFO":     "#1976d2",
}

PHASE_COLORS = {
    "Reconnaissance":       "#7b1fa2",
    "Initial Access":       "#d32f2f",
    "Discovery":            "#f57c00",
    "Collection":           "#c62828",
    "Privilege Escalation": "#880e4f",
    "Unknown":              "#546e7a",
}


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def make_filename(ext, reports_dir="reports"):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(reports_dir, f"ir_report_{ts}.{ext}")


def save_json(report_data: dict, reports_dir="reports") -> str:
    ensure_dir(reports_dir)
    path = make_filename("json", reports_dir)

    # Convert datetime objects to strings for JSON serialization
    def serialize(obj):
        if isinstance(obj, datetime):
            return obj.strftime("%Y-%m-%d %H:%M:%S")
        raise TypeError(f"Object of type {type(obj)} is not JSON serializable")

    with open(path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=4, default=serialize)

    print(f"[+] JSON report: {path}")
    return path


def save_html(report_data: dict, reports_dir="reports") -> str:
    ensure_dir(reports_dir)
    path = make_filename("html", reports_dir)

    summary    = report_data.get("executive_summary", {})
    alerts     = report_data.get("alerts", [])
    iocs       = report_data.get("iocs", {})
    timeline   = report_data.get("timeline", [])
    meta       = report_data.get("meta", {})

    overall_sev   = summary.get("overall_severity", "UNKNOWN")
    sev_color     = SEVERITY_COLORS.get(overall_sev, "#546e7a")
    incident_conf = summary.get("incident_confirmed", False)

    # ─── EXECUTIVE SUMMARY SECTION ───
    severity_breakdown = summary.get("severity_breakdown", {})
    sev_cards = ""
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = severity_breakdown.get(sev, 0)
        color = SEVERITY_COLORS[sev]
        sev_cards += f"""
        <div class="sev-card">
          <div class="sev-count" style="color:{color}">{count}</div>
          <div class="sev-label">{sev}</div>
        </div>"""

    actions_html = "".join(
        f'<li class="action-item">{a}</li>'
        for a in summary.get("immediate_actions", [])
    )

    phases_html = " → ".join(
        f'<span class="phase-badge" style="background:{PHASE_COLORS.get(p, "#546e7a")}">{p}</span>'
        for p in summary.get("attack_phases", [])
    )

    # ─── IOC TABLE ───
    ip_rows = ""
    for ioc in iocs.get("ip_addresses", [])[:20]:
        threat = ioc["threat_level"]
        color  = SEVERITY_COLORS.get(threat, "#546e7a")
        flag   = "🚨" if ioc["flagged_malicious"] else ""
        ip_rows += f"""
        <tr>
          <td><code>{ioc['ip']}</code> {flag}</td>
          <td><span class="badge" style="background:{color}">{threat}</span></td>
          <td>{ioc['classification']}</td>
          <td>{ioc['request_count']}</td>
          <td>{', '.join(ioc['log_sources'])}</td>
        </tr>"""

    username_rows = ""
    for u in iocs.get("targeted_usernames", [])[:10]:
        username_rows += f"<tr><td><code>{u['username']}</code></td><td>{u['attempt_count']}</td></tr>"

    path_rows = ""
    for p in iocs.get("attacked_paths", [])[:15]:
        path_rows += f"<tr><td><code>{p['path']}</code></td><td>{p['hit_count']}</td></tr>"

    tool_rows = ""
    for t in iocs.get("attacker_tools", [])[:8]:
        tool_rows += f"<tr><td><code>{t['user_agent'][:80]}</code></td><td>{t['request_count']}</td></tr>"

    # ─── TIMELINE ───
    timeline_html = ""
    for event in timeline:
        phase  = event.get("phase", "Unknown")
        pcolor = PHASE_COLORS.get(phase, "#546e7a")
        sev    = event.get("severity", "INFO")
        scolor = SEVERITY_COLORS.get(sev, "#546e7a")
        is_alert = event.get("is_alert", False)
        border = f"border: 1px solid {scolor}33;" if is_alert else "border: 1px solid #30363d;"

        timeline_html += f"""
        <div class="timeline-event" style="{border}">
          <div class="tl-header">
            <span class="tl-time">{event['timestamp']}</span>
            <span class="phase-badge" style="background:{pcolor}">{phase}</span>
            <span class="mitre-id">{event.get('mitre_id','')}</span>
            <span class="badge" style="background:{scolor}">{sev}</span>
          </div>
          <div class="tl-body">
            <strong>{event['event_type']}</strong>
            {'<span class="alert-tag">🚨 ALERT</span>' if is_alert else ''}
            <br><span class="tl-ip">Source: {event['source_ip']}</span>
            <br><span class="tl-desc">{event['description']}</span>
          </div>
        </div>"""

    # ─── ALERT DETAILS ───
    alerts_html = ""
    for i, alert in enumerate(alerts, 1):
        sev   = alert["severity"]
        color = SEVERITY_COLORS.get(sev, "#546e7a")
        evidence_html = "".join(
            f'<div class="evidence-line"><code>{e[:120]}</code></div>'
            for e in alert.get("evidence", [])
        )

        alerts_html += f"""
        <div class="alert-card" style="border-left: 4px solid {color}">
          <div class="alert-header">
            <span class="badge" style="background:{color}">{sev}</span>
            <span class="alert-title">{alert['alert_type']}</span>
            <span class="alert-num">#{i}</span>
          </div>
          <table class="detail-table">
            <tr><td class="lbl">Source IP</td><td><code>{alert['source_ip']}</code></td></tr>
            <tr><td class="lbl">Description</td><td>{alert['description']}</td></tr>
            <tr><td class="lbl">First Seen</td><td>{alert['first_seen']}</td></tr>
            <tr><td class="lbl">Last Seen</td><td>{alert['last_seen']}</td></tr>
            <tr><td class="lbl">Event Count</td><td>{alert['event_count']}</td></tr>
            <tr><td class="lbl">Evidence</td>
              <td><div class="evidence-box">{evidence_html}</div></td>
            </tr>
            <tr><td class="lbl">Recommendation</td>
              <td class="rec">{alert['recommendation']}</td>
            </tr>
          </table>
        </div>"""

    # ─── FULL HTML ───
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>IR Report — {meta.get('scan_time','')}</title>
<style>
* {{ box-sizing:border-box; margin:0; padding:0; }}
body {{ font-family:'Segoe UI',Arial,sans-serif; background:#0d1117; color:#c9d1d9; line-height:1.6; }}
.container {{ max-width:1200px; margin:0 auto; padding:30px 20px; }}

/* Header */
.rpt-header {{ background:linear-gradient(135deg,#161b22,#21262d); border:1px solid #30363d;
  border-radius:12px; padding:40px; margin-bottom:24px; text-align:center; }}
.rpt-header h1 {{ font-size:2em; color:#58a6ff; margin-bottom:6px; }}
.rpt-header .sub {{ color:#8b949e; font-size:.95em; }}
.rpt-meta {{ display:flex; justify-content:center; gap:40px; margin-top:20px; flex-wrap:wrap; }}
.meta-item .val {{ font-size:1.1em; font-weight:bold; }}
.meta-item .key {{ font-size:.8em; color:#8b949e; }}

/* Incident banner */
.incident-banner {{ padding:16px 24px; border-radius:8px; margin-bottom:24px;
  font-size:1.2em; font-weight:bold; text-align:center;
  background:{sev_color}22; border:2px solid {sev_color}; color:{sev_color}; }}

/* Severity cards */
.sev-grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:24px; }}
.sev-card {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:16px; text-align:center; }}
.sev-count {{ font-size:2.5em; font-weight:bold; }}
.sev-label {{ font-size:.8em; color:#8b949e; margin-top:4px; }}

/* Section */
.section {{ background:#161b22; border:1px solid #30363d; border-radius:10px;
  padding:24px; margin-bottom:24px; }}
.section h2 {{ color:#58a6ff; font-size:1.15em; margin-bottom:16px;
  padding-bottom:8px; border-bottom:1px solid #30363d; }}

/* Tables */
.data-table {{ width:100%; border-collapse:collapse; }}
.data-table th {{ text-align:left; padding:10px 12px; color:#8b949e; font-size:.85em;
  border-bottom:1px solid #30363d; }}
.data-table td {{ padding:10px 12px; border-bottom:1px solid #21262d; vertical-align:top; }}
.data-table tr:last-child td {{ border-bottom:none; }}

/* Timeline */
.timeline-event {{ background:#0d1117; border-radius:8px; padding:14px 16px; margin-bottom:12px; }}
.tl-header {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:8px; }}
.tl-time {{ font-family:monospace; font-size:.85em; color:#8b949e; }}
.tl-ip {{ font-size:.85em; color:#8b949e; }}
.tl-desc {{ color:#c9d1d9; font-size:.9em; }}
.mitre-id {{ font-size:.75em; color:#8b949e; font-family:monospace; }}
.alert-tag {{ background:#d32f2f33; color:#ef5350; font-size:.75em; padding:2px 8px;
  border-radius:4px; border:1px solid #d32f2f44; }}

/* Alerts */
.alert-card {{ background:#0d1117; border-radius:8px; padding:16px; margin-bottom:16px; }}
.alert-header {{ display:flex; align-items:center; gap:12px; margin-bottom:12px; }}
.alert-title {{ flex:1; font-weight:600; }}
.alert-num {{ color:#8b949e; font-size:.85em; }}
.detail-table {{ width:100%; border-collapse:collapse; }}
.detail-table td {{ padding:8px 12px; border-bottom:1px solid #21262d; vertical-align:top; }}
.detail-table tr:last-child td {{ border-bottom:none; }}
.lbl {{ color:#8b949e; font-size:.85em; width:140px; white-space:nowrap; }}
.rec {{ color:#3fb950; }}
.evidence-box {{ background:#161b22; border-radius:6px; padding:8px; max-height:160px; overflow-y:auto; }}
.evidence-line {{ margin-bottom:4px; }}

/* Badges */
.badge {{ padding:3px 10px; border-radius:4px; font-size:.75em; font-weight:bold;
  color:white; display:inline-block; }}
.phase-badge {{ padding:3px 8px; border-radius:4px; font-size:.75em; font-weight:500;
  color:white; display:inline-block; }}

/* Actions */
.action-list {{ padding-left:0; list-style:none; }}
.action-item {{ padding:8px 12px; margin-bottom:6px; background:#21262d; border-radius:6px;
  border-left:3px solid #f57c00; font-size:.9em; }}

code {{ background:#21262d; padding:2px 5px; border-radius:3px;
  font-family:'Courier New',monospace; font-size:.82em; word-break:break-all; }}

.footer {{ text-align:center; color:#8b949e; font-size:.85em; margin-top:30px; padding:20px; }}
</style>
</head>
<body>
<div class="container">

  <div class="rpt-header">
    <h1>🛡️ Incident Response Report</h1>
    <div class="sub">Automated Log Analysis & Threat Detection</div>
    <div class="rpt-meta">
      <div class="meta-item"><div class="val">{meta.get('scan_time','N/A')}</div><div class="key">Analysis Date</div></div>
      <div class="meta-item"><div class="val">{meta.get('total_entries', 0)}</div><div class="key">Log Entries Analyzed</div></div>
      <div class="meta-item"><div class="val">{len(alerts)}</div><div class="key">Alerts Generated</div></div>
      <div class="meta-item"><div class="val">{iocs.get('total_unique_ips', 0)}</div><div class="key">Unique IPs</div></div>
      <div class="meta-item"><div class="val">{meta.get('log_files_analyzed', 0)}</div><div class="key">Log Files</div></div>
    </div>
  </div>

  <div class="incident-banner">
    {'🚨 INCIDENT CONFIRMED' if incident_conf else '✅ No Critical Incident Detected'} —
    Overall Severity: {overall_sev}
  </div>

  <div class="sev-grid">{sev_cards}</div>

  <div class="section">
    <h2>📋 Executive Summary</h2>
    <p style="margin-bottom:16px">
      Analysis of {meta.get('total_entries',0)} log entries from {meta.get('log_files_analyzed',0)}
      source(s) identified <strong>{len(alerts)} alert(s)</strong> involving
      <strong>{summary.get('attacker_count',0)} malicious IP(s)</strong>.
      {'An active attack was detected.' if incident_conf else 'No confirmed incident — continue monitoring.'}
    </p>
    {'<div style="margin-bottom:16px"><strong>Attack Chain:</strong><br><br>' + phases_html + '</div>' if phases_html else ''}
    <strong>Immediate Actions Required:</strong>
    <ul class="action-list" style="margin-top:10px">{actions_html}</ul>
  </div>

  <div class="section">
    <h2>🌐 IP Indicators of Compromise</h2>
    <table class="data-table">
      <thead><tr>
        <th>IP Address</th><th>Threat Level</th><th>Classification</th>
        <th>Requests</th><th>Log Sources</th>
      </tr></thead>
      <tbody>{ip_rows}</tbody>
    </table>
  </div>

  <div class="section" style="display:grid;grid-template-columns:1fr 1fr;gap:24px">
    <div>
      <h2>👤 Targeted Usernames</h2>
      <table class="data-table">
        <thead><tr><th>Username</th><th>Attempts</th></tr></thead>
        <tbody>{username_rows or '<tr><td colspan="2" style="color:#8b949e">None detected</td></tr>'}</tbody>
      </table>
    </div>
    <div>
      <h2>🔧 Attacker Tools</h2>
      <table class="data-table">
        <thead><tr><th>User-Agent</th><th>Requests</th></tr></thead>
        <tbody>{tool_rows or '<tr><td colspan="2" style="color:#8b949e">None detected</td></tr>'}</tbody>
      </table>
    </div>
  </div>

  <div class="section" style="display:grid;grid-template-columns:1fr 1fr;gap:24px">
    <div>
      <h2>📁 Attacked Paths</h2>
      <table class="data-table">
        <thead><tr><th>Path</th><th>Hits</th></tr></thead>
        <tbody>{path_rows or '<tr><td colspan="2" style="color:#8b949e">None</td></tr>'}</tbody>
      </table>
    </div>
    <div>
      <h2>🔌 Targeted Ports</h2>
      <table class="data-table">
        <thead><tr><th>Port</th><th>Block Count</th></tr></thead>
        <tbody>{"".join(f'<tr><td>{p["port"]}</td><td>{p["hit_count"]}</td></tr>' for p in iocs.get("targeted_ports",[])[:12]) or '<tr><td colspan="2" style="color:#8b949e">None</td></tr>'}</tbody>
      </table>
    </div>
  </div>

  <div class="section">
    <h2>⏱️ Attack Timeline ({len(timeline)} events)</h2>
    {timeline_html or '<p style="color:#8b949e">No timeline events.</p>'}
  </div>

  <div class="section">
    <h2>🚨 Alert Details ({len(alerts)} alerts)</h2>
    {alerts_html or '<p style="color:#8b949e">No alerts generated.</p>'}
  </div>

  <div class="footer">
    Generated by IR-Sim | Incident Response Simulation Tool<br>
    Ahmed Raza — BS Digital Forensics &amp; Cyber Security, Hamdard University
  </div>
</div>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"[+] HTML report: {path}")
    return path


def save_all(report_data: dict, reports_dir="reports") -> dict:
    return {
        "json": save_json(report_data, reports_dir),
        "html": save_html(report_data, reports_dir),
    }
