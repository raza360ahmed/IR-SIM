"""
main.py — IR-Sim Entry Point
------------------------------
Incident Response Simulation Tool

Pipeline:
  1. Parse log files (Apache, SSH, Firewall) → normalized entries
  2. Run attack detectors → alerts
  3. Extract IOCs → malicious IPs, tools, paths
  4. Build timeline → chronological attack reconstruction
  5. Generate reports → HTML + JSON

Usage:
  # Analyze all sample logs
  python main.py --logs logs/samples/

  # Analyze specific files
  python main.py --logs logs/samples/apache_access.log logs/samples/auth.log

  # Analyze specific file types only
  python main.py --logs logs/samples/ --type apache

  # Custom output directory
  python main.py --logs logs/samples/ --output my_reports/
"""

import argparse
import sys
import os
import glob
from datetime import datetime

from src.parser   import parse_log_file, parse_multiple_logs
from src.detector import run_all_detectors
from src.ioc      import extract_iocs, build_timeline, generate_executive_summary
from src.reporter import save_all


def print_banner():
    print(r"""
  ___ ____      ____  _
 |_ _|  _ \    / ___|(_)_ __ ___
  | || |_) |___\___ \| | '_ ` _ \
  | ||  _ <_____|__) | | | | | | |
 |___|_| \_\   |____/|_|_| |_| |_|

  Incident Response Simulation Tool
  A-Tier Portfolio Project | DFIR & SOC Analysis
""")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="IR-Sim",
        description="Analyze log files to detect attacks and generate IR reports",
        epilog="Example: python main.py --logs logs/samples/"
    )

    parser.add_argument(
        "--logs", "-l",
        nargs="+",
        required=True,
        help="Log files or directories to analyze. Accepts multiple paths."
    )

    parser.add_argument(
        "--type", "-t",
        choices=["apache", "ssh", "firewall", "auto"],
        default="auto",
        help="Force log format (default: auto-detect)"
    )

    parser.add_argument(
        "--output", "-o",
        default="reports",
        help="Report output directory (default: reports/)"
    )

    return parser


def collect_log_files(paths: list) -> list:
    """
    Expand directories and glob patterns into a list of log files.

    Accepts:
      - Direct file paths: "logs/apache.log"
      - Directories: "logs/samples/" → finds all .log files inside
      - Glob patterns: "logs/*.log"
    """
    collected = []

    for path in paths:
        if os.path.isdir(path):
            # Find all .log files in directory
            pattern = os.path.join(path, "*.log")
            files = sorted(glob.glob(pattern))
            if files:
                collected.extend(files)
                print(f"[*] Found {len(files)} log file(s) in {path}/")
            else:
                print(f"[WARNING] No .log files found in {path}/")
        elif os.path.isfile(path):
            collected.append(path)
        else:
            # Try as glob pattern
            files = sorted(glob.glob(path))
            if files:
                collected.extend(files)
            else:
                print(f"[WARNING] Path not found: {path}")

    # Deduplicate while preserving order
    seen = set()
    unique = []
    for f in collected:
        if f not in seen:
            seen.add(f)
            unique.append(f)

    return unique


def main():
    print_banner()

    parser = build_parser()
    args = parser.parse_args()

    print("=" * 60)
    print(f"[*] Output directory : {args.output}")
    print("=" * 60)

    # Step 1: Collect log files
    print("\n[STEP 1] Collecting Log Files")
    print("-" * 40)
    log_files = collect_log_files(args.logs)

    if not log_files:
        print("[ERROR] No log files found. Check your --logs path.")
        sys.exit(1)

    print(f"[*] Files to analyze: {len(log_files)}")
    for f in log_files:
        print(f"    → {f}")

    # Step 2: Parse logs
    print("\n[STEP 2] Parsing Log Files")
    print("-" * 40)

    if args.type == "auto":
        all_entries = parse_multiple_logs(log_files)
    else:
        all_entries = []
        for f in log_files:
            entries = parse_log_file(f, log_format=args.type)
            all_entries.extend(entries)
        all_entries.sort(key=lambda e: e["timestamp"])

    if not all_entries:
        print("[ERROR] No entries parsed. Check log file format.")
        sys.exit(1)

    # Step 3: Run detectors
    print("\n[STEP 3] Running Attack Detectors")
    print("-" * 40)
    alerts = run_all_detectors(all_entries)

    # Step 4: Extract IOCs
    print("\n[STEP 4] Extracting Indicators of Compromise")
    print("-" * 40)
    iocs = extract_iocs(all_entries, alerts)
    print(f"[*] Unique IPs: {iocs['total_unique_ips']} ({iocs['total_external_ips']} external)")
    print(f"[*] Malicious IPs: {len(iocs['malicious_ips'])}: {iocs['malicious_ips']}")
    print(f"[*] Targeted usernames: {len(iocs['targeted_usernames'])}")
    print(f"[*] Attacked paths: {len(iocs['attacked_paths'])}")

    # Step 5: Build timeline
    print("\n[STEP 5] Building Attack Timeline")
    print("-" * 40)
    timeline = build_timeline(all_entries, alerts)
    print(f"[*] Timeline events: {len(timeline)}")

    # Step 6: Executive summary
    summary = generate_executive_summary(alerts, iocs, timeline)
    print(f"\n[*] Overall severity: {summary['overall_severity']}")
    print(f"[*] Incident confirmed: {summary['incident_confirmed']}")

    # Step 7: Save reports
    print("\n[STEP 6] Generating Reports")
    print("-" * 40)

    report_data = {
        "meta": {
            "scan_time":          datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "log_files_analyzed": len(log_files),
            "total_entries":      len(all_entries),
            "log_files":          log_files,
        },
        "executive_summary": summary,
        "alerts":            alerts,
        "iocs":              iocs,
        "timeline":          timeline,
    }

    saved = save_all(report_data, reports_dir=args.output)

    print("\n" + "=" * 60)
    print("[✓] Analysis complete!")
    print(f"[✓] Alerts: {len(alerts)} | Severity: {summary['overall_severity']}")
    print("\n[✓] Reports saved:")
    for fmt, path in saved.items():
        print(f"    {fmt.upper():<5} → {path}")

    print("\n[*] Open the HTML report in your browser for the full IR dashboard.")

    if summary["immediate_actions"]:
        print("\n⚠️  IMMEDIATE ACTIONS REQUIRED:")
        for action in summary["immediate_actions"]:
            print(f"   • {action}")


if __name__ == "__main__":
    main()
