"""
report_generator.py
Implements FR-9: Report Generation
- Number of attacks detected
- Traffic statistics (by attack type)
- Alert history
Reads the CSV log produced by logger.py and writes a summary report.
Run this AFTER a monitoring session to generate the report for your demo.
"""

import csv
import os
from collections import Counter
from datetime import datetime

import config


def generate_report():
    if not os.path.exists(config.LOG_CSV_PATH):
        print("No log file found yet. Run capture.py first to collect data.")
        return

    rows = []
    with open(config.LOG_CSV_PATH, "r", newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    os.makedirs(os.path.dirname(config.REPORT_PATH), exist_ok=True)

    attack_counts = Counter(r["Attack Type"] for r in rows)
    ip_counts = Counter(r["Source IP"] for r in rows)
    total = len(rows)

    lines = []
    lines.append("=" * 60)
    lines.append("  NTM-IDS MONITORING REPORT")
    lines.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %I:%M:%S %p')}")
    lines.append("=" * 60)
    lines.append("")
    lines.append(f"Total Alerts Detected: {total}")
    lines.append("")
    lines.append("Alerts by Attack Type:")
    for attack, count in attack_counts.most_common():
        lines.append(f"  - {attack}: {count}")
    lines.append("")
    lines.append("Top Source IPs Triggering Alerts:")
    for ip, count in ip_counts.most_common(10):
        lines.append(f"  - {ip}: {count} alert(s)")
    lines.append("")
    lines.append("Alert History:")
    for r in rows:
        lines.append(f"  {r['Timestamp']} | {r['Attack Type']} | "
                      f"Src: {r['Source IP']} -> Dst: {r['Destination IP']}")
    lines.append("")
    lines.append("=" * 60)

    report_text = "\n".join(lines)
    with open(config.REPORT_PATH, "w") as f:
        f.write(report_text)

    print(report_text)
    print(f"\nReport saved to: {config.REPORT_PATH}")


if __name__ == "__main__":
    generate_report()
