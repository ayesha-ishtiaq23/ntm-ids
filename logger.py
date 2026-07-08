"""
logger.py
Logging Module (Section 7.5 / FR-7)
Responsibilities:
- Save monitoring history
- Store attack details (timestamp, source IP, destination IP, attack type)
- Maintain event records in TXT and CSV format (Section 8: File Handling Requirements)
"""

import csv
import os
from datetime import datetime

import config


def _ensure_log_files():
    os.makedirs(os.path.dirname(config.LOG_TXT_PATH), exist_ok=True)
    if not os.path.exists(config.LOG_CSV_PATH):
        with open(config.LOG_CSV_PATH, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Timestamp", "Attack Type", "Source IP", "Destination IP", "Details"])


def log_alert(attack_type, src_ip, dst_ip="N/A", details=""):
    """
    Writes a single alert entry to both the TXT log and CSV log.
    Matches the example format in the SRS (Section 8):
    2026-05-11 10:45 PM | Port Scan Detected | IP: 192.168.1.5
    """
    _ensure_log_files()
    timestamp = datetime.now().strftime("%Y-%m-%d %I:%M:%S %p")

    # TXT log (human-readable, matches SRS example format)
    txt_line = f"{timestamp} | {attack_type} | IP: {src_ip}"
    if details:
        txt_line += f" | {details}"

    with open(config.LOG_TXT_PATH, "a") as f:
        f.write(txt_line + "\n")

    # CSV log (structured, easy to import into Excel for the report)
    with open(config.LOG_CSV_PATH, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([timestamp, attack_type, src_ip, dst_ip, details])
