"""
alert_manager.py
Alert Management Module (Section 7.4 / FR-6)
Responsibilities:
- Display warning messages on the console
- Notify the administrator
- Record alerts in logs (delegates to logger.py)
"""

from datetime import datetime
from logger import log_alert

# Simple ANSI colors for console visibility during the live demo.
# (Falls back gracefully — most terminals including Windows 10+ support ANSI.)
RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"


def raise_alert(attack_type, src_ip, dst_ip="N/A", details=""):
    """
    Central function called by the detection engine whenever
    suspicious activity is confirmed.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %I:%M:%S %p")

    print(f"{RED}{'='*60}")
    print(f"  [ALERT] {attack_type}")
    print(f"  Source IP : {src_ip}")
    print(f"  Dest IP   : {dst_ip}")
    print(f"  Time      : {timestamp}")
    if details:
        print(f"  Details   : {details}")
    print(f"{'='*60}{RESET}")

    log_alert(attack_type, src_ip, dst_ip, details)
