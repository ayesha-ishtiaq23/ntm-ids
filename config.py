"""
config.py
Central configuration for the NTM-IDS project.
Tune these thresholds to make detection more/less sensitive during your demo.
"""

# ---------- Port Scan Detection (FR-4) ----------
PORT_SCAN_PORT_THRESHOLD = 3    # distinct ports from same IP
PORT_SCAN_TIME_WINDOW = 5          # seconds

# ---------- Flood Attack Detection (FR-5) ----------
FLOOD_PACKET_THRESHOLD = 20       # packets from same IP
FLOOD_TIME_WINDOW = 5              # seconds

# ---------- Repeated Connection Attempts ----------
REPEATED_CONN_THRESHOLD = 15       # SYN packets to same IP:port
REPEATED_CONN_TIME_WINDOW = 5      # seconds

# ---------- File paths (FR-7, Section 8) ----------
LOG_TXT_PATH = "logs/alerts_log.txt"
LOG_CSV_PATH = "logs/alerts_log.csv"
REPORT_PATH = "reports/monitoring_report.txt"

# ---------- Network interface ----------
# Leave as None to let Scapy auto-select the default interface.
# On Windows, list interfaces with:
#   from scapy.arch.windows import get_windows_if_list
#   [print(i['name'], '-', i['description']) for i in get_windows_if_list()]
NETWORK_INTERFACE = None