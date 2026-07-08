# NTM-IDS — Network Traffic Monitoring & Intrusion Detection System

A lightweight, console-based IDS built in Python with Scapy, matching the
project's SRS document (FR-1 to FR-9).

## Project Structure
```
ntm_ids/
├── main.py              # Entry point (menu: start monitoring / generate report)
├── capture.py            # Packet Capture Module (FR-2)
├── detector.py            # Traffic Analysis + Intrusion Detection (FR-3, FR-4, FR-5, FR-8)
├── alert_manager.py       # Alert Management Module (FR-6)
├── logger.py               # Logging Module (FR-7)
├── report_generator.py     # Report Generation (FR-9)
├── config.py                # Thresholds and settings
├── requirements.txt
└── logs/                      # Created automatically (alerts_log.txt, alerts_log.csv)
└── reports/                    # Created automatically (monitoring_report.txt)
```

## Setup

```bash
pip install -r requirements.txt
```

Windows users also need **Npcap** installed (https://npcap.com) for Scapy to
capture packets. Wireshark installs this automatically if you already have it.

## Running

You need administrator/root privileges for raw packet capture.

**Windows** (run terminal as Administrator):
```bash
python main.py
```

**Linux/Mac:**
```bash
sudo python3 main.py
```

Choose option 1 to start live monitoring. Press `Ctrl+C` to stop. Choose
option 2 to generate the summary report from collected logs.

## Demo / Testing (matches SRS Section 10: Testing Requirements)

Run these from a **second machine or VM** on the same network (or from the
same machine in a separate terminal) while NTM-IDS is monitoring:

**1. Port Scan Detection (FR-4)**
```bash
nmap -sS <target_ip>
```
Expect: `Port Scan Detected` alert with the attacker's IP.

**2. Flood Attack Detection (FR-5)**
```bash
# Linux/Mac
sudo hping3 -S <target_ip> -p 80 --flood

# Or a simple ping flood (works cross-platform)
ping -f <target_ip>          # Linux (root)
ping -t <target_ip>          # Windows (run many in parallel, or use -l for size)
```
Expect: `Suspicious Traffic Flood Detected` alert.

**3. Repeated Connection Attempts**
```bash
hping3 -S <target_ip> -p 22 -c 50 -i u10000
```
Expect: `Repeated Connection Attempts / Possible SYN Flood` alert.

After testing, run option 2 from the menu (or `python report_generator.py`)
to generate `reports/monitoring_report.txt` — this is the file to screenshot
for your report's "Testing & Results" section.

## Tuning Detection Sensitivity

Edit `config.py` to adjust thresholds (e.g., lower `PORT_SCAN_PORT_THRESHOLD`
for a faster demo, raise it to reduce false positives on a busy network).

## Notes for the Report

- This matches FR-1 through FR-9 from the SRS. FR-1 (login) is marked
  optional in the SRS and is not implemented — mention this as a
  "future enhancement" or implement a simple `input()` username/password
  check in `main.py` if your instructor expects it.
- No database is used — all logs are stored in `logs/alerts_log.txt` (TXT)
  and `logs/alerts_log.csv` (CSV), matching Section 8: File Handling Requirements.
