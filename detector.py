"""
detector.py
Traffic Analysis Module (7.2 / FR-3, FR-8) +
Intrusion Detection Module (7.3 / FR-4, FR-5)

Responsibilities:
- Analyze network traffic patterns (protocols, source/dest IP, ports, size)
- Detect port scanning (FR-4)
- Detect flood attacks (FR-5)
- Detect repeated connection attempts
- Trigger alerts via alert_manager
"""

import time
from collections import defaultdict, deque

import config
from alert_manager import raise_alert


class TrafficAnalyzer:
    """
    Keeps short, rolling windows of recent activity per source IP so the
    detector can reason about *behavior over time*, not just single packets.
    This is the core "state" that makes signature-based detection possible.
    """

    def __init__(self):
        # src_ip -> deque of (timestamp, dest_port)
        self.port_activity = defaultdict(deque)
        # src_ip -> deque of timestamps (any packet)
        self.packet_activity = defaultdict(deque)
        # (src_ip, dst_ip, dst_port) -> deque of timestamps (SYN packets)
        self.syn_activity = defaultdict(deque)

        # Prevent repeated alert spam for the same ongoing attack
        self.last_alert_time = defaultdict(lambda: 0)
        self.alert_cooldown = 10  # seconds

    def _trim(self, dq, window):
        """Removes expired entries. Works whether dq holds plain timestamps
        or (timestamp, extra) tuples — checks the first element either way."""
        now = time.time()
        while dq:
            entry = dq[0]
            ts = entry[0] if isinstance(entry, tuple) else entry
            if now - ts > window:
                dq.popleft()
            else:
                break

    def _cooldown_ok(self, key):
        now = time.time()
        if now - self.last_alert_time[key] > self.alert_cooldown:
            self.last_alert_time[key] = now
            return True
        return False

    def analyze(self, pkt_info):
        """
        pkt_info: dict with keys src_ip, dst_ip, proto, sport, dport, size
        Called once per captured packet.
        """
        src_ip = pkt_info["src_ip"]
        dst_ip = pkt_info["dst_ip"]
        dport = pkt_info.get("dport")
        flags = pkt_info.get("flags", "")
        now = time.time()

        # ---- Display live traffic info (FR-3 / FR-8) ----
        print(f"[TRAFFIC] {src_ip} -> {dst_ip} | Proto: {pkt_info['proto']} "
              f"| Port: {dport} | Size: {pkt_info['size']}B | Flags: {flags}")

        # ---- Track for flood detection (FR-5) ----
        self.packet_activity[src_ip].append(now)
        self._trim(self.packet_activity[src_ip], config.FLOOD_TIME_WINDOW)
        if len(self.packet_activity[src_ip]) >= config.FLOOD_PACKET_THRESHOLD:
            if self._cooldown_ok(("flood", src_ip)):
                raise_alert(
                    "Suspicious Traffic Flood Detected",
                    src_ip, dst_ip,
                    f"{len(self.packet_activity[src_ip])} packets in "
                    f"{config.FLOOD_TIME_WINDOW}s"
                )

        # ---- Track for port scan detection (FR-4) ----
        if dport is not None:
            self.port_activity[src_ip].append((now, dport))
            self._trim(self.port_activity[src_ip], config.PORT_SCAN_TIME_WINDOW)
            distinct_ports = {p for _, p in self.port_activity[src_ip]}
            if len(distinct_ports) >= config.PORT_SCAN_PORT_THRESHOLD:
                if self._cooldown_ok(("portscan", src_ip)):
                    raise_alert(
                        "Port Scan Detected",
                        src_ip, dst_ip,
                        f"{len(distinct_ports)} distinct ports probed in "
                        f"{config.PORT_SCAN_TIME_WINDOW}s"
                    )

        # ---- Track repeated connection attempts (SYN without ACK) ----
        if "S" in flags and "A" not in flags:
            key = (src_ip, dst_ip, dport)
            self.syn_activity[key].append(now)
            self._trim(self.syn_activity[key], config.REPEATED_CONN_TIME_WINDOW)
            if len(self.syn_activity[key]) >= config.REPEATED_CONN_THRESHOLD:
                if self._cooldown_ok(("synflood", src_ip, dport)):
                    raise_alert(
                        "Repeated Connection Attempts / Possible SYN Flood",
                        src_ip, dst_ip,
                        f"{len(self.syn_activity[key])} SYN packets to port "
                        f"{dport} in {config.REPEATED_CONN_TIME_WINDOW}s"
                    )
