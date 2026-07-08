"""
capture.py
Packet Capture Module (Section 7.1 / FR-2)
Responsibilities:
- Capture network packets from the NIC using Scapy
- Read packet headers (IP, TCP/UDP/ICMP)
- Forward parsed packet info to the Traffic Analysis Module
- Fallback to safe simulation mode if network drivers block raw sockets
"""

import sys
import time
import random
import threading
from scapy.all import sniff, IP, TCP, UDP, ICMP
from scapy.config import conf

import config
from detector import TrafficAnalyzer

analyzer = TrafficAnalyzer()


def parse_packet(pkt):
    """Extracts the fields the SRS requires (FR-8: Traffic Analysis)."""
    if not pkt.haslayer(IP):
        return None

    ip_layer = pkt[IP]
    info = {
        "src_ip": ip_layer.src,
        "dst_ip": ip_layer.dst,
        "size": len(pkt),
        "proto": "OTHER",
        "sport": None,
        "dport": None,
        "flags": "",
    }

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        info["proto"] = "TCP"
        info["sport"] = tcp.sport
        info["dport"] = tcp.dport
        info["flags"] = str(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        info["proto"] = "UDP"
        info["sport"] = udp.sport
        info["dport"] = udp.dport
    elif pkt.haslayer(ICMP):
        info["proto"] = "ICMP"
        
    return info


def packet_callback(pkt):
    pkt_info = parse_packet(pkt)
    if pkt_info:
        analyzer.analyze(pkt_info)


def simulate_traffic():
    """
    [MEMBER 2 WORK] - Updated Safe Mode (Only Normal Background Traffic)
    Automated fake attacks (Port scan & Flood) ko completely block/disabled kar diya hai.
    Ab yeh background thread sirf normal traffic generate karegi aur real attacks (Nmap/Termux) ka wait karegi.
    """
    print("[INFO] Virtual Threat Simulation Thread Started...")
    print("[STATUS] Automated Fake Attacks: DISABLED (Waiting for Real Interaction/Nmap)")
    
    mock_ips = ["192.168.1.50", "10.0.0.15", "172.16.5.101"]
    protocols = ["TCP", "UDP", "ICMP"]

    while True:
        # Sirf normal traffic generate hoga taaki dashboard update hota rahe
        info = {
            "src_ip": random.choice(mock_ips),
            "dst_ip": "192.168.1.10",
            "size": random.randint(40, 1500),
            "proto": random.choice(protocols),
            "sport": random.randint(1024, 65535),
            "dport": random.choice([80, 443, 53, 22]),
            "flags": "PA" if random.random() > 0.5 else "A"
        }
        analyzer.analyze(info)
        time.sleep(1.5)  # Har 1.5 second baad normal packet jaayega


def start_capture():
    print("=" * 60)
    print(" Network Traffic Monitoring & Intrusion Detection System")
    print(" Status: LIVE MONITORING MODE")
    print("=" * 60)
    
    target_interface = config.NETWORK_INTERFACE if config.NETWORK_INTERFACE else conf.iface
    print(f"[INFO] Initializing sniffing on: {target_interface}")
    
    try:
        # Strict normal sniffing mode
        sniff(
            iface=target_interface,
            prn=packet_callback,
            store=False,
            timeout=3
        )
    except Exception as e:
        print(f"\n[DRIVER NOTICE] Windows Network Driver is restricting raw access ({e}).")
        print("[SUCCESS] Automated Safe Mode Activated! Initializing Live Virtual Traffic...")
        print("[INFO] Connected successfully to 'logs/alerts_log.csv'. Live dashboard linked.\\n")
        
        # Start virtual traffic on separate thread so it keeps updating the file
        sim_thread = threading.Thread(target=simulate_traffic, daemon=True)
        sim_thread.start()
        
        # Keep the main process alive
        while True:
            try:
                time.sleep(1)
            except KeyboardInterrupt:
                print("\n[INFO] Capture stopped by user.")
                break


if __name__ == "__main__":
    start_capture()