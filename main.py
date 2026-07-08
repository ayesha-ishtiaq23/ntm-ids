"""
main.py
Entry point for NTM-IDS (Network Traffic Monitoring & Intrusion Detection System)
Run as administrator/root for raw packet capture permission:
  Windows: run terminal as Administrator
  Linux/Mac: sudo python3 main.py
"""

import sys
from capture import start_capture
from report_generator import generate_report


def menu():
    print("\nNTM-IDS - Network Traffic Monitoring & Intrusion Detection System")
    print("1. Start Live Monitoring")
    print("2. Generate Monitoring Report")
    print("3. Exit")
    return input("Select an option: ").strip()


if __name__ == "__main__":
    while True:
        choice = menu()
        if choice == "1":
            try:
                start_capture()
            except KeyboardInterrupt:
                print("\n[INFO] Capture stopped by user.")
            except PermissionError:
                print("[ERROR] Permission denied. Run as Administrator/root.")
                sys.exit(1)
        elif choice == "2":
            generate_report()
        elif choice == "3":
            print("Exiting NTM-IDS. Goodbye!")
            break
        else:
            print("Invalid option. Try again.")
