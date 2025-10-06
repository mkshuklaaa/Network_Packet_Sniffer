1. Run VS Code as Administrator.
2. Activate venv: .\venv\Scripts\activate
3. Edit suspicious_ips.txt to add IPs to monitor.
4. Run: python sniffer.py
5. Enter your network interface name when asked (e.g., "Wi‑Fi" or "Ethernet").
6. After run, open capture_short.pcap in Wireshark to inspect packets. Check alerts.log for flagged lines.
