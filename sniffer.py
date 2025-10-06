# sniffer.py
import pyshark
import datetime
import json
import os

SUSPICIOUS_FILE = "suspicious_ips.txt"
ALERT_LOG = "alerts.log"
PCAP_OUT = "capture_short.pcap"

# Load suspicious IPs
def load_suspicious():
    if not os.path.exists(SUSPICIOUS_FILE):
        return set()
    with open(SUSPICIOUS_FILE, 'r') as f:
        return set(line.strip() for line in f if line.strip())

SUSPICIOUS = load_suspicious()

def write_alert(msg, info):
    alert = {
        "time": datetime.datetime.utcnow().isoformat() + "Z",
        "message": msg,
        "info": info
    }
    print("[ALERT]", alert["message"], "-", alert["info"])
    with open(ALERT_LOG, "a") as f:
        f.write(json.dumps(alert) + "\n")

def main():
    # Choose interface: list interfaces first if unsure
    print("Starting capture. If you need list of interfaces run: pyshark.LiveCapture(interface='YourInterfaceName')")
    # Replace 'Ethernet' with your interface name if needed. You can also use interface index.
    interface_name = input("Enter interface name (e.g., 'Ethernet' or 'Wi‑Fi'): ").strip()
    if not interface_name:
        print("No interface entered. Exiting.")
        return

    # Use pyshark LiveCapture
    # capture only a small number of packets so it ends quickly (count=100)
    cap = pyshark.LiveCapture(interface=interface_name, output_file=PCAP_OUT)
    print("Capturing up to 200 packets... Press Ctrl+C to stop early.")
    try:
        for i, pkt in enumerate(cap.sniff_continuously(packet_count=200)):
            # Simple safe checks: many fields may be missing; use getattr
            try:
                # IP layer
                if 'ip' in pkt:
                    src = pkt.ip.src
                    dst = pkt.ip.dst
                    info = {"src": src, "dst": dst, "proto": pkt.highest_layer}
                    # check suspicious
                    if src in SUSPICIOUS or dst in SUSPICIOUS:
                        write_alert("Suspicious IP seen", info)
                # ARP layer (pyshark names it 'arp')
                elif 'arp' in pkt:
                    arp_psrc = getattr(pkt.arp, "src_proto_ipv4", None) or getattr(pkt.arp, "src_proto_ipv4_addr", None) or getattr(pkt.arp, "src_proto_ipv4_addr", None)
                    info = {"arp": str(pkt.arp)}
                    # just log ARP packets to the alerts.log for simple manual inspection
                    write_alert("ARP packet observed (check if expected)", info)
            except Exception as e:
                write_alert("Packet parse error", {"error": str(e)})
            if (i+1) % 50 == 0:
                print(f"Captured {i+1} packets...")
    except KeyboardInterrupt:
        print("Capture stopped by user.")
    finally:
        print("Saved pcap to", PCAP_OUT)
        cap.close()
        print("Done. Check", ALERT_LOG, "for alerts.")

if __name__ == "__main__":
    main()
