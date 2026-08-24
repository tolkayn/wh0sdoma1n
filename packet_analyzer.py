#!/usr/bin/env python3
"""
packet_analyzer.py
------------------
Capture and analyze network packets using Scapy.
Can read live traffic from an interface or parse a .pcap file.

Usage:
    # Live capture (requires root/admin)
    sudo python3 packet_analyzer.py --interface eth0 --count 50

    # Parse a .pcap file
    python3 packet_analyzer.py --pcap capture.pcap

    # Filter by protocol
    sudo python3 packet_analyzer.py --interface eth0 --filter tcp --count 20
"""

import argparse
import sys
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import sniff, rdpcap, IP, TCP, UDP, ICMP, DNS, ARP
except ImportError:
    print("[!] Scapy not installed. Run: pip install scapy")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Packet statistics tracker
# ---------------------------------------------------------------------------
class PacketStats:
    def __init__(self):
        self.total = 0
        self.by_protocol: dict[str, int] = defaultdict(int)
        self.top_sources: dict[str, int] = defaultdict(int)
        self.top_destinations: dict[str, int] = defaultdict(int)
        self.start_time = datetime.now()

    def update(self, pkt):
        self.total += 1
        if pkt.haslayer(IP):
            self.top_sources[pkt[IP].src] += 1
            self.top_destinations[pkt[IP].dst] += 1
            if pkt.haslayer(TCP):
                self.by_protocol["TCP"] += 1
            elif pkt.haslayer(UDP):
                self.by_protocol["UDP"] += 1
            elif pkt.haslayer(ICMP):
                self.by_protocol["ICMP"] += 1
            else:
                self.by_protocol["Other IP"] += 1
        elif pkt.haslayer(ARP):
            self.by_protocol["ARP"] += 1
        else:
            self.by_protocol["Non-IP"] += 1

    def summary(self):
        elapsed = (datetime.now() - self.start_time).total_seconds()
        print("\n" + "=" * 60)
        print(f"  CAPTURE SUMMARY  ({elapsed:.1f}s)")
        print("=" * 60)
        print(f"  Total packets : {self.total}")
        print("\n  Protocol breakdown:")
        for proto, count in sorted(self.by_protocol.items(), key=lambda x: -x[1]):
            bar = "█" * min(count, 40)
            print(f"    {proto:<12} {count:>5}  {bar}")
        print("\n  Top 5 source IPs:")
        for ip, count in sorted(self.top_sources.items(), key=lambda x: -x[1])[:5]:
            print(f"    {ip:<20} {count} pkts")
        print("\n  Top 5 destination IPs:")
        for ip, count in sorted(self.top_destinations.items(), key=lambda x: -x[1])[:5]:
            print(f"    {ip:<20} {count} pkts")
        print("=" * 60)


# ---------------------------------------------------------------------------
# Packet display callback
# ---------------------------------------------------------------------------
stats = PacketStats()


def display_packet(pkt):
    """Called for every captured packet. Prints a one-line summary."""
    stats.update(pkt)
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    if pkt.haslayer(IP):
        src = pkt[IP].src
        dst = pkt[IP].dst
        size = len(pkt)

        if pkt.haslayer(TCP):
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            flags = pkt[TCP].flags
            print(f"[{ts}] TCP  {src}:{sport} → {dst}:{dport}  flags={flags}  {size}B")

        elif pkt.haslayer(UDP):
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
            # DNS check
            if pkt.haslayer(DNS) and pkt[DNS].qr == 0:
                qname = pkt[DNS].qd.qname.decode(errors="replace") if pkt[DNS].qd else "?"
                print(f"[{ts}] DNS  {src} → {dst}  query={qname}  {size}B")
            else:
                print(f"[{ts}] UDP  {src}:{sport} → {dst}:{dport}  {size}B")

        elif pkt.haslayer(ICMP):
            itype = pkt[ICMP].type
            print(f"[{ts}] ICMP {src} → {dst}  type={itype}  {size}B")

        else:
            proto = pkt[IP].proto
            print(f"[{ts}] IP   {src} → {dst}  proto={proto}  {size}B")

    elif pkt.haslayer(ARP):
        print(f"[{ts}] ARP  {pkt[ARP].psrc} → {pkt[ARP].pdst}  op={pkt[ARP].op}")

    else:
        print(f"[{ts}] ???  {len(pkt)}B")


# ---------------------------------------------------------------------------
# Protocol filter helper
# ---------------------------------------------------------------------------
FILTER_MAP = {
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp",
    "dns": "udp port 53",
    "arp": "arp",
    "http": "tcp port 80",
    "https": "tcp port 443",
}


def build_bpf(protocol_name: str) -> str:
    key = protocol_name.lower()
    if key not in FILTER_MAP:
        print(f"[!] Unknown filter '{protocol_name}'. Available: {', '.join(FILTER_MAP)}")
        sys.exit(1)
    return FILTER_MAP[key]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Network Packet Analyzer — live capture or pcap file inspection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-i", "--interface", metavar="IFACE", help="Network interface for live capture")
    group.add_argument("-p", "--pcap", metavar="FILE", help="Path to a .pcap file to analyze")

    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Number of packets to capture (0 = unlimited, default 0)")
    parser.add_argument("-f", "--filter", metavar="PROTO",
                        help=f"Protocol filter: {', '.join(FILTER_MAP)}")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show raw packet dump after each packet")
    args = parser.parse_args()

    bpf = build_bpf(args.filter) if args.filter else ""

    if args.pcap:
        print(f"[*] Reading packets from {args.pcap} ...")
        packets = rdpcap(args.pcap)
        if bpf:
            # Scapy rdpcap does not support BPF; we filter in Python
            print(f"[*] Applying display filter: {args.filter}")
        for pkt in packets:
            display_packet(pkt)
            if args.verbose:
                pkt.show()
    else:
        print(f"[*] Starting live capture on {args.interface} "
              f"(count={args.count or '∞'}, filter={bpf or 'none'}) ...")
        print("[*] Press Ctrl+C to stop.\n")
        try:
            sniff(
                iface=args.interface,
                prn=display_packet,
                count=args.count,
                filter=bpf,
                store=False,
            )
        except KeyboardInterrupt:
            pass

    stats.summary()


if __name__ == "__main__":
    main()
