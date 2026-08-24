#!/usr/bin/env python3
"""
protocol_inspector.py
---------------------
Deep-dive protocol dissection for captured packets or a live stream.
Parses and pretty-prints TCP, UDP, DNS, HTTP, ICMP, and ARP headers.

Usage:
    # Inspect a pcap file
    python3 protocol_inspector.py --pcap capture.pcap

    # Live capture and dissect TCP only
    sudo python3 protocol_inspector.py --interface eth0 --proto tcp --count 10

    # Reconstruct HTTP request/response pairs from a pcap
    python3 protocol_inspector.py --pcap capture.pcap --proto http
"""

import argparse
import sys
from datetime import datetime

try:
    from scapy.all import sniff, rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR, DNSRR, Raw
except ImportError:
    print("[!] Scapy not installed. Run: pip install scapy")
    sys.exit(1)

SEPARATOR = "─" * 60


# ---------------------------------------------------------------------------
# Header printers
# ---------------------------------------------------------------------------

def _ts():
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


def print_ip_header(pkt):
    ip = pkt[IP]
    print(f"  ┌─ IP Header")
    print(f"  │  Version   : {ip.version}")
    print(f"  │  IHL       : {ip.ihl * 4} bytes")
    print(f"  │  TOS       : 0x{ip.tos:02x}")
    print(f"  │  Length    : {ip.len}")
    print(f"  │  ID        : 0x{ip.id:04x}")
    flags = []
    if ip.flags.DF: flags.append("DF")
    if ip.flags.MF: flags.append("MF")
    print(f"  │  Flags     : {' | '.join(flags) or 'none'}")
    print(f"  │  TTL       : {ip.ttl}")
    print(f"  │  Protocol  : {ip.proto}")
    print(f"  │  Src       : {ip.src}")
    print(f"  └─ Dst       : {ip.dst}")


def print_tcp_header(pkt):
    tcp = pkt[TCP]
    flag_bits = []
    for flag in ["SYN", "ACK", "FIN", "RST", "PSH", "URG"]:
        if getattr(tcp.flags, flag, False):
            flag_bits.append(flag)
    print(f"  ┌─ TCP Header")
    print(f"  │  Src Port  : {tcp.sport}")
    print(f"  │  Dst Port  : {tcp.dport}")
    print(f"  │  Seq       : {tcp.seq}")
    print(f"  │  Ack       : {tcp.ack}")
    print(f"  │  Flags     : {' | '.join(flag_bits) or 'none'}")
    print(f"  │  Window    : {tcp.window}")
    print(f"  └─ Checksum  : 0x{tcp.chksum:04x}")

    # HTTP payload detection
    if pkt.haslayer(Raw):
        raw = pkt[Raw].load
        if raw[:4] in (b"GET ", b"POST", b"HTTP", b"HEAD", b"PUT ", b"DELE"):
            print_http_payload(raw)


def print_udp_header(pkt):
    udp = pkt[UDP]
    print(f"  ┌─ UDP Header")
    print(f"  │  Src Port  : {udp.sport}")
    print(f"  │  Dst Port  : {udp.dport}")
    print(f"  │  Length    : {udp.len}")
    print(f"  └─ Checksum  : 0x{udp.chksum:04x}")


def print_icmp_header(pkt):
    icmp = pkt[ICMP]
    type_names = {
        0: "Echo Reply", 3: "Dest Unreachable", 5: "Redirect",
        8: "Echo Request", 11: "Time Exceeded"
    }
    tname = type_names.get(icmp.type, f"Type {icmp.type}")
    print(f"  ┌─ ICMP Header")
    print(f"  │  Type      : {icmp.type} ({tname})")
    print(f"  │  Code      : {icmp.code}")
    print(f"  └─ Checksum  : 0x{icmp.chksum:04x}")


def print_arp_header(pkt):
    arp = pkt[ARP]
    op_names = {1: "Request (who-has)", 2: "Reply (is-at)"}
    print(f"  ┌─ ARP Header")
    print(f"  │  Operation : {arp.op} — {op_names.get(arp.op, '?')}")
    print(f"  │  Sender MAC: {arp.hwsrc}")
    print(f"  │  Sender IP : {arp.psrc}")
    print(f"  │  Target MAC: {arp.hwdst}")
    print(f"  └─ Target IP : {arp.pdst}")


def print_dns_layer(pkt):
    dns = pkt[DNS]
    print(f"  ┌─ DNS Layer")
    print(f"  │  ID        : {dns.id}")
    print(f"  │  QR        : {'Response' if dns.qr else 'Query'}")
    print(f"  │  Opcode    : {dns.opcode}")
    print(f"  │  Rcode     : {dns.rcode}")
    # Questions
    if dns.qdcount and dns.qd:
        qd = dns.qd
        while qd:
            try:
                print(f"  │  Question  : {qd.qname.decode(errors='replace')} type={qd.qtype}")
            except Exception:
                pass
            qd = qd.payload if qd.payload else None
            if not hasattr(qd, "qname"):
                break
    # Answers
    if dns.ancount and dns.an:
        an = dns.an
        while an:
            try:
                rdata = an.rdata if hasattr(an, "rdata") else "?"
                print(f"  │  Answer    : {an.rrname.decode(errors='replace')} → {rdata}")
            except Exception:
                pass
            an = an.payload if an.payload else None
            if not hasattr(an, "rrname"):
                break
    print(f"  └─ Counts   : qd={dns.qdcount} an={dns.ancount} ns={dns.nscount} ar={dns.arcount}")


def print_http_payload(raw: bytes):
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:
        return
    lines = text.split("\r\n")
    print(f"  ┌─ HTTP Payload")
    for line in lines[:10]:  # show first 10 lines max
        print(f"  │  {line}")
    if len(lines) > 10:
        print(f"  │  ... ({len(lines) - 10} more lines)")
    print(f"  └─")


# ---------------------------------------------------------------------------
# Main dissect callback
# ---------------------------------------------------------------------------

def dissect(pkt):
    proto_label = "???"
    if pkt.haslayer(IP):
        if pkt.haslayer(TCP):
            proto_label = "TCP"
            if pkt.haslayer(Raw):
                raw = pkt[Raw].load
                if raw[:4] in (b"GET ", b"POST", b"HTTP", b"HEAD", b"PUT ", b"DELE"):
                    proto_label = "HTTP"
        elif pkt.haslayer(UDP):
            proto_label = "DNS" if pkt.haslayer(DNS) else "UDP"
        elif pkt.haslayer(ICMP):
            proto_label = "ICMP"
    elif pkt.haslayer(ARP):
        proto_label = "ARP"

    print(f"\n[{_ts()}] ── {proto_label} packet  ({len(pkt)} bytes) ──")

    if pkt.haslayer(IP):
        print_ip_header(pkt)
    if pkt.haslayer(TCP):
        print_tcp_header(pkt)
    elif pkt.haslayer(UDP):
        print_udp_header(pkt)
        if pkt.haslayer(DNS):
            print_dns_layer(pkt)
    elif pkt.haslayer(ICMP):
        print_icmp_header(pkt)
    elif pkt.haslayer(ARP):
        print_arp_header(pkt)

    print(SEPARATOR)


# ---------------------------------------------------------------------------
# Protocol filter map (BPF)
# ---------------------------------------------------------------------------
PROTO_BPF = {
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp",
    "dns": "udp port 53",
    "http": "tcp port 80",
    "arp": "arp",
    "all": "",
}


def filter_fn(proto: str):
    """Return a Scapy-compatible lambda for display filtering."""
    if proto == "http":
        return lambda p: p.haslayer(TCP) and p.haslayer(Raw) and (
            p[Raw].load[:4] in (b"GET ", b"POST", b"HTTP", b"HEAD")
        )
    if proto == "dns":
        return lambda p: p.haslayer(DNS)
    return None  # rely on BPF


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Protocol Inspector — detailed header dissection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("-i", "--interface", metavar="IFACE")
    src.add_argument("-p", "--pcap", metavar="FILE")

    parser.add_argument("--proto", default="all",
                        choices=list(PROTO_BPF.keys()),
                        help="Protocol to dissect (default: all)")
    parser.add_argument("-c", "--count", type=int, default=0)
    args = parser.parse_args()

    bpf = PROTO_BPF.get(args.proto, "")
    extra_filter = filter_fn(args.proto)

    callback = (lambda p: extra_filter(p) and dissect(p)) if extra_filter else dissect

    if args.pcap:
        print(f"[*] Loading {args.pcap} ...")
        pkts = rdpcap(args.pcap)
        for pkt in pkts:
            callback(pkt)
    else:
        print(f"[*] Live capture on {args.interface}  proto={args.proto}  count={args.count or '∞'}")
        print("[*] Press Ctrl+C to stop.\n")
        try:
            sniff(iface=args.interface, prn=callback, count=args.count, filter=bpf, store=False)
        except KeyboardInterrupt:
            pass

    print("\n[*] Inspection complete.")


if __name__ == "__main__":
    main()
