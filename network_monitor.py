#!/usr/bin/env python3
"""
network_monitor.py
------------------
Automated network monitoring daemon.
Tracks active connections, detects anomalies, and logs alerts to file.

Anomaly rules (built-in):
  - Port scan detection   : >15 unique dest ports from one src IP in 10s
  - DNS flood             : >20 DNS queries from one host in 10s
  - ICMP flood            : >30 ICMP packets from one host in 10s
  - High-volume talker    : single IP sends >500 packets in 10s
  - SYN flood indicator   : >50 SYN-only packets to one dest in 10s

Usage:
    sudo python3 network_monitor.py --interface eth0
    sudo python3 network_monitor.py --interface eth0 --log alerts.log --interval 10
"""

import argparse
import sys
import time
import logging
import json
from datetime import datetime
from collections import defaultdict
from threading import Timer

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS
except ImportError:
    print("[!] Scapy not installed. Run: pip install scapy")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

def setup_logger(log_file: str) -> logging.Logger:
    logger = logging.getLogger("network_monitor")
    logger.setLevel(logging.DEBUG)

    fmt = logging.Formatter("[%(asctime)s] %(levelname)s  %(message)s", "%Y-%m-%d %H:%M:%S")

    # Console handler
    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    # File handler
    if log_file:
        fh = logging.FileHandler(log_file)
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        logger.addHandler(fh)

    return logger


# ---------------------------------------------------------------------------
# State tracker
# ---------------------------------------------------------------------------

class TrafficWindow:
    """Sliding time-window counters reset every `interval` seconds."""

    def __init__(self, interval: int = 10):
        self.interval = interval
        self._reset()
        self._schedule_reset()

    def _reset(self):
        # src_ip -> set of dest ports (for port scan)
        self.src_dest_ports: dict[str, set] = defaultdict(set)
        # src_ip -> count of DNS queries
        self.dns_queries: dict[str, int] = defaultdict(int)
        # src_ip -> ICMP count
        self.icmp_count: dict[str, int] = defaultdict(int)
        # src_ip -> total packets sent
        self.pkt_count: dict[str, int] = defaultdict(int)
        # dest_ip -> SYN count
        self.syn_count: dict[str, int] = defaultdict(int)
        # active connections: (src, dst, sport, dport) -> first_seen
        self.connections: dict[tuple, str] = {}

    def _schedule_reset(self):
        self._timer = Timer(self.interval, self._tick)
        self._timer.daemon = True
        self._timer.start()

    def _tick(self):
        self._reset()
        self._schedule_reset()

    def stop(self):
        self._timer.cancel()

    def record(self, pkt):
        if not pkt.haslayer(IP):
            return
        src = pkt[IP].src
        dst = pkt[IP].dst
        self.pkt_count[src] += 1

        if pkt.haslayer(TCP):
            dport = pkt[TCP].dport
            sport = pkt[TCP].sport
            self.src_dest_ports[src].add(dport)
            conn = (src, dst, sport, dport)
            if conn not in self.connections:
                self.connections[conn] = datetime.now().strftime("%H:%M:%S")
            # SYN-only (no ACK)
            if pkt[TCP].flags == "S":
                self.syn_count[dst] += 1

        elif pkt.haslayer(UDP) and pkt.haslayer(DNS):
            if pkt[DNS].qr == 0:  # query
                self.dns_queries[src] += 1

        elif pkt.haslayer(ICMP):
            self.icmp_count[src] += 1


# ---------------------------------------------------------------------------
# Anomaly detector
# ---------------------------------------------------------------------------

RULES = {
    "PORT_SCAN":    ("src_dest_ports",  15,  "unique dest ports"),
    "DNS_FLOOD":    ("dns_queries",      20,  "DNS queries"),
    "ICMP_FLOOD":   ("icmp_count",       30,  "ICMP packets"),
    "HIGH_VOLUME":  ("pkt_count",       500,  "total packets"),
}
SYN_FLOOD_THRESHOLD = 50


class AnomalyDetector:
    def __init__(self, window: TrafficWindow, logger: logging.Logger, interval: int):
        self.window = window
        self.logger = logger
        self.interval = interval
        self._alerted: set = set()  # suppress duplicate alerts within window
        self._schedule()

    def _schedule(self):
        self._timer = Timer(self.interval, self._check)
        self._timer.daemon = True
        self._timer.start()

    def _check(self):
        w = self.window

        for rule_name, (attr, threshold, label) in RULES.items():
            data = getattr(w, attr)
            for ip, value in data.items():
                count = len(value) if isinstance(value, set) else value
                alert_key = (rule_name, ip)
                if count > threshold and alert_key not in self._alerted:
                    self._alerted.add(alert_key)
                    self._fire(rule_name, ip, f"{count} {label} in {self.interval}s")

        for dst, count in w.syn_count.items():
            alert_key = ("SYN_FLOOD", dst)
            if count > SYN_FLOOD_THRESHOLD and alert_key not in self._alerted:
                self._alerted.add(alert_key)
                self._fire("SYN_FLOOD", dst, f"{count} SYN-only packets (dest={dst})")

        # Clear per-window alerts for next window
        self._alerted.clear()
        self._schedule()

    def _fire(self, rule: str, ip: str, detail: str):
        msg = f"[ALERT] {rule:<15} | IP: {ip:<18} | {detail}"
        self.logger.warning(msg)

    def stop(self):
        self._timer.cancel()


# ---------------------------------------------------------------------------
# Connection table printer
# ---------------------------------------------------------------------------

def print_connections(window: TrafficWindow):
    conns = window.connections
    if not conns:
        print("  (no active connections)")
        return
    print(f"  {'SRC':>18}  {'DST':>18}  {'SPORT':>6}  {'DPORT':>6}  {'FIRST SEEN':>10}")
    print("  " + "─" * 65)
    for (src, dst, sp, dp), ts in list(conns.items())[:20]:
        print(f"  {src:>18}  {dst:>18}  {sp:>6}  {dp:>6}  {ts:>10}")


# ---------------------------------------------------------------------------
# Stats reporter (periodic)
# ---------------------------------------------------------------------------

class StatsReporter:
    def __init__(self, window: TrafficWindow, logger: logging.Logger, interval: int):
        self.window = window
        self.logger = logger
        self.interval = interval
        self._pkt_total = 0
        self._schedule()

    def increment(self):
        self._pkt_total += 1

    def _schedule(self):
        self._timer = Timer(self.interval, self._report)
        self._timer.daemon = True
        self._timer.start()

    def _report(self):
        w = self.window
        top_talkers = sorted(w.pkt_count.items(), key=lambda x: -x[1])[:5]
        print(f"\n{'─'*60}")
        print(f"  STATS SNAPSHOT  [{datetime.now().strftime('%H:%M:%S')}]  total={self._pkt_total}")
        print(f"  Top talkers (last {self.interval}s):")
        for ip, cnt in top_talkers:
            print(f"    {ip:<20}  {cnt} pkts")
        print(f"  Active TCP connections: {len(w.connections)}")
        print(f"{'─'*60}")
        print_connections(w)
        print()
        self._schedule()

    def stop(self):
        self._timer.cancel()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Automated Network Monitor with anomaly detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("-i", "--interface", required=True, metavar="IFACE",
                        help="Network interface to monitor")
    parser.add_argument("-l", "--log", default="network_alerts.log",
                        metavar="FILE", help="Alert log file (default: network_alerts.log)")
    parser.add_argument("--interval", type=int, default=10,
                        help="Anomaly-check & stats interval in seconds (default: 10)")
    args = parser.parse_args()

    logger = setup_logger(args.log)
    logger.info(f"Starting network monitor on {args.interface} | log → {args.log}")

    window = TrafficWindow(interval=args.interval)
    detector = AnomalyDetector(window, logger, args.interval)
    reporter = StatsReporter(window, logger, args.interval)

    def pkt_handler(pkt):
        window.record(pkt)
        reporter.increment()

    print(f"[*] Monitoring {args.interface}  (interval={args.interval}s) — Press Ctrl+C to stop.\n")
    try:
        sniff(iface=args.interface, prn=pkt_handler, store=False)
    except KeyboardInterrupt:
        pass
    finally:
        window.stop()
        detector.stop()
        reporter.stop()
        logger.info("Monitor stopped.")
        print("\n[*] Monitor stopped.")


if __name__ == "__main__":
    main()
