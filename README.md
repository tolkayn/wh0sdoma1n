# wh0sdoma1n — Network Traffic Analysis Toolkit

A Python-based toolkit for capturing, dissecting, and monitoring network traffic. Built with [Scapy](https://scapy.net/) as a programmatic alternative to Wireshark's CLI.

---

## Tools

| Script | Purpose |
|---|---|
| `packet_analyzer.py` | Capture packets live or read `.pcap` files; shows per-packet summaries and a final stats report |
| `protocol_inspector.py` | Deep header dissection for TCP, UDP, DNS, HTTP, ICMP, and ARP |
| `network_monitor.py` | Continuous monitoring daemon with anomaly detection and alert logging |

---

## Setup

```bash
pip install -r requirements.txt
```

> **Note:** Live capture requires root/administrator privileges (`sudo` on Linux/macOS).

---

## Usage

### 1. Packet Analyzer

```bash
# Live capture — 50 packets on eth0
sudo python3 packet_analyzer.py --interface eth0 --count 50

# Filter to TCP only
sudo python3 packet_analyzer.py --interface eth0 --filter tcp --count 20

# Read an existing .pcap file
python3 packet_analyzer.py --pcap capture.pcap

# Available filters: tcp, udp, icmp, dns, http, https, arp
```

**Sample output:**
```
[12:04:01.332] TCP  192.168.1.5:54321 → 93.184.216.34:443  flags=S  60B
[12:04:01.334] TCP  93.184.216.34:443 → 192.168.1.5:54321  flags=SA 60B
[12:04:01.335] DNS  192.168.1.5 → 8.8.8.8  query=example.com.  82B
```

---

### 2. Protocol Inspector

```bash
# Dissect all protocols from a pcap
python3 protocol_inspector.py --pcap capture.pcap

# Live capture — TCP only, 10 packets
sudo python3 protocol_inspector.py --interface eth0 --proto tcp --count 10

# Available protocols: tcp, udp, icmp, dns, http, arp, all
```

**Sample output:**
```
[12:04:01.332] ── TCP packet  (60 bytes) ──
  ┌─ IP Header
  │  Src       : 192.168.1.5
  └─ Dst       : 93.184.216.34
  ┌─ TCP Header
  │  Src Port  : 54321
  │  Dst Port  : 443
  │  Flags     : SYN
  └─ Window    : 65535
```

---

### 3. Network Monitor

```bash
# Monitor eth0 — alerts logged to network_alerts.log
sudo python3 network_monitor.py --interface eth0

# Custom log file and check interval
sudo python3 network_monitor.py --interface eth0 --log my_alerts.log --interval 15
```

**Anomaly rules:**

| Rule | Threshold |
|---|---|
| Port Scan | >15 unique dest ports from one IP in 10s |
| DNS Flood | >20 DNS queries from one host in 10s |
| ICMP Flood | >30 ICMP packets from one host in 10s |
| High-Volume Talker | >500 packets from one IP in 10s |
| SYN Flood | >50 SYN-only packets to one destination in 10s |

**Sample alert:**
```
[2024-06-22 12:05:10] WARNING  [ALERT] PORT_SCAN      | IP: 10.0.0.42          | 23 unique dest ports in 10s
```

---

## Project Structure

```
network-toolkit/
├── packet_analyzer.py      # Packet capture and summary
├── protocol_inspector.py   # Header-level dissection
├── network_monitor.py      # Continuous monitoring + anomaly alerts
├── requirements.txt
└── README.md
```

---

## Disclaimer

This toolkit is intended for educational purposes and authorized network analysis only. Always obtain proper permission before capturing traffic on any network.
