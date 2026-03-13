#  Mini IDS — Intrusion Detection System

A lightweight network-based Intrusion Detection System built in Python.
Captures live traffic and raises alerts on suspicious activity in real time.

---

## Features

| Detection | Method | Default Threshold |
|---|---|---|
| **Port Scan** | Counts distinct destination ports per IP | 15 ports / 5s |
| **Brute Force** | Counts SYN packets to sensitive ports | 20 packets / 10s |
| **ICMP Flood / DoS** | Counts ICMP echo-requests per IP | 50 packets / 5s |
| **UDP Flood** | Counts UDP packets per IP | 100 packets / 5s |
| **Suspicious TCP Flags** | Detects NULL, XMAS, FIN+SYN scans | 1 packet |

---

## How It Works

```
Network interface
      │
      ▼
  [Scapy sniffer]        ← captures raw IP packets
      │
      ▼
  [Packet handler]       ← dispatches to each detector
      │
  ┌───┴────────────────────────────────────┐
  │  Port scan  │  Brute force  │  DoS  │  Flags  │
  └───┬────────────────────────────────────┘
      │
  [Sliding time window]  ← counts events per IP
      │
      ▼
  [Alert]  →  Terminal (colored) + ids.log
```

Each detector uses a **sliding time window** to count events per source IP.
An alert is triggered when the count exceeds the threshold within the window.
A **30-second cooldown** prevents alert spam from the same IP.

---

## Stack

- **Python 3.x**
- **Scapy** — raw packet capture and parsing
- **Colorama** — colored terminal output

---

## Installation

```bash
pip install scapy colorama
```

> (!) Requires **administrator / sudo** privileges to capture raw packets.

---

## Usage

```bash
# Windows — run terminal as Administrator
python ids.py

# Linux / macOS
sudo python ids.py

# Options
python ids.py -i eth0            # specify network interface
python ids.py --portscan 10      # custom port scan threshold
python ids.py --bruteforce 15    # custom brute force threshold
```

---

## Output Example

```
╔══════════════════════════════════════════════════════╗
║         MINI IDS — Intrusion Detection System        ║
╚══════════════════════════════════════════════════════╝

  [*] Starting capture on interface: auto
  [*] Press Ctrl+C to stop

  TIME       SEVERITY     TYPE                   SOURCE IP          DETAIL
  ────────────────────────────────────────────────────────────────────────────────
[14:32:01] [   HIGH   ] PORT SCAN             192.168.1.45       18 distinct ports in 5s
[14:32:10] [ CRITICAL ] BRUTE FORCE           192.168.1.45       22 SYN to port 22 (SSH) in 10s
[14:35:42] [ CRITICAL ] ICMP FLOOD / DoS      10.0.0.3           55 ICMP echo-requests in 5s
[14:36:01] [  MEDIUM  ] SUSPICIOUS FLAGS      192.168.1.12       NULL Scan (flags=0x00)
```

Alerts are also saved to `ids.log` with timestamps.

---

## Testing

You can simulate attacks locally to verify detections :

```bash
# Port scan (requires nmap)
nmap -p 1-100 localhost

# Ping flood (Linux)
sudo ping -f localhost
```

---

## Project Structure

```
mini-ids/
├── ids.py               ← main IDS engine
├── requirements.txt
├── ids.log              ← generated at runtime
└── README.md
```

---

## Possible Improvements

- Web dashboard (Flask) with live alert feed
- Email / webhook notifications on critical alerts
- Machine learning-based anomaly detection
- PCAP file analysis mode (offline)
- Whitelist / blacklist IP management

---

