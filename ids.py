"""
╔══════════════════════════════════════════════════════╗
║           MINI IDS — Intrusion Detection System      ║
║  Detects: Port Scan, Brute Force, DoS, TCP Flags     ║
╚══════════════════════════════════════════════════════╝

Requirements:
    pip install scapy colorama

Run as administrator / sudo (required for raw packet capture):
    sudo python ids.py
    python ids.py  (Windows — run terminal as Admin)
"""

import os
import time
import logging
import argparse
from datetime import datetime
from collections import defaultdict

from colorama import init, Fore, Style
from scapy.all import sniff, IP, TCP, UDP, ICMP, conf

# Suppress scapy warnings
conf.verb = 0
init(autoreset=True)


# ──────────────────────────────────────────────────────────
# Configuration — adjust thresholds here
# ──────────────────────────────────────────────────────────

CONFIG = {
    # Port scan: how many distinct ports from one IP within TIME_WINDOW secs
    "PORTSCAN_THRESHOLD" : 15,
    "PORTSCAN_WINDOW"    : 5,       # seconds

    # Brute force: how many SYN packets to the same port from one IP
    "BRUTEFORCE_THRESHOLD" : 20,
    "BRUTEFORCE_WINDOW"    : 10,    # seconds
    "BRUTEFORCE_PORTS"     : {22, 21, 23, 80, 443, 8080, 3306, 5432},

    # DoS / Ping flood: ICMP packets from one IP
    "DOS_THRESHOLD" : 50,
    "DOS_WINDOW"    : 5,            # seconds

    # UDP flood: UDP packets from one IP
    "UDP_FLOOD_THRESHOLD" : 100,
    "UDP_FLOOD_WINDOW"    : 5,

    # Log file
    "LOG_FILE" : "ids.log",

    # Network interface (None = auto-detect)
    "INTERFACE" : None,
}

# Suspicious TCP flag combinations
# Format: (flags_value, name, description)
SUSPICIOUS_FLAGS = [
    (0x00, "NULL Scan",    "No flags set — used to evade firewalls"),
    (0x29, "XMAS Scan",    "FIN+PSH+URG set — used for OS fingerprinting"),
    (0x03, "FIN+SYN",      "FIN and SYN set simultaneously — abnormal"),
    (0x06, "RST+SYN",      "RST and SYN set simultaneously — abnormal"),
]


# ──────────────────────────────────────────────────────────
# Logging Setup
# ──────────────────────────────────────────────────────────

logging.basicConfig(
    filename=CONFIG["LOG_FILE"],
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

def log_alert(level, alert_type, src_ip, detail):
    """Write alert to log file and print to terminal."""
    msg = f"{alert_type} | src={src_ip} | {detail}"

    if level == "CRITICAL":
        logging.critical(msg)
        color = Fore.RED + Style.BRIGHT
        badge = "[ CRITICAL ]"
    elif level == "HIGH":
        logging.error(msg)
        color = Fore.RED
        badge = "[   HIGH   ]"
    elif level == "MEDIUM":
        logging.warning(msg)
        color = Fore.YELLOW
        badge = "[  MEDIUM  ]"
    else:
        logging.info(msg)
        color = Fore.CYAN
        badge = "[   INFO   ]"

    ts = datetime.now().strftime("%H:%M:%S")
    print(f"{Fore.WHITE}[{ts}] {color}{badge} {Fore.WHITE}{alert_type:<20} "
          f"{Fore.CYAN}{src_ip:<18}{Style.RESET_ALL} {detail}")


# ──────────────────────────────────────────────────────────
# State Tracking
# ──────────────────────────────────────────────────────────

class TimeWindow:
    """Tracks events per IP within a sliding time window."""

    def __init__(self, window_seconds):
        self.window = window_seconds
        self.data   = defaultdict(list)   # ip -> [timestamps]

    def add(self, ip):
        now = time.time()
        self.data[ip].append(now)
        # Clean expired entries
        self.data[ip] = [t for t in self.data[ip] if now - t <= self.window]

    def count(self, ip):
        now = time.time()
        self.data[ip] = [t for t in self.data[ip] if now - t <= self.window]
        return len(self.data[ip])

    def reset(self, ip):
        self.data[ip] = []


class PortTracker:
    """Tracks distinct destination ports per IP within a time window."""

    def __init__(self, window_seconds):
        self.window = window_seconds
        self.data   = defaultdict(dict)   # ip -> {port: timestamp}

    def add(self, ip, port):
        now = time.time()
        self.data[ip][port] = now
        # Clean old ports
        self.data[ip] = {p: t for p, t in self.data[ip].items() if now - t <= self.window}

    def count(self, ip):
        now = time.time()
        self.data[ip] = {p: t for p, t in self.data[ip].items() if now - t <= self.window}
        return len(self.data[ip])

    def get_ports(self, ip):
        return list(self.data[ip].keys())

    def reset(self, ip):
        self.data[ip] = {}


# Initialise trackers
port_tracker    = PortTracker(CONFIG["PORTSCAN_WINDOW"])
brute_tracker   = TimeWindow(CONFIG["BRUTEFORCE_WINDOW"])
icmp_tracker    = TimeWindow(CONFIG["DOS_WINDOW"])
udp_tracker     = TimeWindow(CONFIG["UDP_FLOOD_WINDOW"])

# Track already-alerted IPs to avoid spam (reset after 30s)
alerted = defaultdict(lambda: defaultdict(float))
ALERT_COOLDOWN = 30  # seconds


def should_alert(ip, alert_type):
    """Returns True if enough time has passed since last alert for this IP+type."""
    now = time.time()
    if now - alerted[ip][alert_type] > ALERT_COOLDOWN:
        alerted[ip][alert_type] = now
        return True
    return False


# ──────────────────────────────────────────────────────────
# Detection Functions
# ──────────────────────────────────────────────────────────

def detect_port_scan(ip, pkt):
    """Detects horizontal port scanning from a single source IP."""
    if TCP in pkt:
        dport = pkt[TCP].dport
        port_tracker.add(ip, dport)
        count = port_tracker.count(ip)

        if count >= CONFIG["PORTSCAN_THRESHOLD"] and should_alert(ip, "PORT_SCAN"):
            ports = port_tracker.get_ports(ip)[:10]
            log_alert("HIGH", "PORT SCAN",
                      ip, f"{count} distinct ports in {CONFIG['PORTSCAN_WINDOW']}s "
                          f"— sample: {ports}")
            port_tracker.reset(ip)


def detect_brute_force(ip, pkt):
    """Detects repeated SYN packets to sensitive ports (brute force / credential stuffing)."""
    if TCP in pkt:
        flags = pkt[TCP].flags
        dport = pkt[TCP].dport

        # SYN flag only (0x02) to a monitored port
        if flags == 0x02 and dport in CONFIG["BRUTEFORCE_PORTS"]:
            brute_tracker.add(ip)
            count = brute_tracker.count(ip)

            if count >= CONFIG["BRUTEFORCE_THRESHOLD"] and should_alert(ip, "BRUTE_FORCE"):
                service = {22:"SSH", 21:"FTP", 23:"Telnet", 80:"HTTP",
                           443:"HTTPS", 8080:"HTTP-alt", 3306:"MySQL",
                           5432:"PostgreSQL"}.get(dport, str(dport))
                log_alert("CRITICAL", "BRUTE FORCE",
                          ip, f"{count} SYN to port {dport} ({service}) "
                              f"in {CONFIG['BRUTEFORCE_WINDOW']}s")
                brute_tracker.reset(ip)


def detect_dos(ip, pkt):
    """Detects ICMP flood (ping flood / DoS)."""
    if ICMP in pkt and pkt[ICMP].type == 8:   # Echo Request only
        icmp_tracker.add(ip)
        count = icmp_tracker.count(ip)

        if count >= CONFIG["DOS_THRESHOLD"] and should_alert(ip, "ICMP_FLOOD"):
            log_alert("CRITICAL", "ICMP FLOOD / DoS",
                      ip, f"{count} ICMP echo-requests in {CONFIG['DOS_WINDOW']}s")
            icmp_tracker.reset(ip)


def detect_udp_flood(ip, pkt):
    """Detects UDP flood."""
    if UDP in pkt:
        udp_tracker.add(ip)
        count = udp_tracker.count(ip)

        if count >= CONFIG["UDP_FLOOD_THRESHOLD"] and should_alert(ip, "UDP_FLOOD"):
            log_alert("HIGH", "UDP FLOOD",
                      ip, f"{count} UDP packets in {CONFIG['UDP_FLOOD_WINDOW']}s")
            udp_tracker.reset(ip)


def detect_suspicious_flags(ip, pkt):
    """Detects abnormal TCP flag combinations used in stealth scans."""
    if TCP in pkt:
        flags = int(pkt[TCP].flags)
        for flag_val, name, desc in SUSPICIOUS_FLAGS:
            if flags == flag_val and should_alert(ip, f"FLAG_{flag_val}"):
                log_alert("MEDIUM", f"SUSPICIOUS FLAGS",
                          ip, f"{name} (flags=0x{flag_val:02X}) — {desc}")


# ──────────────────────────────────────────────────────────
# Packet Handler
# ──────────────────────────────────────────────────────────

# Statistics
stats = defaultdict(int)

def handle_packet(pkt):
    """Called for every captured packet."""
    if IP not in pkt:
        return

    src_ip = pkt[IP].src
    stats["total"] += 1

    # Ignore loopback
    if src_ip.startswith("127."):
        return

    detect_port_scan(src_ip, pkt)
    detect_brute_force(src_ip, pkt)
    detect_dos(src_ip, pkt)
    detect_udp_flood(src_ip, pkt)
    detect_suspicious_flags(src_ip, pkt)

    # Protocol counters
    if TCP in pkt:  stats["tcp"] += 1
    if UDP in pkt:  stats["udp"] += 1
    if ICMP in pkt: stats["icmp"] += 1


# ──────────────────────────────────────────────────────────
# Display
# ──────────────────────────────────────────────────────────

def print_banner():
    print(Fore.CYAN + Style.BRIGHT + """
╔══════════════════════════════════════════════════════╗
║         MINI IDS — Intrusion Detection System        ║
╠══════════════════════════════════════════════════════╣
║  Detections:                                         ║
║    • Port Scan          • Brute Force SSH/FTP/HTTP   ║
║    • ICMP Flood / DoS   • UDP Flood                  ║
║    • NULL / XMAS / FIN+SYN scans                     ║
╚══════════════════════════════════════════════════════╝
""" + Style.RESET_ALL)


def print_config():
    print(Fore.WHITE + "  Configuration:")
    print(f"    Port scan threshold  : {CONFIG['PORTSCAN_THRESHOLD']} ports / {CONFIG['PORTSCAN_WINDOW']}s")
    print(f"    Brute force threshold: {CONFIG['BRUTEFORCE_THRESHOLD']} SYN  / {CONFIG['BRUTEFORCE_WINDOW']}s")
    print(f"    DoS threshold        : {CONFIG['DOS_THRESHOLD']} ICMP / {CONFIG['DOS_WINDOW']}s")
    print(f"    UDP flood threshold  : {CONFIG['UDP_FLOOD_THRESHOLD']} pkts / {CONFIG['UDP_FLOOD_WINDOW']}s")
    print(f"    Log file             : {CONFIG['LOG_FILE']}")
    print()


def print_stats():
    """Print packet statistics on exit."""
    print(Fore.CYAN + "\n  ── Session Statistics ─────────────────────")
    print(f"    Total packets : {stats['total']}")
    print(f"    TCP           : {stats['tcp']}")
    print(f"    UDP           : {stats['udp']}")
    print(f"    ICMP          : {stats['icmp']}")
    print(Fore.CYAN + "  ────────────────────────────────────────────" + Style.RESET_ALL)


def print_header_row():
    print(Fore.WHITE + Style.DIM +
          f"  {'TIME':<10} {'SEVERITY':<12} {'TYPE':<22} {'SOURCE IP':<18} DETAIL"
          + Style.RESET_ALL)
    print(Fore.WHITE + Style.DIM + "  " + "─" * 80 + Style.RESET_ALL)


# ──────────────────────────────────────────────────────────
# Entry Point
# ──────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Mini IDS — Intrusion Detection System")
    parser.add_argument("-i", "--interface", help="Network interface to listen on (default: auto)")
    parser.add_argument("--portscan",   type=int, help="Port scan threshold (default: 15)")
    parser.add_argument("--bruteforce", type=int, help="Brute force threshold (default: 20)")
    args = parser.parse_args()

    if args.interface:   CONFIG["INTERFACE"]           = args.interface
    if args.portscan:    CONFIG["PORTSCAN_THRESHOLD"]  = args.portscan
    if args.bruteforce:  CONFIG["BRUTEFORCE_THRESHOLD"] = args.bruteforce

    print_banner()
    print_config()

    iface = CONFIG["INTERFACE"]
    iface_display = iface if iface else "auto"
    print(Fore.GREEN + f"  [*] Starting capture on interface: {iface_display}")
    print(Fore.GREEN + f"  [*] Alerts will be saved to: {CONFIG['LOG_FILE']}")
    print(Fore.YELLOW + "  [*] Press Ctrl+C to stop\n" + Style.RESET_ALL)

    print_header_row()

    try:
        sniff(
            iface=iface,
            prn=handle_packet,
            store=False,          # Don't store packets in memory
            filter="ip",          # Only capture IP packets
        )
    except PermissionError:
        print(Fore.RED + "\n  [!] Permission denied — run as administrator / sudo" + Style.RESET_ALL)
    except KeyboardInterrupt:
        pass
    finally:
        print_stats()
        print(Fore.GREEN + f"\n  [*] Logs saved to {CONFIG['LOG_FILE']}" + Style.RESET_ALL)


if __name__ == "__main__":
    main()
