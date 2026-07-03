#!/usr/bin/env python3
"""
Basic Network Sniffer
======================
An educational packet-capture tool built with Scapy.

WHAT IT DOES
------------
- Sniffs live traffic on a chosen network interface (or reads a saved .pcap)
- Parses Ethernet / IP / TCP / UDP / ICMP / ARP headers
- Prints source/destination IPs & ports, protocol, packet size, and a
  safely-truncated hex+ASCII preview of the payload
- Optionally saves captured traffic to a .pcap file for later analysis in
  Wireshark

IMPORTANT - READ BEFORE USING
------------------------------
- Only run this against networks and devices you own or have explicit
  written permission to monitor. Sniffing traffic you don't have the
  right to observe is illegal in most jurisdictions.
- Capturing raw packets normally requires elevated privileges:
    Linux/macOS:  sudo python3 sniffer.py ...
    Windows:      run your terminal "as Administrator" and install Npcap
                  (https://npcap.com) first, since Scapy needs it on Windows.
- This is a learning tool, not a production security product.

REQUIREMENTS
------------
    pip install scapy

USAGE EXAMPLES
---------------
    # List available network interfaces
    sudo python3 sniffer.py --list-interfaces

    # Sniff 50 packets on interface eth0
    sudo python3 sniffer.py -i eth0 -c 50

    # Sniff only TCP traffic, save to capture.pcap, and show payload preview
    sudo python3 sniffer.py -i eth0 -f "tcp" -o capture.pcap --show-payload

    # Analyze an existing pcap file instead of live-sniffing
    python3 sniffer.py --read capture.pcap
"""

import argparse
import datetime
import sys

try:
    from scapy.all import (
        sniff, rdpcap, wrpcap, get_if_list,
        Ether, IP, IPv6, TCP, UDP, ICMP, ARP, Raw
    )
except ImportError:
    print("[!] Scapy is not installed. Install it with:  pip install scapy")
    sys.exit(1)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def hex_ascii_preview(data: bytes, max_bytes: int = 64) -> str:
    """Return a Wireshark-style hex + ASCII preview of raw bytes."""
    data = data[:max_bytes]
    hex_part = " ".join(f"{b:02x}" for b in data)
    ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in data)
    suffix = " ..." if len(data) == max_bytes else ""
    return f"{hex_part}{suffix}\n        ASCII: {ascii_part}{suffix}"


def protocol_name(packet) -> str:
    """Best-effort human-readable protocol label for a packet."""
    if packet.haslayer(ARP):
        return "ARP"
    if packet.haslayer(ICMP):
        return "ICMP"
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(IP) or packet.haslayer(IPv6):
        return "IP (other)"
    return "OTHER"


# --------------------------------------------------------------------------
# Core packet handler
# --------------------------------------------------------------------------

class SnifferStats:
    def __init__(self):
        self.total = 0
        self.by_protocol = {}

    def record(self, proto: str):
        self.total += 1
        self.by_protocol[proto] = self.by_protocol.get(proto, 0) + 1

    def summary(self) -> str:
        lines = [f"\n=== Capture Summary ===", f"Total packets: {self.total}"]
        for proto, count in sorted(self.by_protocol.items(), key=lambda x: -x[1]):
            lines.append(f"  {proto:<10} {count}")
        return "\n".join(lines)


def make_handler(show_payload: bool, stats: SnifferStats):
    """Return a per-packet callback closure for scapy's sniff()."""

    def handle(packet):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        proto = protocol_name(packet)
        stats.record(proto)

        src = dst = "?"
        sport = dport = None

        if packet.haslayer(ARP):
            arp = packet[ARP]
            src, dst = arp.psrc, arp.pdst
            info = f"who-has {dst}? tell {src}" if arp.op == 1 else f"{src} is-at {arp.hwsrc}"
            print(f"[{timestamp}] ARP      {src:<15} -> {dst:<15}  {info}")
            return

        if packet.haslayer(IP):
            ip = packet[IP]
            src, dst = ip.src, ip.dst
        elif packet.haslayer(IPv6):
            ip = packet[IPv6]
            src, dst = ip.src, ip.dst
        else:
            print(f"[{timestamp}] {proto:<8} (non-IP frame, {len(packet)} bytes)")
            return

        if packet.haslayer(TCP):
            layer = packet[TCP]
            sport, dport = layer.sport, layer.dport
            flags = layer.sprintf("%TCP.flags%")
            extra = f"flags={flags}"
        elif packet.haslayer(UDP):
            layer = packet[UDP]
            sport, dport = layer.sport, layer.dport
            extra = ""
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            extra = f"type={icmp.type} code={icmp.code}"
        else:
            extra = ""

        port_info = f"{sport:>5} -> {dport:<5}" if sport else ""
        size = len(packet)
        line = f"[{timestamp}] {proto:<8} {src:<15} -> {dst:<15} {port_info}  {size}B  {extra}"
        print(line)

        if show_payload and packet.haslayer(Raw):
            payload = bytes(packet[Raw].load)
            print(f"        Payload ({len(payload)}B): {hex_ascii_preview(payload)}")

    return handle


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Basic educational network packet sniffer (Scapy-based).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (e.g. eth0, en0, Wi-Fi)")
    parser.add_argument("-c", "--count", type=int, default=0,
                         help="Number of packets to capture (0 = unlimited, stop with Ctrl+C)")
    parser.add_argument("-f", "--filter", default="",
                         help='BPF filter string, e.g. "tcp port 80" or "udp"')
    parser.add_argument("-o", "--output", help="Save captured packets to this .pcap file")
    parser.add_argument("--show-payload", action="store_true",
                         help="Print a hex+ASCII preview of each packet's payload")
    parser.add_argument("--list-interfaces", action="store_true",
                         help="List available network interfaces and exit")
    parser.add_argument("--read", metavar="FILE",
                         help="Read and analyze an existing .pcap file instead of live sniffing")

    args = parser.parse_args()

    if args.list_interfaces:
        print("Available interfaces:")
        for iface in get_if_list():
            print(f"  - {iface}")
        return

    stats = SnifferStats()
    handler = make_handler(args.show_payload, stats)

    if args.read:
        print(f"[*] Reading packets from {args.read} ...\n")
        packets = rdpcap(args.read)
        for pkt in packets:
            handler(pkt)
        print(stats.summary())
        return

    print("[*] Starting capture. Press Ctrl+C to stop.")
    print(f"    Interface : {args.interface or '(default)'}")
    print(f"    Filter    : {args.filter or '(none)'}")
    print(f"    Count     : {args.count or 'unlimited'}\n")

    captured = []

    def wrapped(pkt):
        captured.append(pkt)
        handler(pkt)

    try:
        sniff(
            iface=args.interface or None,
            filter=args.filter or None,
            prn=wrapped,
            count=args.count or 0,
            store=False,
        )
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("\n[!] Permission denied. Try running with sudo/administrator privileges.")
        sys.exit(1)
    except OSError as e:
        print(f"\n[!] OS error while sniffing: {e}")
        print("    Check that the interface name is correct (--list-interfaces) "
              "and that you have the right permissions/drivers (e.g. Npcap on Windows).")
        sys.exit(1)

    print(stats.summary())

    if args.output and captured:
        wrpcap(args.output, captured)
        print(f"\n[*] Saved {len(captured)} packets to {args.output}")


if __name__ == "__main__":
    main()
