# Basic Network Sniffer

A small educational packet-capture tool built on [Scapy](https://scapy.net/). It sniffs
live traffic (or reads a saved `.pcap`) and prints out source/destination IPs,
ports, protocol, packet size, and — optionally — a hex/ASCII preview of the payload.

## ⚠️ Legal & Ethical Notice

Only capture traffic on networks and devices **you own or have explicit written
permission to monitor** (e.g., your own home lab or a course-provided VM).
Sniffing traffic on networks you don't control is illegal in most places and a
violation of most Terms of Service, even if the tool itself is "just for learning."

## Setup

```bash
python3 -m venv venv
source venv/bin/activate      # venv\Scripts\activate on Windows
pip install scapy
```

Windows users also need [Npcap](https://npcap.com) installed (check "WinPcap
API-compatible mode" during install) since Scapy relies on it for raw capture.

Live capture needs elevated privileges because it opens a raw socket:

```bash
sudo python3 sniffer.py -i eth0        # Linux/macOS
# or run an Administrator terminal on Windows
```

## Usage

```bash
# See what interfaces are available
sudo python3 sniffer.py --list-interfaces

# Capture 50 packets on eth0
sudo python3 sniffer.py -i eth0 -c 50

# Only TCP traffic, with payload preview, saved to a pcap for Wireshark
sudo python3 sniffer.py -i eth0 -f "tcp" --show-payload -o capture.pcap

# Analyze a previously captured file instead of live sniffing
python3 sniffer.py --read capture.pcap
```

The `-f/--filter` flag accepts standard **BPF filter syntax** (the same language
tcpdump/Wireshark capture filters use), e.g.:

| Filter                  | Meaning                          |
|--------------------------|-----------------------------------|
| `tcp`                    | TCP packets only                  |
| `udp port 53`             | DNS traffic                       |
| `host 192.168.1.10`       | Traffic to/from one IP            |
| `tcp port 80 or tcp port 443` | Web traffic (HTTP/HTTPS)     |
| `icmp`                    | Ping/traceroute traffic           |

## What you'll see

```
[14:02:11.523] TCP      192.168.1.15    -> 142.250.premise    51342 -> 443    74B  flags=S
[14:02:11.611] TCP      142.250.premise -> 192.168.1.15        443 -> 51342   74B  flags=SA
[14:02:12.004] UDP      192.168.1.15    -> 192.168.1.1         53210 -> 53    62B
[14:02:12.030] ARP      192.168.1.1     -> 192.168.1.15        who-has 192.168.1.15? tell 192.168.1.1
```

## A quick refresher on what you're looking at

- **Ethernet (Layer 2)** — frames addressed by MAC address, only relevant on
  your local segment.
- **IP (Layer 3)** — routes packets between networks using IP addresses
  (source/destination). This script reads both IPv4 and IPv6.
- **TCP** — connection-oriented (handshake via SYN/SYN-ACK/ACK flags,
  visible in the `flags=` field), used for HTTP(S), SSH, etc. Reliable,
  ordered delivery.
- **UDP** — connectionless, no handshake, used for DNS, video/voice
  streaming, etc. Faster but no delivery guarantees.
- **ICMP** — control/diagnostic messages (ping, "destination unreachable",
  traceroute hops).
- **ARP** — resolves an IP address to a MAC address on the local network
  segment (operates below IP).

If most payloads you capture look encrypted/unreadable, that's expected and a
good thing — modern web traffic (HTTPS/TLS) intentionally hides payload
contents from anyone sniffing the wire. You'll see cleartext payloads on
plain HTTP or unencrypted protocols like classic FTP/Telnet if you set up a
lab to generate that traffic.

## Extending it

Ideas if you want to go further:
- Add a `--dns` flag to specifically decode and print DNS queries/responses
- Track and print top talkers (most active src/dst IP pairs) at exit
- Write matched packets straight into separate pcap files per protocol
- Add colorized output (e.g. with `colorama`) for readability
