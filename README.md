<img width="900" height="506" alt="demo" src="https://github.com/user-attachments/assets/9ecc19f5-aa84-4df2-9add-9d763a4afc2a" />
# Linux Packet Builder

A graphical **packet crafting tool for Linux**, built with Python, Scapy and PyQt5.
Build a packet layer by layer, edit any field, inspect the raw bytes, and send it on the wire.
Think of it as a Linux-native alternative to the Windows-only Colasoft Packet Builder.

![Screenshot](docs/screenshot.png)

> **Why this exists:** while studying *Scanning & Enumeration* for the CEH (Certified Ethical
> Hacker) syllabus, the lab tooling assumed Windows. I use Ubuntu, so I built my own packet
> builder to see exactly how packets and TCP flags behave at the byte level.

> This project is independent. It is inspired by Colasoft Packet Builder and is **not affiliated
> with or endorsed by Colasoft**.

---

## Features

| Area | What it does |
|---|---|
| **Packet list** | Build a list of packets. Copy, delete, reorder, rename, and set a per-packet delta time (ms). |
| **Templates** | ARP Request/Reply, ICMP Echo, TCP SYN, TCP HTTP GET, UDP, DNS Query, IPv6 ICMPv6 Echo, raw Ethernet frame. |
| **Decode Editor** | Tree view of every layer (Ethernet, IP, TCP, ...). Double-click a value to edit it. Accepts decimal, `0x` hex, flag letters (`SA`, `FPU`) and enum names. |
| **Hex Editor** | Raw bytes with offsets and ASCII. Edit and press *Apply Hex* to re-decode. |
| **Auto checksum** | Lengths and checksums recalculate when you edit. Turn it off to craft deliberately malformed packets. A *Checksum* button fixes them on demand. |
| **Import / Export** | Read and write `.pcap` files (open them in Wireshark). |
| **Send** | Send selected or all packets on a chosen interface, with a loop count and either per-packet delta times or a fixed interval. Runs in a background thread with a Stop button. |
| **Permissions handled for you** | If raw-socket rights are missing, the app offers to restart itself with administrator rights (via `pkexec`) and keeps your packet list. |
| **Loopback aware** | Packets addressed to `127.x.x.x` are sent on `lo` automatically. |

## Requirements

- Linux (developed and tested on Ubuntu)
- Python 3.9+
- `PyQt5` and `scapy` (see `requirements.txt`)

## Installation

```bash
# System libraries Qt needs on Ubuntu/Debian
sudo apt update
sudo apt install -y python3-venv libxcb-xinerama0 libxcb-cursor0 libxkbcommon-x11-0 \
    libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0

# Get the code
git clone https://github.com/ragvlad1606v/linux-packet-builder.git
cd linux-packet-builder

# Create an isolated environment and install dependencies
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Running

```bash
python3 packet_builder.py
```

You do **not** need root to build, edit, import or export packets. Only **Send** needs
raw-socket permission. When you click *Send...* without it, the app asks whether to restart with
administrator rights (a normal password prompt appears) and reopens with your packets intact.

**Alternative: no password prompt.** Give a private copy of your venv's Python the raw-socket
capability once:

```bash
cd venv/bin
cp --remove-destination "$(readlink -f python3)" python-cap
sudo setcap cap_net_raw,cap_net_admin=eip python-cap
./python-cap ../../packet_builder.py
```

## Quick start: see your first packet on the wire

1. Click **Add > ICMP Echo Request**.
2. In the Decode Editor, change IP `dst` to `127.0.0.1`.
3. In another terminal, run: `sudo tcpdump -i lo -n icmp`
4. Click **Send...**, tick the authorisation box, and press **Send**.
5. The echo request (and your machine's reply) appear in `tcpdump`.

## Learning exercises (scanning and enumeration)

Run these **only against machines you own**, such as your own VMs or a lab like Metasploitable.

- **TCP flag probes.** Add a *TCP SYN* template and change `flags` to `F` (FIN), an empty value
  (NULL) or `FPU` (Xmas). Send it to a lab host and watch the reply in Wireshark. Compare with
  `nmap -sF`, `-sN` and `-sX`.
- **Open vs closed port.** Send a SYN to an open port and a closed one. Compare SYN/ACK with RST.
- **Bad checksums.** Untick *Auto checksum/length*, set a wrong TCP checksum, and see whether the
  target responds.
- **ARP.** Send an *ARP Request* on your LAN and read the reply.
- **Replay.** Import a `.pcap`, change one field, and send it again.

## How it works

- **Scapy** builds, dissects and sends the packets.
- Every edit follows one cycle: *dissect the packet from its bytes, change the field, clear the
  auto-computed fields (checksums and lengths), rebuild.* That is why changing an IP address also
  fixes the TCP checksum.
- The packet list is the single source of truth. The table, decode tree and hex editor are views
  of it.
- Sending runs in a `QThread` so the window never freezes. It reports progress through Qt signals.

## Safety and legal notice

This tool can send arbitrary network traffic. **Only use it on networks and systems you own or
have explicit written permission to test.** Unauthorised scanning or packet injection may be illegal
in your country. Built-in safeguards: an authorisation checkbox before every send, a loop cap
of 100,000, and a 1 ms minimum gap between packets. The author accepts no liability for misuse.

## Project structure

```
linux-packet-builder/
├── packet_builder.py   # the whole application
├── requirements.txt
├── docs/screenshot.png
├── LICENSE
└── README.md
```

## Roadmap

- [ ] Editable nested fields (for example the DNS question name)
- [ ] Packet capture tab (`sniff()`) with a live decode view
- [ ] Save and load whole projects
- [ ] Protocol filter for the packet list
- [ ] More templates (SNMP, NTP, LDAP, SMB) for enumeration practice
- [ ] Automated tests

## Contributing

Issues and pull requests are welcome. For larger<img width="900" height="506" alt="demo" src="https://github.com/user-attachments/assets/c5b36e4b-f6cb-4044-a325-5a9a4e3ffa84" />
 changes, please open an issue first.

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgements

- [Scapy](https://scapy.net/) for the packet engine
- [PyQt5](https://riverbankcomputing.com/software/pyqt/) for the GUI
