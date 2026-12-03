# NetLens

A lightweight network packet analyser written in C++17. NetLens captures live traffic from physical or virtual network interfaces using `libpcap`, filters packets with Berkeley Packet Filter (BPF) expressions, validates Ethernet, IPv4, TCP, and UDP header bounds, formats IPv4 addresses via `inet_ntop`, prints periodic status logs and end-of-run metrics, and streams UTF-8-safe JSON Lines records using `nlohmann/json`.

---

## Features

* **Real-time capture.** Opens a network interface in promiscuous mode (`pcap_open_live`) and processes packets continuously through `pcap_loop`.
* **BPF filtering.** Compiles and installs native Berkeley Packet Filter expressions when a non-empty filter is supplied to narrow traffic by host, port, protocol, or compound rules.
* **Bounds-checked protocol parsing.** Strips a 14-byte Ethernet header, validates IPv4 header length, total length, and captured byte bounds, reads TCP and UDP source/destination ports, and extracts TCP payload bytes when present.
* **UTF-8 safe streaming JSON export.** Appends one JSON record per packet incrementally via `JsonExporter` and sanitizes invalid UTF-8 payload bytes as `\xHH` escape sequences to prevent serialization errors while keeping memory usage low.
* **Signal handling & telemetry.** Registers `SIGINT` and `SIGTERM` handlers to call `pcap_breakloop`, flushes the output stream, and reports capture duration, packet rate (PPS), byte/bit throughput, and protocol counts.

---

## Architecture

```
         +------------------+
         | Network Interface|  (e.g. eth0, wlan0)
         +--------+---------+
                  |  pcap_open_live / pcap_loop
                  v
         +--------------------+
         |   PacketSniffer    | <-- BPF filter rules
         | (Bounds-checked    |
         |  Eth/IPv4/TCP/UDP) |
         +--------+-----------+
                  |  PacketCallback (PacketInfo)
                  v
         +------------------+
         |     main.cpp     |  (CaptureStats & periodic stdout)
         +----+--------+----+
              |        |
              v        v
     +------------------+   +------------------+
     |   JsonExporter   |   | Capture Metrics  |
     | (UTF-8 sanitize) |   | Summary (stdout) |
     +--------+---------+   +------------------+
              |  appends JSON lines + flush
              v
     +------------------+
     |   output.json    |
     +------------------+

```

---

## Repository Structure

```text
netlens/
├── CMakeLists.txt
├── README.md
└── src/
    ├── JsonExporter.cpp
    ├── JsonExporter.h
    ├── PacketSniffer.cpp
    ├── PacketSniffer.h
    └── main.cpp

```

---

## Getting Started

Clone the repository and enter the project directory:

```bash
git clone https://github.com/localopensource/netlens.git
cd netlens

```

Install the dependencies for your platform before building.

---

## Dependencies

A C++17-compatible compiler, CMake, `pkg-config`, and development headers for `libpcap` and `nlohmann-json` are required.

### Ubuntu / Debian

```bash
sudo apt-get update
sudo apt-get install build-essential cmake pkg-config libpcap-dev nlohmann-json3-dev

```

### macOS

```bash
brew install cmake pkgconfig libpcap nlohmann-json

```

---

## Building

The project uses a standard CMake build pipeline.

### 1. Configure

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release

```

### 2. Compile

```bash
cmake --build build

```

This produces an optimised binary named `packet_sniffer` in the `build/` directory.

---

## Usage

`libpcap` requires privileged access to network hardware, so the binary must be run as root (or with `CAP_NET_RAW`).

### Syntax

```bash
sudo ./build/packet_sniffer <interface> <output_file.json> "<filter_expression>"

```

### Arguments

| Argument | Description |
| --- | --- |
| `<interface>` | The network interface to capture on (e.g. `eth0`, `wlan0`, `lo`). |
| `<output_file.json>` | Path to the file where packet records will be appended (`std::ios::out | std::ios::app`). |
| `"<filter_expression>"` | A BPF filter expression enclosed in quotes (pass `""` to capture without compiling a filter). |

### Examples

Capture TCP port 80 traffic on `eth0`:

```bash
sudo ./build/packet_sniffer eth0 http_logs.json "tcp port 80"

```

Capture UDP traffic on a wireless interface:

```bash
sudo ./build/packet_sniffer wlan0 udp_logs.json "udp"

```

Capture a mix of protocols simultaneously:

```bash
sudo ./build/packet_sniffer eth0 network_mix.json "tcp or udp or icmp"

```

During execution, `main.cpp` prints a status line for packet 1 and every 50th packet after (`1, 51, 101, ...`). Press `Ctrl+C` (`SIGINT`) or send `SIGTERM` to break the capture loop, flush the output file, and print the **Capture Metrics Summary** (duration, packets captured, total bytes/MB, PPS, MB/s, Mbps, and TCP/UDP/ICMP/Other counts).

---

## Sample Benchmark Run

Sample capture on `eth0` with filter `"tcp or udp or icmp"` over a `6.38 s` run:

| Metric | Value |
| --- | --- |
| **Duration** | `6.38 s` |
| **Packets Captured** | `1178` |
| **Total Volume** | `6.14 MB` |
| **Packet Rate** | `278.67 PPS` |
| **Throughput** | `0.96 MB/s` (`8.07 Mbps`) |

---

## Output Format

Records are written in JSON Lines format: one valid JSON object per line. This makes the output straightforward to process with standard stream parsers or Python scripts.

### Example Record

```json
{
  "src_ip": "192.168.1.50",
  "dst_ip": "142.250.190.46",
  "src_port": 53214,
  "dst_port": 80,
  "protocol": 6,
  "size": 74,
  "payload": "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
}

```

### Field Reference

| Field | Type | Description |
| --- | --- | --- |
| `src_ip` | string | Source IPv4 address formatted via `inet_ntop`. |
| `dst_ip` | string | Destination IPv4 address formatted via `inet_ntop`. |
| `src_port` | integer | Source TCP or UDP port in host byte order. `0` if the protocol is neither TCP nor UDP. |
| `dst_port` | integer | Destination TCP or UDP port in host byte order. `0` if the protocol is neither TCP nor UDP. |
| `protocol` | integer | IPv4 protocol number (`ip_hdr->ip_p`, e.g. `1` for ICMP, `6` for TCP, `17` for UDP). |
| `size` | integer | Total captured packet length on the wire (`header->len`), in bytes. |
| `payload` | string | Extracted TCP payload bytes, sanitized to valid UTF-8 with invalid bytes formatted as `\xHH`. Omitted when no TCP payload is present. |
