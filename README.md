# NetLens

A lightweight, high-performance network packet analyser written in modern C++. NetLens captures live traffic from physical or virtual network interfaces using libpcap, filters packets with Berkeley Packet Filter (BPF) expressions, parses layer 3 and layer 4 headers, and writes the results to a structured JSON file.

---

## Features

- **Real-time capture.** Hooks directly into a network interface to inspect live data-link layer traffic as it arrives.
- **BPF filtering.** Accepts native Berkeley Packet Filter expressions for precise packet selection by port, host, protocol, or any combination thereof.
- **Protocol parsing.** Decodes IPv4 headers, handles TCP and UDP transport-layer fields, and extracts raw HTTP plaintext payloads where present.
- **Streaming JSON export.** Appends records incrementally to a file using nlohmann/json, keeping memory usage low during long capture sessions.
- **Graceful shutdown.** Installs a SIGINT handler so that pressing Ctrl+C breaks the capture loop cleanly, flushes the output file, and releases all resources.

---

## Architecture

```
         +------------------+
         | Network Interface|  (e.g. eth0, wlan0)
         +--------+---------+
                  |  pcap_loop
                  v
         +--------------------+
         |   PacketSniffer    | <-- BPF filter rules
         | (Layer 2/3/4 parser)|
         +--------+-----------+
                  |  std::function callback
                  v
         +------------------+
         |   PacketInfo     |  (normalised struct)
         +--------+---------+
                  |
                  v
         +------------------+
         |   JsonExporter   |
         +--------+---------+
                  |  appends JSON lines
                  v
         +------------------+
         |   output.json    |
         +------------------+
```

---

## Repository Structure

```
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

Then install the dependencies for your platform before building.

---

## Dependencies

A C++17-compatible compiler, CMake, `pkg-config`, and the development headers for libpcap and nlohmann-json are required.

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

libpcap requires privileged access to network hardware, so the binary must be run as root.

### Syntax

```bash
sudo ./build/packet_sniffer <interface> <output_file.json> "<filter_expression>"
```

### Arguments

| Argument | Description |
| --- | --- |
| `<interface>` | The network interface to capture on (e.g. `eth0`, `wlan0`, `lo`). |
| `<output_file.json>` | Path to the file where packet records will be written. |
| `"<filter_expression>"` | A BPF filter expression enclosed in quotes. |

### Examples

Capture all HTTP traffic on `eth0`:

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

To stop capture at any time, press Ctrl+C. The tool will print `Stopping capture...` and exit cleanly.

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
  "http": "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
}
```

### Field Reference

| Field | Type | Description |
| --- | --- | --- |
| `src_ip` | string | Source IPv4 address. |
| `dst_ip` | string | Destination IPv4 address. |
| `src_port` | integer | Source port at the transport layer. `0` if the protocol is neither TCP nor UDP. |
| `dst_port` | integer | Destination port at the transport layer. `0` if the protocol is neither TCP nor UDP. |
| `protocol` | integer | IANA IP protocol number (e.g. `6` for TCP, `17` for UDP). |
| `size` | integer | Total packet length on the wire, in bytes. |
| `http` | string | Raw HTTP ASCII payload, if present. This field is omitted when no HTTP data is detected. |
