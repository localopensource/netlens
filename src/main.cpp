#include "JsonExporter.h"
#include "PacketSniffer.h"
#include <atomic>
#include <chrono>
#include <csignal>
#include <iomanip>
#include <iostream>
#include <string>

namespace {
PacketSniffer* g_sniffer = nullptr;

void signalHandler(int) {
    if (g_sniffer) {
        g_sniffer->stopCapture();
    }
}

struct CaptureStats {
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t icmp_packets = 0;
    uint64_t other_packets = 0;
};
} // namespace

int main(int argc, char* argv[]) {
    if (argc < 4) {
        std::cerr << "Usage: " << argv[0] << " <interface> <output.json> <filter>\n"
                  << "Example filter: \"tcp or udp or icmp\"\n";
        return 1;
    }

    const std::string interface = argv[1];
    const std::string output_file = argv[2];
    const std::string filter = argv[3];

    JsonExporter exporter(output_file);
    if (!exporter.isOpen()) {
        std::cerr << "Failed to open output file: " << output_file << '\n';
        return 1;
    }

    PacketSniffer sniffer(interface, filter);
    CaptureStats stats;
    bool timer_started = false;
    std::chrono::steady_clock::time_point start_time;

    sniffer.setPacketHandler([&](const PacketInfo& info) {
        if (!timer_started) {
            start_time = std::chrono::steady_clock::now();
            timer_started = true;
        }

        ++stats.total_packets;
        stats.total_bytes += info.size;

        switch (info.protocol) {
            case 6:  ++stats.tcp_packets; break;
            case 17: ++stats.udp_packets; break;
            case 1:  ++stats.icmp_packets; break;
            default: ++stats.other_packets; break;
        }

        if (stats.total_packets % 50 == 1) {
            std::cout << "Src IP: " << info.src_ip
                      << " | Dst IP: " << info.dst_ip
                      << " | Proto: " << static_cast<int>(info.protocol)
                      << " | Size: " << info.size << '\n';
        }

        exporter.exportPacket(info);
    });

    g_sniffer = &sniffer;
    std::signal(SIGINT, signalHandler);
    std::signal(SIGTERM, signalHandler);

    if (!sniffer.startCapture()) {
        exporter.flush();
        std::cerr << "Failed to start packet capture.\n";
        return 1;
    }

    auto end_time = std::chrono::steady_clock::now();
    exporter.flush();

    double elapsed_sec = 0.0;
    if (timer_started) {
        elapsed_sec = std::chrono::duration<double>(end_time - start_time).count();
    }

    double pps = (elapsed_sec > 0.0)
        ? static_cast<double>(stats.total_packets) / elapsed_sec
        : 0.0;
    double mb_per_sec = (elapsed_sec > 0.0)
        ? (static_cast<double>(stats.total_bytes) / (1024.0 * 1024.0)) / elapsed_sec
        : 0.0;
    double mbps = (elapsed_sec > 0.0)
        ? (static_cast<double>(stats.total_bytes) * 8.0 / 1e6) / elapsed_sec
        : 0.0;

    std::cout << "\n=== Capture Metrics Summary ===\n"
              << std::fixed << std::setprecision(2)
              << "Duration:         " << elapsed_sec << " s\n"
              << "Packets Captured: " << stats.total_packets << '\n'
              << "Total Bytes:      " << stats.total_bytes << " bytes ("
              << (static_cast<double>(stats.total_bytes) / (1024.0 * 1024.0)) << " MB)\n"
              << "Packet Rate:      " << pps << " PPS\n"
              << "Throughput:       " << mb_per_sec << " MB/s (" << mbps << " Mbps)\n"
              << "Protocols:        TCP=" << stats.tcp_packets
              << " | UDP=" << stats.udp_packets
              << " | ICMP=" << stats.icmp_packets
              << " | Other=" << stats.other_packets << '\n';

    return 0;
}
