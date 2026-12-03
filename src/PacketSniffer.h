#pragma once
#include <cstdint>
#include <functional>
#include <pcap/pcap.h>
#include <string>

struct PacketInfo {
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint32_t size = 0;
    uint8_t protocol = 0;
    std::string http_data;
};

class PacketSniffer {
public:
    using PacketCallback = std::function<void(const PacketInfo&)>;

    PacketSniffer(const std::string& interface, const std::string& filter);
    ~PacketSniffer();

    PacketSniffer(const PacketSniffer&) = delete;
    PacketSniffer& operator=(const PacketSniffer&) = delete;

    bool startCapture();
    void stopCapture();

    void setPacketHandler(PacketCallback handler);

private:
    std::string interface_;
    std::string filter_;
    pcap_t* handle_ = nullptr;
    bpf_program fp_{};
    bool filter_compiled_ = false;
    PacketCallback packet_handler_;

    static void pcapCallback(u_char* args, const struct pcap_pkthdr* header, const u_char* packet);
};
