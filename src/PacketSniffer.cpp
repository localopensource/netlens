#include "PacketSniffer.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <iostream>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

PacketSniffer::PacketSniffer(const std::string& interface, const std::string& filter)
    : interface_(interface), filter_(filter) {}

PacketSniffer::~PacketSniffer() {
    stopCapture();
}

void PacketSniffer::setPacketHandler(PacketCallback handler) {
    packet_handler_ = std::move(handler);
}

bool PacketSniffer::startCapture() {
    char errbuf[PCAP_ERRBUF_SIZE]{};
    handle_ = pcap_open_live(interface_.c_str(), 65535, 1, 250, errbuf);
    if (handle_ == nullptr) {
        std::cerr << "Couldn't open device " << interface_ << ": " << errbuf << '\n';
        return false;
    }

    if (!filter_.empty()) {
        if (pcap_compile(handle_, &fp_, filter_.c_str(), 1, PCAP_NETMASK_UNKNOWN) == -1) {
            std::cerr << "Couldn't parse filter \"" << filter_ << "\": " << pcap_geterr(handle_) << '\n';
            stopCapture();
            return false;
        }
        filter_compiled_ = true;

        if (pcap_setfilter(handle_, &fp_) == -1) {
            std::cerr << "Couldn't install filter \"" << filter_ << "\": " << pcap_geterr(handle_) << '\n';
            stopCapture();
            return false;
        }
    }

    int rc = pcap_loop(handle_, -1, pcapCallback, reinterpret_cast<u_char*>(this));
    if (rc == -1) {
        std::cerr << "Error during packet capture: " << pcap_geterr(handle_) << '\n';
        return false;
    }

    return true;
}

void PacketSniffer::stopCapture() {
    if (handle_) {
        pcap_breakloop(handle_);
        if (filter_compiled_) {
            pcap_freecode(&fp_);
            filter_compiled_ = false;
        }
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

void PacketSniffer::pcapCallback(u_char* args, const struct pcap_pkthdr* header, const u_char* packet) {
    auto* sniffer = reinterpret_cast<PacketSniffer*>(args);
    if (!sniffer || !sniffer->packet_handler_ || !header || !packet) {
        return;
    }

    constexpr uint32_t kEthernetHeaderLen = 14;
    if (header->caplen < kEthernetHeaderLen) {
        return;
    }

    const u_char* ip_packet = packet + kEthernetHeaderLen;
    uint32_t cap_ip_len = header->caplen - kEthernetHeaderLen;

    if (cap_ip_len < sizeof(struct ip)) {
        return;
    }

    const auto* ip_hdr = reinterpret_cast<const struct ip*>(ip_packet);
    if (ip_hdr->ip_v != 4) {
        return;
    }

    uint32_t ip_header_len = static_cast<uint32_t>(ip_hdr->ip_hl) * 4;
    if (ip_header_len < sizeof(struct ip) || cap_ip_len < ip_header_len) {
        return;
    }

    uint16_t ip_total_len = ntohs(ip_hdr->ip_len);
    uint32_t effective_ip_len = cap_ip_len;
    if (ip_total_len >= ip_header_len && ip_total_len < effective_ip_len) {
        effective_ip_len = ip_total_len;
    }

    char src_buf[INET_ADDRSTRLEN]{};
    char dst_buf[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, &ip_hdr->ip_src, src_buf, sizeof(src_buf)) ||
        !inet_ntop(AF_INET, &ip_hdr->ip_dst, dst_buf, sizeof(dst_buf))) {
        return;
    }

    PacketInfo info;
    info.src_ip = src_buf;
    info.dst_ip = dst_buf;
    info.protocol = ip_hdr->ip_p;
    info.size = header->len;

    if (ip_hdr->ip_p == IPPROTO_TCP) {
        if (effective_ip_len >= ip_header_len + sizeof(struct tcphdr)) {
            const auto* tcp_hdr = reinterpret_cast<const struct tcphdr*>(ip_packet + ip_header_len);
            info.src_port = ntohs(tcp_hdr->th_sport);
            info.dst_port = ntohs(tcp_hdr->th_dport);

            uint32_t tcp_header_len = static_cast<uint32_t>(tcp_hdr->th_off) * 4;
            uint32_t payload_offset = ip_header_len + tcp_header_len;
            if (tcp_header_len >= sizeof(struct tcphdr) && effective_ip_len > payload_offset) {
                uint32_t payload_len = effective_ip_len - payload_offset;
                const auto* payload_ptr = reinterpret_cast<const char*>(ip_packet + payload_offset);
                info.http_data.assign(payload_ptr, payload_len);
            }
        }
    } else if (ip_hdr->ip_p == IPPROTO_UDP) {
        if (effective_ip_len >= ip_header_len + sizeof(struct udphdr)) {
            const auto* udp_hdr = reinterpret_cast<const struct udphdr*>(ip_packet + ip_header_len);
            info.src_port = ntohs(udp_hdr->uh_sport);
            info.dst_port = ntohs(udp_hdr->uh_dport);
        }
    }

    sniffer->packet_handler_(info);
}
