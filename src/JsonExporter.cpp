#include "JsonExporter.h"
#include <cstdio>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace {
std::string sanitizeForJson(const std::string& raw) {
    std::string safe;
    safe.reserve(raw.size());

    size_t i = 0;
    while (i < raw.size()) {
        unsigned char c = static_cast<unsigned char>(raw[i]);

        if (c < 0x80) {
            safe.push_back(static_cast<char>(c));
            ++i;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < raw.size()) {
            unsigned char c1 = static_cast<unsigned char>(raw[i + 1]);
            if ((c1 & 0xC0) == 0x80 && c >= 0xC2) {
                safe.append(raw, i, 2);
                i += 2;
                continue;
            }
            char buf[5];
            std::snprintf(buf, sizeof(buf), "\\x%02X", c);
            safe += buf;
            ++i;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < raw.size()) {
            unsigned char c1 = static_cast<unsigned char>(raw[i + 1]);
            unsigned char c2 = static_cast<unsigned char>(raw[i + 2]);
            bool valid = ((c1 & 0xC0) == 0x80) && ((c2 & 0xC0) == 0x80) &&
                         !(c == 0xE0 && c1 < 0xA0) &&
                         !(c == 0xED && c1 >= 0xA0);
            if (valid) {
                safe.append(raw, i, 3);
                i += 3;
                continue;
            }
            char buf[5];
            std::snprintf(buf, sizeof(buf), "\\x%02X", c);
            safe += buf;
            ++i;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < raw.size()) {
            unsigned char c1 = static_cast<unsigned char>(raw[i + 1]);
            unsigned char c2 = static_cast<unsigned char>(raw[i + 2]);
            unsigned char c3 = static_cast<unsigned char>(raw[i + 3]);
            bool valid = ((c1 & 0xC0) == 0x80) && ((c2 & 0xC0) == 0x80) && ((c3 & 0xC0) == 0x80) &&
                         !(c == 0xF0 && c1 < 0x90) &&
                         !(c == 0xF4 && c1 > 0x8F) && (c <= 0xF4);
            if (valid) {
                safe.append(raw, i, 4);
                i += 4;
                continue;
            }
            char buf[5];
            std::snprintf(buf, sizeof(buf), "\\x%02X", c);
            safe += buf;
            ++i;
        } else {
            char buf[5];
            std::snprintf(buf, sizeof(buf), "\\x%02X", c);
            safe += buf;
            ++i;
        }
    }

    return safe;
}
} // namespace

JsonExporter::JsonExporter(const std::string& filename)
    : ofs_(filename, std::ios::out | std::ios::app) {}

JsonExporter::~JsonExporter() {
    flush();
}

bool JsonExporter::isOpen() const {
    return ofs_.is_open();
}

void JsonExporter::exportPacket(const PacketInfo& info) {
    if (!ofs_.is_open()) {
        return;
    }

    json j = {
        {"src_ip", info.src_ip},
        {"dst_ip", info.dst_ip},
        {"src_port", info.src_port},
        {"dst_port", info.dst_port},
        {"size", info.size},
        {"protocol", info.protocol}
    };

    if (!info.http_data.empty()) {
        j["payload"] = sanitizeForJson(info.http_data);
    }

    ofs_ << j.dump() << '\n';
}

void JsonExporter::flush() {
    if (ofs_.is_open()) {
        ofs_.flush();
    }
}
