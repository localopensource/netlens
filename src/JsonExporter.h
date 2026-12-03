#pragma once
#include "PacketSniffer.h"
#include <fstream>
#include <string>

class JsonExporter {
public:
    explicit JsonExporter(const std::string& filename);
    ~JsonExporter();

    JsonExporter(const JsonExporter&) = delete;
    JsonExporter& operator=(const JsonExporter&) = delete;

    bool isOpen() const;
    void exportPacket(const PacketInfo& info);
    void flush();

private:
    std::ofstream ofs_;
};
