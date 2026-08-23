#ifndef PACKET_H
#define PACKET_H

#include <cstdint>
#include <string>

enum class Protocol : uint8_t {
    TCP,
    UDP,
    Other
};

struct Packet {
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    Protocol protocol = Protocol::Other;
    uint32_t size = 0;  // total captured bytes (from IP header)
};

#endif // PACKET_H
