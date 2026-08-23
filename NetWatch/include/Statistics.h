#ifndef STATISTICS_H
#define STATISTICS_H

#include "Packet.h"
#include <cstdint>
#include <string>
#include <unordered_map>

// Accumulates packet/byte counts and tracks top endpoints.
class Statistics {
public:
    void update(const Packet& pkt);
    void display() const;

private:
    uint64_t total_packets_ = 0;
    uint64_t tcp_packets_ = 0;
    uint64_t udp_packets_ = 0;
    uint64_t total_bytes_ = 0;
    uint64_t tcp_bytes_ = 0;
    uint64_t udp_bytes_ = 0;

    // Key: "src_ip:src_port -> dst_ip:dst_port", Value: packet count
    std::unordered_map<std::string, uint64_t> endpoint_counts_;

    // Format byte count as human-readable string (B, KB, MB, GB).
    static std::string format_bytes(uint64_t bytes);
};

#endif // STATISTICS_H
