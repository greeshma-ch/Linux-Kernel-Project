#ifndef PACKET_CAPTURE_H
#define PACKET_CAPTURE_H

#include "Packet.h"
#include <optional>
#include <cstdint>

// RAII wrapper around an AF_PACKET raw socket.
// Captures IPv4 packets and parses Ethernet/IP/TCP/UDP headers with bounds checks.
class PacketCapture {
public:
    PacketCapture();
    ~PacketCapture();

    // Non-copyable (owns a file descriptor)
    PacketCapture(const PacketCapture&) = delete;
    PacketCapture& operator=(const PacketCapture&) = delete;

    // Attempt to read one packet. Returns std::nullopt on timeout or non-IPv4.
    std::optional<Packet> capture_one();

private:
    int sock_fd_ = -1;
    static constexpr size_t BUF_SIZE = 65536;
    uint8_t buffer_[BUF_SIZE];

    // Parse raw buffer into a Packet. Returns nullopt if malformed or not TCP/UDP.
    std::optional<Packet> parse(ssize_t bytes_received) const;

    // Convert 4 bytes to dotted-decimal string.
    static std::string ip_to_string(const uint8_t* addr);
};

#endif // PACKET_CAPTURE_H
