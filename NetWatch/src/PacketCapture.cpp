#include "PacketCapture.h"

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#include <unistd.h>

PacketCapture::PacketCapture() {
    // AF_PACKET + SOCK_RAW + ETH_P_IP: receive all IPv4 frames on all interfaces.
    sock_fd_ = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    if (sock_fd_ < 0) {
        throw std::runtime_error(
            std::string("Failed to create raw socket: ") + std::strerror(errno) +
            "\nRun with: sudo ./netwatch  or  sudo setcap cap_net_raw+ep ./netwatch");
    }

    // 1-second receive timeout so the main loop can refresh stats periodically.
    struct timeval tv{};
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    if (setsockopt(sock_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        close(sock_fd_);
        throw std::runtime_error(
            std::string("Failed to set socket timeout: ") + std::strerror(errno));
    }
}

PacketCapture::~PacketCapture() {
    if (sock_fd_ >= 0) {
        close(sock_fd_);
    }
}

std::optional<Packet> PacketCapture::capture_one() {
    ssize_t n = recvfrom(sock_fd_, buffer_, BUF_SIZE, 0, nullptr, nullptr);
    if (n <= 0) {
        return std::nullopt;  // timeout or error
    }
    return parse(n);
}

std::optional<Packet> PacketCapture::parse(ssize_t bytes_received) const {
    const size_t len = static_cast<size_t>(bytes_received);

    // --- Ethernet header bounds check ---
    constexpr size_t ETH_HDR_LEN = sizeof(struct ethhdr);  // 14 bytes
    if (len < ETH_HDR_LEN) {
        return std::nullopt;
    }

    const auto* eth = reinterpret_cast<const struct ethhdr*>(buffer_);
    if (ntohs(eth->h_proto) != ETH_P_IP) {
        return std::nullopt;  // not IPv4
    }

    // --- IPv4 header bounds check ---
    constexpr size_t MIN_IP_HDR_LEN = 20;
    if (len < ETH_HDR_LEN + MIN_IP_HDR_LEN) {
        return std::nullopt;
    }

    const auto* ip = reinterpret_cast<const struct iphdr*>(buffer_ + ETH_HDR_LEN);

    // IHL (Internet Header Length) is in 4-byte words. Minimum is 5 (20 bytes).
    const size_t ip_hdr_len = static_cast<size_t>(ip->ihl) * 4;
    if (ip_hdr_len < MIN_IP_HDR_LEN || len < ETH_HDR_LEN + ip_hdr_len) {
        return std::nullopt;
    }

    Packet pkt;
    pkt.src_ip = ip_to_string(reinterpret_cast<const uint8_t*>(&ip->saddr));
    pkt.dst_ip = ip_to_string(reinterpret_cast<const uint8_t*>(&ip->daddr));
    pkt.size = ntohs(ip->tot_len);

    const size_t transport_offset = ETH_HDR_LEN + ip_hdr_len;

    if (ip->protocol == IPPROTO_TCP) {
        pkt.protocol = Protocol::TCP;
        // TCP header minimum is 20 bytes; only parse ports if enough data.
        if (len >= transport_offset + sizeof(struct tcphdr)) {
            const auto* tcp = reinterpret_cast<const struct tcphdr*>(
                buffer_ + transport_offset);
            pkt.src_port = ntohs(tcp->source);
            pkt.dst_port = ntohs(tcp->dest);
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        pkt.protocol = Protocol::UDP;
        // UDP header is 8 bytes.
        if (len >= transport_offset + sizeof(struct udphdr)) {
            const auto* udp = reinterpret_cast<const struct udphdr*>(
                buffer_ + transport_offset);
            pkt.src_port = ntohs(udp->source);
            pkt.dst_port = ntohs(udp->dest);
        }
    } else {
        pkt.protocol = Protocol::Other;
    }

    return pkt;
}

std::string PacketCapture::ip_to_string(const uint8_t* addr) {
    // Manual dotted-decimal to avoid inet_ntoa's static buffer.
    return std::to_string(addr[0]) + "." + std::to_string(addr[1]) + "." +
           std::to_string(addr[2]) + "." + std::to_string(addr[3]);
}
