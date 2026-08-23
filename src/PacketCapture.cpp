// NetWatch - Linux network monitoring implementation
#include "PacketCapture.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

PacketCapture::PacketCapture() {
  // AF_PACKET + SOCK_RAW + ETH_P_IP: receive all IPv4 frames on all interfaces.
  sock_fd_ = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
  if (sock_fd_ < 0) {
    throw std::runtime_error(std::string("Failed to create raw socket: ") +
                             std::strerror(errno) +
                             "\nRun with: sudo ./netwatch  or  sudo setcap "
                             "cap_net_raw+ep ./netwatch");
  }

  // 1-second receive timeout so the main loop can refresh stats periodically.
  struct timeval tv{};
  tv.tv_sec = 1;
  tv.tv_usec = 0;
  if (setsockopt(sock_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
    close(sock_fd_);
    throw std::runtime_error(std::string("Failed to set socket timeout: ") +
                             std::strerror(errno));
  }
}

PacketCapture::~PacketCapture() {
  if (sock_fd_ >= 0) {
    close(sock_fd_);
  }
}

// ISSUE 1: Proper recvfrom() error handling.
// Distinguish timeout (EAGAIN/EWOULDBLOCK), signal interruption (EINTR),
// and permanent socket errors instead of treating all errors as nullopt.
std::optional<Packet> PacketCapture::capture_one() {
  ssize_t n = recvfrom(sock_fd_, buffer_, BUF_SIZE, 0, nullptr, nullptr);
  if (n > 0) {
    return parse(n);
  }
  // n == -1: check errno to distinguish expected vs permanent errors.
  if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
    return std::nullopt; // expected timeout or interrupted — caller retries
  }
  throw std::runtime_error(std::string("recvfrom failed: ") +
                           std::strerror(errno));
}

std::optional<Packet> PacketCapture::parse(ssize_t bytes_received) const {
  const size_t len = static_cast<size_t>(bytes_received);

  // --- Ethernet header bounds check ---
  constexpr size_t ETH_HDR_LEN = sizeof(struct ethhdr); // 14 bytes
  if (len < ETH_HDR_LEN) {
    return std::nullopt;
  }

  struct ethhdr eth{};
  std::memcpy(&eth, buffer_, sizeof(eth));
  if (ntohs(eth.h_proto) != ETH_P_IP) {
    return std::nullopt; // not IPv4
  }

  // --- IPv4 header bounds check ---
  constexpr size_t MIN_IP_HDR_LEN = 20;
  if (len < ETH_HDR_LEN + MIN_IP_HDR_LEN) {
    return std::nullopt;
  }

  // ISSUE 2: memcpy into aligned local instead of reinterpret_cast.
  struct iphdr ip;
  std::memcpy(&ip, buffer_ + ETH_HDR_LEN, sizeof(ip));

  // IHL (Internet Header Length) is in 4-byte words. Minimum is 5 (20 bytes).
  const size_t ip_hdr_len = static_cast<size_t>(ip.ihl) * 4;
  if (ip_hdr_len < MIN_IP_HDR_LEN || len < ETH_HDR_LEN + ip_hdr_len) {
    return std::nullopt;
  }

  // ISSUE 3: Validate IPv4 total length before accepting the packet.
  const size_t ip_total_len = ntohs(ip.tot_len);
  if (ip_total_len < ip_hdr_len || ip_total_len > len - ETH_HDR_LEN) {
    return std::nullopt; // declared length inconsistent with received data
  }

  Packet pkt;
  pkt.src_ip = ip_to_string(reinterpret_cast<const uint8_t *>(&ip.saddr));
  pkt.dst_ip = ip_to_string(reinterpret_cast<const uint8_t *>(&ip.daddr));
  pkt.size = static_cast<uint32_t>(ip_total_len);

  const size_t transport_offset = ETH_HDR_LEN + ip_hdr_len;
  // Use ip_total_len (not raw buffer len) to bound transport-layer parsing.
  const size_t ip_payload_len = ip_total_len - ip_hdr_len;

  if (ip.protocol == IPPROTO_TCP) {
    pkt.protocol = Protocol::TCP;
    // TCP header minimum is 20 bytes; only parse ports if enough data.
    if (ip_payload_len >= sizeof(struct tcphdr) &&
        len >= transport_offset + sizeof(struct tcphdr)) {
      struct tcphdr tcp;
      std::memcpy(&tcp, buffer_ + transport_offset, sizeof(tcp));
      pkt.src_port = ntohs(tcp.source);
      pkt.dst_port = ntohs(tcp.dest);
    }
  } else if (ip.protocol == IPPROTO_UDP) {
    pkt.protocol = Protocol::UDP;
    // UDP header is 8 bytes.
    if (ip_payload_len >= sizeof(struct udphdr) &&
        len >= transport_offset + sizeof(struct udphdr)) {
      struct udphdr udp;
      std::memcpy(&udp, buffer_ + transport_offset, sizeof(udp));
      pkt.src_port = ntohs(udp.source);
      pkt.dst_port = ntohs(udp.dest);
    }
  } else {
    pkt.protocol = Protocol::Other;
  }

  return pkt;
}

std::string PacketCapture::ip_to_string(const uint8_t *addr) {
  // Manual dotted-decimal to avoid inet_ntoa's static buffer.
  return std::to_string(addr[0]) + "." + std::to_string(addr[1]) + "." +
         std::to_string(addr[2]) + "." + std::to_string(addr[3]);
}
