#include "Statistics.h"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

void Statistics::update(const Packet& pkt) {
    total_packets_++;
    total_bytes_ += pkt.size;

    switch (pkt.protocol) {
        case Protocol::TCP:
            tcp_packets_++;
            tcp_bytes_ += pkt.size;
            break;
        case Protocol::UDP:
            udp_packets_++;
            udp_bytes_ += pkt.size;
            break;
        default:
            break;
    }

    // Track endpoint pair (only for TCP/UDP where ports are meaningful).
    if (pkt.protocol == Protocol::TCP || pkt.protocol == Protocol::UDP) {
        std::string key = pkt.src_ip + ":" + std::to_string(pkt.src_port) +
                          " -> " +
                          pkt.dst_ip + ":" + std::to_string(pkt.dst_port);
        endpoint_counts_[key]++;
    }
}

void Statistics::display() const {
    // Clear terminal and move cursor to top.
    std::cout << "\033[2J\033[H";

    std::cout << "=== NetWatch ===\n\n";

    std::cout << "Packets captured : " << total_packets_ << "\n";
    std::cout << "TCP packets      : " << tcp_packets_ << "\n";
    std::cout << "UDP packets      : " << udp_packets_ << "\n";
    std::cout << "Total bytes      : " << format_bytes(total_bytes_) << "\n\n";

    if (total_packets_ > 0) {
        double tcp_pct = 100.0 * tcp_packets_ / total_packets_;
        double udp_pct = 100.0 * udp_packets_ / total_packets_;
        double other_pct = 100.0 - tcp_pct - udp_pct;

        std::cout << std::fixed << std::setprecision(2);
        std::cout << "TCP   : " << tcp_pct << "%\n";
        std::cout << "UDP   : " << udp_pct << "%\n";
        if (other_pct > 0.01) {
            std::cout << "Other : " << other_pct << "%\n";
        }
    }

    // Top 5 endpoints by packet count.
    if (!endpoint_counts_.empty()) {
        std::cout << "\n--- Top Endpoints ---\n";

        // Partial sort: extract top 5 without sorting the entire map.
        std::vector<std::pair<std::string, uint64_t>> entries(
            endpoint_counts_.begin(), endpoint_counts_.end());

        size_t top_n = std::min<size_t>(5, entries.size());
        std::partial_sort(entries.begin(), entries.begin() + top_n, entries.end(),
            [](const auto& a, const auto& b) { return a.second > b.second; });

        for (size_t i = 0; i < top_n; ++i) {
            std::cout << entries[i].first << "  (" << entries[i].second << " pkts)\n";
        }
    }

    std::cout << "\nPress Ctrl+C to stop.\n";
    std::cout << std::flush;
}

std::string Statistics::format_bytes(uint64_t bytes) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);

    if (bytes >= 1'073'741'824) {
        oss << static_cast<double>(bytes) / 1'073'741'824 << " GB";
    } else if (bytes >= 1'048'576) {
        oss << static_cast<double>(bytes) / 1'048'576 << " MB";
    } else if (bytes >= 1024) {
        oss << static_cast<double>(bytes) / 1024 << " KB";
    } else {
        oss << bytes << " B";
    }
    return oss.str();
}
