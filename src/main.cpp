// NetWatch — Lightweight Linux network monitor
// Captures IPv4 packets via AF_PACKET raw socket and displays TCP/UDP statistics.

#include "PacketCapture.h"
#include "Statistics.h"

#include <atomic>
#include <csignal>
#include <iostream>

// Atomic flag: signal handler requests shutdown, main loop checks it.
static std::atomic<bool> running{true};

static void signal_handler(int /*signum*/) {
    running.store(false);
}

int main() {
    // Install signal handlers for graceful termination.
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    try {
        PacketCapture capture;
        Statistics stats;

        std::cout << "NetWatch started. Listening for packets...\n" << std::flush;

        while (running.load()) {
            auto pkt = capture.capture_one();

            if (pkt.has_value()) {
                stats.update(pkt.value());
            }

            // Display refreshes every iteration (capture_one returns on
            // timeout after 1s if no packet, so display updates at least
            // every second).
            stats.display();
        }

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    std::cout << "\nNetWatch stopped.\n";
    return 0;
}
