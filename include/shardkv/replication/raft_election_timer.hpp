#pragma once
#include <chrono>
#include <cstdint>
#include <random>
#include <utility>

namespace shardkv::replication {

// Resettable randomized election deadline. The server event loop calls
// expired(now) and starts an election; valid leader traffic calls reset(now).
class RaftElectionTimer {
public:
    using Clock = std::chrono::steady_clock;
    RaftElectionTimer(std::chrono::milliseconds minimum,
                      std::chrono::milliseconds maximum,
                      std::uint64_t seed = std::random_device{}());
    void reset(Clock::time_point now = Clock::now());
    [[nodiscard]] bool expired(Clock::time_point now = Clock::now()) const;
    [[nodiscard]] std::chrono::milliseconds timeout() const noexcept { return timeout_; }
private:
    std::chrono::milliseconds minimum_;
    std::chrono::milliseconds maximum_;
    std::chrono::milliseconds timeout_;
    std::mt19937_64 random_;
    Clock::time_point deadline_{};
};

} // namespace shardkv::replication
