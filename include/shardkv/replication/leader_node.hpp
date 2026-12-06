#pragma once

#include "shardkv/replication/outbox.hpp"
#include "shardkv/storage/engine.hpp"

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <thread>

namespace shardkv::replication {

// Single-leader write path: persist the outbox record, apply locally, then
// replicate asynchronously. The outbox repairs the local engine after restart.
class LeaderNode {
public:
    LeaderNode(std::filesystem::path directory, Endpoint follower,
               std::chrono::milliseconds retry_interval = std::chrono::milliseconds(500));
    ~LeaderNode();
    LeaderNode(const LeaderNode&) = delete;
    LeaderNode& operator=(const LeaderNode&) = delete;

    void put(std::string key, std::string value);
    bool erase(std::string key);
    [[nodiscard]] std::optional<std::string> get(std::string_view key) const;
    void flush();
    [[nodiscard]] std::size_t pending_replication() const;
    [[nodiscard]] std::uint64_t last_sequence() const;
    [[nodiscard]] std::uint64_t acknowledged_sequence() const;

private:
    void recover_local_state();
    void replication_loop();

    Engine engine_;
    LeaderOutbox outbox_;
    Endpoint follower_;
    std::chrono::milliseconds retry_interval_;
    mutable std::mutex write_mutex_;
    std::mutex worker_mutex_;
    std::condition_variable worker_cv_;
    bool stopping_{false};
    std::thread worker_;
};

} // namespace shardkv::replication
