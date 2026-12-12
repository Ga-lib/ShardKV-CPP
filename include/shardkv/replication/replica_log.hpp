#pragma once

#include "shardkv/storage/engine.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>
#include <array>
#include <map>

namespace shardkv::replication {

enum class Operation : std::uint8_t { Put = 1, Delete = 2 };
enum class ApplyResult { Applied, Duplicate, Gap, Conflict };

// Durable follower-side log. Sequence numbers start at one and must be contiguous.
// Use a dedicated Engine directory for replica data; this log replays into that Engine.
class ReplicaLog {
public:
    ReplicaLog(std::filesystem::path log_path, Engine& engine);

    ReplicaLog(const ReplicaLog&) = delete;
    ReplicaLog& operator=(const ReplicaLog&) = delete;
    ~ReplicaLog();

    [[nodiscard]] ApplyResult apply(std::uint64_t sequence, Operation operation,
                                    std::string_view key, std::string_view value = {});
    [[nodiscard]] std::uint64_t last_sequence() const;
    // Re-encrypt every retained record with the active key and atomically publish
    // the next durable log generation. Returns the number of records rewritten.
    [[nodiscard]] std::size_t compact();
    [[nodiscard]] std::uint64_t generation() const;

    static constexpr std::uint32_t max_field_size = 1024U * 1024U;

private:
    struct Record {
        std::uint64_t sequence{};
        Operation operation{};
        std::string key;
        std::string value;
        std::uint32_t checksum{};
    };
    void recover();

    std::filesystem::path path_;
    int log_fd_{-1};
    int lock_fd_{-1};
    bool encryption_enabled_{false};
    std::map<std::string, std::array<unsigned char, 32>> storage_keys_;
    std::string active_key_id_;
    Engine& engine_;
    mutable std::mutex mutex_;
    std::uint64_t last_sequence_{0};
    std::vector<std::uint32_t> record_checksums_;
    std::vector<Record> records_;
    std::uint64_t generation_{0};
    bool append_failed_{false};
};

} // namespace shardkv::replication
