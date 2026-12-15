#pragma once

#include "shardkv/replication/transport.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace shardkv::replication {
struct OutboxRecord {
    std::uint64_t sequence{};
    Operation operation{Operation::Put};
    std::string key;
    std::string value;
};

// Durable ordered leader-side queue. Acknowledged prefixes can be compacted
// using an atomically replaced, versioned log with a persisted sequence base.
class LeaderOutbox {
public:
    explicit LeaderOutbox(std::filesystem::path path);
    ~LeaderOutbox();
    LeaderOutbox(const LeaderOutbox&) = delete;
    LeaderOutbox& operator=(const LeaderOutbox&) = delete;

    [[nodiscard]] std::uint64_t append(Operation operation, std::string_view key,
                                       std::string_view value = {});
    // Sends every unacknowledged record in sequence order. A GAP response stops
    // delivery without advancing the checkpoint, so the next call retries safely.
    std::size_t replicate_pending(const Endpoint& endpoint, unsigned retries = 2);
    // Atomically discard the acknowledged prefix. Returns the number of records removed.
    // A failed compaction requires reopening the outbox before further operations.
    std::size_t compact();
    [[nodiscard]] std::uint64_t last_sequence() const;
    [[nodiscard]] std::uint64_t acknowledged_sequence() const;
    [[nodiscard]] std::size_t pending_count() const;
    [[nodiscard]] std::vector<OutboxRecord> records() const;

private:
    void recover();
    void persist_log();
    void persist_ack(std::uint64_t sequence);

    std::filesystem::path path_;
    std::filesystem::path ack_path_;
    mutable std::mutex mutex_;
    std::vector<OutboxRecord> records_;
    std::uint64_t last_sequence_{0};
    std::uint64_t base_sequence_{0};
    std::uint64_t acknowledged_sequence_{0};
    bool append_failed_{false};
    detail::StorageKeyring storage_keyring_;
    std::uint64_t outbox_generation_{0};
    std::uint64_t ack_generation_{0};
};
} // namespace shardkv::replication
