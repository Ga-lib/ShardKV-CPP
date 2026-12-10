#pragma once

#include <array>
#include <cstdint>
#include <cstddef>
#include <filesystem>
#include <mutex>
#include <map>
#include <string>
#include <string>
#include <vector>

namespace shardkv::replication {

struct RaftLogEntry {
    std::uint64_t term{0};
    std::string command;
    bool operator==(const RaftLogEntry&) const = default;
};

// Durable, contiguous Raft log. Index zero is the empty-log sentinel.
// Mutations publish a complete replacement atomically before updating memory.
class RaftLog {
public:
    explicit RaftLog(std::filesystem::path path);
    ~RaftLog();
    RaftLog(const RaftLog&) = delete;
    RaftLog& operator=(const RaftLog&) = delete;

    [[nodiscard]] std::uint64_t last_index() const;
    [[nodiscard]] std::uint64_t last_term() const;
    [[nodiscard]] std::uint64_t term_at(std::uint64_t index) const;
    [[nodiscard]] std::vector<RaftLogEntry> entries_from(std::uint64_t index) const;
    [[nodiscard]] std::vector<RaftLogEntry> entries_from(std::uint64_t index, std::size_t limit) const;
    [[nodiscard]] std::vector<RaftLogEntry> entries() const;
    [[nodiscard]] std::uint64_t base_index() const;
    [[nodiscard]] std::uint64_t base_term() const;

    // Durably discard a prefix already represented by a persisted state snapshot.
    void compact_prefix(std::uint64_t last_included_index, std::uint64_t last_included_term);
    void install_snapshot_boundary(std::uint64_t last_included_index,
                                   std::uint64_t last_included_term);

    // Replaces the suffix beginning at first_index. first_index is one-based.
    void replace_suffix(std::uint64_t first_index,
                        const std::vector<RaftLogEntry>& replacement);

private:
    void recover();
    void publish(std::uint64_t base_index, std::uint64_t base_term,
                 const std::vector<RaftLogEntry>& entries);

    std::filesystem::path path_;
    mutable std::mutex mutex_;
    std::uint64_t base_index_{0};
    std::uint64_t base_term_{0};
    std::vector<RaftLogEntry> entries_;
    std::map<std::string, std::array<unsigned char, 32>> storage_keys_;
    std::string active_key_id_;
    std::uint64_t storage_generation_{0};
    bool encryption_enabled_{false};
};

} // namespace shardkv::replication
