#pragma once

#include <cstdint>
#include <cstddef>
#include <filesystem>
#include <mutex>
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
    RaftLog(const RaftLog&) = delete;
    RaftLog& operator=(const RaftLog&) = delete;

    [[nodiscard]] std::uint64_t last_index() const;
    [[nodiscard]] std::uint64_t last_term() const;
    [[nodiscard]] std::uint64_t term_at(std::uint64_t index) const;
    [[nodiscard]] std::vector<RaftLogEntry> entries_from(std::uint64_t index) const;
    [[nodiscard]] std::vector<RaftLogEntry> entries_from(std::uint64_t index, std::size_t limit) const;
    [[nodiscard]] std::vector<RaftLogEntry> entries() const;

    // Replaces the suffix beginning at first_index. first_index is one-based.
    void replace_suffix(std::uint64_t first_index,
                        const std::vector<RaftLogEntry>& replacement);

private:
    void recover();
    void publish(const std::vector<RaftLogEntry>& entries);

    std::filesystem::path path_;
    mutable std::mutex mutex_;
    std::vector<RaftLogEntry> entries_;
};

} // namespace shardkv::replication
