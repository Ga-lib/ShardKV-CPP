#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <map>
#include <string>

namespace shardkv::replication {

// Crash-safe durable Raft commit index. The value is monotonic and checksummed.
class RaftCommitIndexStore {
public:
    explicit RaftCommitIndexStore(std::filesystem::path path);
    ~RaftCommitIndexStore();
    RaftCommitIndexStore(const RaftCommitIndexStore&) = delete;
    RaftCommitIndexStore& operator=(const RaftCommitIndexStore&) = delete;

    [[nodiscard]] std::uint64_t value() const;
    void persist(std::uint64_t commit_index);

private:
    void recover();

    std::filesystem::path path_;
    mutable std::mutex mutex_;
    std::uint64_t value_{0};
    std::map<std::string, std::array<unsigned char, 32>> storage_keys_;
    std::string active_key_id_;
    std::uint64_t storage_generation_{0};
    bool encryption_enabled_{false};
};

} // namespace shardkv::replication
