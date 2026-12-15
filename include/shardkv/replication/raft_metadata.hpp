#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <map>
#include <string>
#include <optional>
#include <string>

namespace shardkv::replication {

// Durable Raft persistent state (currentTerm and votedFor).
// This stores protocol metadata only; it does not implement elections or consensus.
class RaftMetadataStore {
public:
    struct State {
        std::uint64_t current_term{0};
        std::optional<std::string> voted_for;
    };

    explicit RaftMetadataStore(std::filesystem::path path);
    ~RaftMetadataStore();
    RaftMetadataStore(const RaftMetadataStore&) = delete;
    RaftMetadataStore& operator=(const RaftMetadataStore&) = delete;

    [[nodiscard]] State state() const;

    // Terms may only increase. Within one term, a node may vote once.
    // Repeating the same vote is idempotent; clearing or changing a vote
    // in the same term is rejected.
    void persist(std::uint64_t term, std::optional<std::string> voted_for);

private:
    void recover();

    std::filesystem::path path_;
    mutable std::mutex mutex_;
    State state_;
    std::map<std::string, std::array<unsigned char, 32>> storage_keys_;
    std::string active_key_id_;
    std::uint64_t storage_generation_{0};
    bool encryption_enabled_{false};
};

} // namespace shardkv::replication
