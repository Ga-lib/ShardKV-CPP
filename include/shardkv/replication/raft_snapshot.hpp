#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <map>
#include <string>
#include <optional>
#include <vector>

namespace shardkv::replication {

struct RaftSnapshot {
    std::uint64_t last_included_index{0};
    std::uint64_t last_included_term{0};
    std::vector<std::uint8_t> state;
    bool operator==(const RaftSnapshot&) const = default;
};

// Durable checksummed snapshot envelope. State bytes are opaque to this store.
// Publishing uses fsync + atomic rename; log truncation is deliberately separate.
class RaftSnapshotStore {
public:
    explicit RaftSnapshotStore(std::filesystem::path path);
    ~RaftSnapshotStore();
    RaftSnapshotStore(const RaftSnapshotStore&) = delete;
    RaftSnapshotStore& operator=(const RaftSnapshotStore&) = delete;

    [[nodiscard]] std::optional<RaftSnapshot> load() const;
    void persist(const RaftSnapshot& snapshot);
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    void recover();

    std::filesystem::path path_;
    mutable std::mutex mutex_;
    std::optional<RaftSnapshot> snapshot_;
    std::map<std::string, std::array<unsigned char, 32>> storage_keys_;
    std::string active_key_id_;
    std::uint64_t storage_generation_{0};
    bool encryption_enabled_{false};
};

} // namespace shardkv::replication
