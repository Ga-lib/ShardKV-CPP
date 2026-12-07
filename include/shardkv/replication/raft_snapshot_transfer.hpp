#pragma once

#include "shardkv/replication/raft_snapshot.hpp"
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace shardkv::replication {
struct SnapshotTransferStatus {
    std::string transfer_id;
    std::uint64_t last_included_index{0};
    std::uint64_t last_included_term{0};
    std::uint64_t total_bytes{0};
    std::uint64_t durable_offset{0};
    std::uint32_t checksum{0};
};

// Durable, single-transfer staging area for bounded and resumable snapshot
// reception. Acknowledged offsets have survived fsync of both data and metadata.
class RaftSnapshotTransferStore {
public:
    explicit RaftSnapshotTransferStore(std::filesystem::path snapshot_path);
    RaftSnapshotTransferStore(const RaftSnapshotTransferStore&) = delete;
    RaftSnapshotTransferStore& operator=(const RaftSnapshotTransferStore&) = delete;

    [[nodiscard]] SnapshotTransferStatus begin(std::string transfer_id,
        std::uint64_t index, std::uint64_t term, std::uint64_t total_bytes,
        std::uint32_t checksum);
    [[nodiscard]] SnapshotTransferStatus status() const;
    [[nodiscard]] SnapshotTransferStatus append(const std::string& transfer_id,
        std::uint64_t offset, std::span<const std::uint8_t> bytes);
    [[nodiscard]] RaftSnapshot finish(const std::string& transfer_id,
        RaftSnapshotStore& snapshots);
    // Verifies and clears staged bytes without publishing; the Raft install
    // handler validates the boundary before it atomically persists the snapshot.
    [[nodiscard]] RaftSnapshot finish_unpublished(const std::string& transfer_id);
    void abort(const std::string& transfer_id);

    static constexpr std::size_t max_chunk_bytes = 1024U * 1024U;
private:
    void recover();
    void persist_metadata();
    void remove_staging();

    std::filesystem::path snapshot_path_;
    std::filesystem::path data_path_;
    std::filesystem::path metadata_path_;
    mutable std::mutex mutex_;
    std::optional<SnapshotTransferStatus> transfer_;
};
} // namespace shardkv::replication
