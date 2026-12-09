#pragma once
#include "shardkv/replication/raft_commit_index.hpp"
#include "shardkv/replication/raft_configuration.hpp"
#include "shardkv/replication/raft_log.hpp"
#include "shardkv/replication/raft_snapshot.hpp"
#include "shardkv/storage/engine.hpp"
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
namespace shardkv::replication {
class RaftStateMachine {
public:
    RaftStateMachine(Engine& engine, RaftCommitIndexStore& applied_index)
        : engine_(engine), applied_index_(applied_index) {}
    RaftStateMachine(Engine& engine, RaftCommitIndexStore& applied_index,
                     RaftConfigurationStore& configurations);
    RaftStateMachine(Engine& engine, RaftCommitIndexStore& applied_index,
                     RaftSnapshotStore& snapshots);
    RaftStateMachine(Engine& engine, RaftCommitIndexStore& applied_index,
                     RaftSnapshotStore& snapshots, RaftConfigurationStore& configurations);
    static void validate_command(std::string_view command);
    std::uint64_t apply_committed(const RaftLog& log, std::uint64_t commit_index);
    [[nodiscard]] std::uint64_t last_applied() const { return applied_index_.value(); }
    [[nodiscard]] std::optional<RaftSnapshot> recovered_snapshot() const;
    [[nodiscard]] std::optional<std::string> get(const std::string& key) const { return engine_.get(key); }
    [[nodiscard]] RaftSnapshot create_snapshot(const RaftLog& log, RaftSnapshotStore& snapshots);
    void restore_snapshot(const RaftSnapshot& snapshot, RaftSnapshotStore& snapshots);
private:
    void apply_command(const std::string& command);
    Engine& engine_;
    RaftCommitIndexStore& applied_index_;
    RaftConfigurationStore* configurations_{nullptr};
    std::optional<RaftSnapshot> recovered_snapshot_;
    mutable std::mutex mutex_;
};
} // namespace shardkv::replication
