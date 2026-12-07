#pragma once

#include "shardkv/replication/raft_log.hpp"
#include "shardkv/replication/raft_commit_index.hpp"
#include "shardkv/replication/raft_metadata.hpp"
#include "shardkv/replication/raft_state_machine.hpp"
#include "shardkv/replication/raft_snapshot.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace shardkv::replication {

struct AppendEntriesRequest {
    std::uint64_t term{0};
    std::string leader_id;
    std::uint64_t prev_log_index{0};
    std::uint64_t prev_log_term{0};
    std::vector<RaftLogEntry> entries;
    std::uint64_t leader_commit{0};
};

struct InstallSnapshotRequest {
    std::uint64_t term{0};
    std::string leader_id;
    RaftSnapshot snapshot;
};
struct InstallSnapshotResponse {
    std::uint64_t term{0};
    bool success{false};
    std::uint64_t last_included_index{0};
};

struct AppendEntriesResponse {
    std::uint64_t term{0};
    bool success{false};
    std::uint64_t match_index{0};
};

class AppendEntriesHandler {
public:
    AppendEntriesHandler(RaftMetadataStore& metadata, RaftLog& log)
        : metadata_(metadata), log_(log) {}
    AppendEntriesHandler(RaftMetadataStore& metadata, RaftLog& log,
                         RaftCommitIndexStore& commit_index);
    AppendEntriesHandler(RaftMetadataStore& metadata, RaftLog& log,
                         RaftCommitIndexStore& commit_index,
                         RaftStateMachine& state_machine);

    [[nodiscard]] AppendEntriesResponse handle(const AppendEntriesRequest& request);
    [[nodiscard]] InstallSnapshotResponse install_snapshot(const InstallSnapshotRequest& request,
                                                            RaftSnapshotStore& snapshots);
    [[nodiscard]] std::uint64_t commit_index() const;

private:
    RaftMetadataStore& metadata_;
    RaftLog& log_;
    mutable std::mutex mutex_;
    std::uint64_t commit_index_{0};
    RaftCommitIndexStore* durable_commit_index_{nullptr};
    RaftStateMachine* state_machine_{nullptr};
};

} // namespace shardkv::replication
