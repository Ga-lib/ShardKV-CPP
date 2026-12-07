#pragma once

#include "shardkv/replication/raft_commit_index.hpp"
#include "shardkv/replication/raft_log.hpp"
#include "shardkv/storage/engine.hpp"

#include <cstdint>
#include <string_view>

namespace shardkv::replication {

// Applies deterministic, idempotent commands from the committed Raft prefix.
// Supported command forms: "SET <key> <value>" and "DELETE <key>".
// The applied index is persisted only after the Engine WAL has been fsynced.
class RaftStateMachine {
public:
    RaftStateMachine(Engine& engine, RaftCommitIndexStore& applied_index)
        : engine_(engine), applied_index_(applied_index) {}

    // Returns the number of entries newly applied. Repeated calls are safe.
    static void validate_command(std::string_view command);
    std::uint64_t apply_committed(const RaftLog& log, std::uint64_t commit_index);
    [[nodiscard]] std::uint64_t last_applied() const { return applied_index_.value(); }

private:
    void apply_command(const std::string& command);

    Engine& engine_;
    RaftCommitIndexStore& applied_index_;
};

} // namespace shardkv::replication
